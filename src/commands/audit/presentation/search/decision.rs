//! Compact report causes reuse the exact search witness and Go issue wording.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use serde_json::Value;

use super::super::project_verification::{self, PYTHON_OVERRIDE};
use crate::api::audit::remediation::{
    added::Issue, decisions::Cause, project_verification::Verification, reasons::Request,
};
use crate::commands::audit::presentation::added::{IssueSubject, issue_lines};
use crate::commands::audit::view::remediation::{Finding, PathExplanation, Remediation};

use super::{SearchWitness, context, request_text, safe, stopped, subject, unavailable};

/// One observed check and the supplied evidence that supports it.
#[derive(Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::commands::audit) struct Decision {
    /// The check, its subject, and result.
    pub summary: String,
    /// Supporting inputs and any supplied next action.
    pub details: Vec<String>,
}

/// An unselected candidate or a scoped search limitation.
#[derive(Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::commands::audit) struct Section {
    /// Scope of this evidence.
    pub summary: String,
    /// Candidate edits, when the producer had a specific path.
    pub changes: Vec<String>,
    /// Decisive evidence in producer order.
    pub checks: Vec<Decision>,
    /// Project replay of the exact candidate changes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project_verification: Option<super::super::project_verification::Explanation>,
}

fn append_check(checks: &mut Vec<Decision>, cause: &Cause, check: Decision) {
    if cause.reason == PYTHON_OVERRIDE
        && let Some(existing) = checks
            .iter_mut()
            .find(|existing| existing.summary == check.summary)
    {
        let mut details = check.details;
        details.retain(|detail| !existing.details.contains(detail));
        existing.details.extend(details);
        return;
    }
    checks.push(check);
}

fn explain_check(cause: &Cause, concise: bool) -> Decision {
    let facts = Value::Object(cause.witness.clone());
    let witness = serde_json::from_value::<SearchWitness>(facts).unwrap_or_default();
    let (summary, mut details) = message(cause, &witness);
    if let Some(action) = next_action(&cause.next_action)
        && !(concise
            && matches!(
                cause.next_action.as_str(),
                "review_requirement" | "consider_another_release"
            ))
    {
        details.push(action.into());
    }
    Decision { summary, details }
}

fn message(cause: &Cause, witness: &SearchWitness) -> (String, Vec<String>) {
    if let Some(note) = project_verification::uv_cause_note(cause) {
        let subject = subject(witness, Some("python_project"));
        let mut details = vec![note];
        details.extend(context(witness, subject));
        return (
            format!(
                "The Python project check{} could not be completed.",
                subject.text()
            ),
            details,
        );
    }
    if let Some(message) = advisory_blocker(cause) {
        return (
            message,
            context(witness, subject(witness, Some("advisories"))),
        );
    }
    if let Some(issue) = cause.witness.get("issue")
        && let Ok(issue) = serde_json::from_value::<Issue>(issue.clone())
    {
        let mut lines = issue_lines(&issue, issue_subject(cause, witness)).into_iter();
        if let Some(summary) = lines.next() {
            return (summary, lines.collect());
        }
    }
    if cause.kind == "stopped" {
        return (
            stopped(&cause.operation, &cause.reason, witness),
            context(witness, subject(witness, None)),
        );
    }
    if cause.operation == "request"
        && let Some(message) = direct_request(cause)
    {
        return (message, Vec::new());
    }
    unavailable(
        &cause.operation,
        std::slice::from_ref(&cause.reason),
        witness,
        reported_cve(cause),
    )
}

fn reported_cve(cause: &Cause) -> Option<&str> {
    let id = cause.witness.get("advisory_id").or_else(|| {
        let [id] = cause.witness.get("advisory_ids")?.as_array()?.as_slice() else {
            return None;
        };
        Some(id)
    })?;
    id.as_str().filter(|id| id.starts_with("CVE-"))
}

fn issue_subject<'a>(cause: &'a Cause, witness: &'a SearchWitness) -> IssueSubject<'a> {
    let dependency = cause.witness.get("dependency");
    let field = |key| {
        dependency
            .and_then(|value| value.get(key))
            .and_then(Value::as_str)
    };
    let coordinate = witness.coordinate.as_ref().and_then(Option::as_ref);
    let package = witness
        .package
        .as_ref()
        .map(|p| (p.registry.as_str(), p.name.as_str()))
        .or_else(|| coordinate.map(|c| (c.registry.as_str(), c.name.as_str())));
    IssueSubject {
        registry: field("registry").or_else(|| package.map(|(registry, _)| registry)),
        name: field("name")
            .or_else(|| package.map(|(_, name)| name))
            .unwrap_or("the candidate dependency"),
        selected_version: field("selected_version"),
    }
}

fn direct_request(cause: &Cause) -> Option<String> {
    let result = match cause.reason.as_str() {
        "required_request_excludes_target" => "This requirement excludes the candidate.",
        "project_request_change" => "This project requirement needs an edit.",
        "checked_occurrence_changed_by_other_recommendation" => {
            "Another recommendation changes a dependency used by this check."
        }
        _ => return None,
    };
    let request = request_witness(cause)?;
    Some(format!("{result} {}.", request_text(&request)))
}

/// Read the exact requirement from the same witness used in decision text.
pub(in crate::commands::audit::presentation) fn request_witness(cause: &Cause) -> Option<Request> {
    serde_json::from_value(Value::Object(cause.witness.clone())).ok()
}

fn advisory_blocker(cause: &Cause) -> Option<String> {
    use crate::api::audit::wire::Coordinate;

    if !matches!(
        cause.reason.as_str(),
        "introduced_affected_release" | "added_coordinate_affected"
    ) {
        return None;
    }
    let evidence = cause
        .witness
        .get("issue")
        .and_then(Value::as_object)
        .unwrap_or(&cause.witness);
    let mut release: Coordinate =
        serde_json::from_value(evidence.get("coordinate")?.clone()).ok()?;
    if cause.reason == "introduced_affected_release"
        && let Some(version) = cause.witness.get("target_version").and_then(Value::as_str)
    {
        release.version = version.into();
    }
    let ids = evidence
        .get("advisory_ids")
        .and_then(|ids| serde_json::from_value::<Vec<String>>(ids.clone()).ok())
        .filter(|ids| !ids.is_empty());
    let release = safe(&release.to_string());
    Some(ids.map_or_else(
        || format!("An advisory affects {release}. The service supplied no advisory ID."),
        |ids| {
            format!(
                "The advisory check for {release} found {}.",
                super::super::list(&ids)
            )
        },
    ))
}

fn next_action(action: &str) -> Option<&'static str> {
    match action {
        "review_requirement" => Some("Review the recorded requirement."),
        "consider_another_release" => Some("Consider a different release for this edit."),
        "supply_project_input" => {
            Some("Supply the project input identified by the check, then run the audit again.")
        }
        "retry" => Some("Run the audit again to retry this check."),
        "retry_after_provider_recovers" => Some("Retry the check after the provider recovers."),
        _ => None,
    }
}

pub(in crate::commands::audit) fn sections(data: &Remediation) -> Vec<Section> {
    build_sections(data, false, data.path_explanations.iter())
}

/// Keep project edits and actionable checks. Compact output shows one example per recurring conflict.
pub(in crate::commands::audit::presentation) fn recommendation_checks(
    causes: &[Cause],
    concise: bool,
) -> Vec<Decision> {
    let mut seen = BTreeSet::new();
    let mut checks = Vec::new();
    for (index, cause) in causes.iter().enumerate() {
        let recurring = concise
            && matches!(
                cause.reason.as_str(),
                "required_request_excludes_target"
                    | "native_applicability_not_checked"
                    | "checked_occurrence_changed_by_other_recommendation"
            )
            && matches!(
                cause.next_action.as_str(),
                "review_requirement" | "none_available"
            );
        if recurring && !seen.insert(&cause.reason) {
            continue;
        }
        let mut check = explain_check(cause, concise);
        if recurring
            && causes[index + 1..]
                .iter()
                .any(|other| other.reason == cause.reason)
        {
            check.summary.insert_str(0, "Example: ");
        }
        append_check(&mut checks, cause, check);
    }
    checks
}

/// Group obstacles and count attempts that move to details because explanations cover their findings.
pub(in crate::commands::audit) fn compact_sections(
    data: &Remediation,
    covered: &BTreeSet<usize>,
) -> (Vec<Section>, usize) {
    let paths = data.path_explanations.iter().filter(|path| {
        let refs = &path.finding_refs;
        !refs.iter().all(|index| covered.contains(index))
            || has_action(&path.causes, path.project_verification.as_ref())
    });
    let omitted = data.path_explanations.len() - paths.clone().count();
    (build_sections(data, true, paths), omitted)
}

/// Keep candidate-specific recovery instructions and project edits in the preview.
pub(in crate::commands::audit) fn has_action(
    causes: &[Cause],
    verification: Option<&Verification>,
) -> bool {
    let mut scopes = verification.into_iter().flat_map(|check| &check.scopes);
    causes
        .iter()
        .any(|cause| specific_action(&cause.next_action))
        || scopes.any(|scope| {
            let next = scope
                .reason
                .as_ref()
                .and_then(|reason| reason.next_action.as_deref());
            scope.edits.is_some() || next.is_some_and(specific_action)
        })
}

fn specific_action(action: &str) -> bool {
    !matches!(
        action,
        "none_available" | "review_requirement" | "consider_another_release"
    )
}

fn candidate(path: &PathExplanation, checks: Vec<Decision>) -> Section {
    Section {
        summary: format!(
            "The service {} for {}.",
            if path.state == "blocked" {
                "found a blocker"
            } else {
                "could not verify an upgrade"
            },
            packages(&path.findings)
        ),
        changes: path
            .changes
            .iter()
            .map(|change| {
                let paths = if change.paths.is_empty() {
                    String::new()
                } else {
                    format!(" in {}", super::super::list(&change.paths))
                };
                format!(
                    "Candidate {} -> {}{paths}.",
                    safe(&change.coordinate.to_string()),
                    safe(&change.target_version)
                )
            })
            .collect(),
        checks,
        project_verification: path
            .project_verification
            .as_ref()
            .map(|verification| project_verification::path(verification, &path.changes)),
    }
}

// These are reasons why other upgrades failed, not verdicts on the selected actions.
// Only group checks with a known explanation and no distinct next step.
fn obstacle(cause: &Cause) -> Option<&'static str> {
    if specific_action(&cause.next_action) {
        return None;
    }
    Some(match cause.reason.as_str() {
        "required_request_excludes_target" => "Dependency requirements excluded candidate versions",
        "project_request_change" => "Candidates required changes to project requirements",
        "introduced_affected_release" => "Advisories affected candidate releases",
        "added_coordinate_affected" => "Advisories affected dependencies added by candidates",
        "native_applicability_not_checked" => {
            "the service did not check which requirements apply to the project"
        }
        "parent_candidate_limit" => {
            "The service reached its limit for checking upgrades of dependent packages"
        }
        "assignment_limit" => "The service reached its limit for checking upgrade combinations",
        reason => return super::planning_cause(reason),
    })
}

/// A one-off check retains its exact witness. Only repeated, understood causes
/// with no specific next step can stand for several attempts.
fn repeated<'a>(
    data: &'a Remediation,
    paths: impl Iterator<Item = &'a PathExplanation>,
) -> BTreeSet<&'a str> {
    let scoped = data
        .scope_causes
        .iter()
        .filter(|s| s.scope == "findings")
        .map(|s| &s.cause);
    let mut seen = BTreeSet::new();
    paths
        .flat_map(|p| &p.causes)
        .chain(scoped)
        .filter(|cause| obstacle(cause).is_some())
        .map(|cause| cause.reason.as_str())
        .filter(|reason| !seen.insert(*reason))
        .collect()
}

type Groups<'a> = BTreeMap<(&'static str, Option<String>), BTreeSet<&'a str>>;

fn collect<'a>(
    groups: &mut Groups<'a>,
    repeated: &BTreeSet<&str>,
    cause: &Cause,
    findings: &'a [Finding],
) -> bool {
    let Some(reason) = obstacle(cause).filter(|_| repeated.contains(cause.reason.as_str())) else {
        return false;
    };
    let advisory = if matches!(
        cause.reason.as_str(),
        "introduced_affected_release" | "added_coordinate_affected"
    ) {
        let Some(message) = advisory_blocker(cause) else {
            return false;
        };
        Some(message)
    } else {
        None
    };
    groups
        .entry((reason, advisory))
        .or_default()
        .extend(findings.iter().map(|f| f.package.as_str()));
    true
}

// A retained candidate must explain its own rejection, even in a standalone SARIF notice.
fn inline_checks(local: Groups<'_>) -> impl Iterator<Item = Decision> {
    local.into_keys().map(|(reason, advisory)| Decision {
        summary: advisory
            .unwrap_or_else(|| format!("{}.", super::super::capitalize(reason.into()))),
        details: Vec::new(),
    })
}

fn build_sections<'a>(
    data: &'a Remediation,
    concise: bool,
    paths: impl Iterator<Item = &'a PathExplanation> + Clone,
) -> Vec<Section> {
    let mut sections = Vec::new();
    let repeated = if concise {
        repeated(data, paths.clone())
    } else {
        BTreeSet::new()
    };
    let mut grouped = Groups::new();
    let mut verified = BTreeMap::<Section, BTreeSet<Decision>>::new();
    for path in paths {
        let mut local = Groups::new();
        let checks = path
            .causes
            .iter()
            .filter(|cause| !concise || !collect(&mut local, &repeated, cause, &path.findings))
            .map(|cause| explain_check(cause, concise))
            .collect::<Vec<_>>();
        if !checks.is_empty() {
            sections.push(candidate(
                path,
                inline_checks(local).chain(checks).collect(),
            ));
            continue;
        }
        if path
            .project_verification
            .as_ref()
            .is_some_and(project_verification::explains_failure)
        {
            // Keep each distinct obstacle once beside the same edits and project evidence.
            verified
                .entry(candidate(path, checks))
                .or_default()
                .extend(inline_checks(local));
            continue;
        }
        for (key, packages) in local {
            grouped.entry(key).or_default().extend(packages);
        }
    }
    sections.extend(verified.into_iter().map(|(mut section, checks)| {
        section.checks.extend(checks);
        section
    }));
    let mut positions = BTreeMap::new();

    for scoped in &data.scope_causes {
        if concise
            && scoped.scope == "findings"
            && collect(&mut grouped, &repeated, &scoped.cause, &scoped.findings)
        {
            continue;
        }
        // Group by report-local scope, since distinct advisory sets can share a package name.
        let refs: BTreeSet<_> = scoped.finding_refs.iter().flatten().collect();
        let position = *positions.entry((scoped.scope, refs)).or_insert_with(|| {
            let summary = match scoped.scope {
                "findings" => format!("Upgrade search for {}.", packages(&scoped.findings)),
                "vulnerabilities" => "Upgrade search across the reported vulnerabilities.".into(),
                _ => "Upgrade search across the report.".into(),
            };
            sections.push(Section {
                summary,
                changes: Vec::new(),
                checks: Vec::new(),
                project_verification: None,
            });
            sections.len() - 1
        });

        sections[position]
            .checks
            .push(explain_check(&scoped.cause, concise));
    }
    // Several releases can block the same set of searches. Give that set one heading.
    let mut blockers = BTreeMap::<_, Vec<Decision>>::new();
    for ((reason, advisory), packages) in grouped {
        let checks = blockers.entry((reason, packages)).or_default();
        if let Some(summary) = advisory {
            checks.push(Decision {
                summary,
                details: Vec::new(),
            });
        }
    }
    sections.extend(
        blockers
            .into_iter()
            .map(|((reason, packages), checks)| Section {
                summary: format!(
                    "{} — {}.",
                    super::super::capitalize(reason.into()),
                    packages
                        .into_iter()
                        .map(safe)
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
                changes: Vec::new(),
                checks,
                project_verification: None,
            }),
    );
    sections
}

fn packages(findings: &[Finding]) -> String {
    findings
        .iter()
        .map(|f| safe(&f.package))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>()
        .join(", ")
}
