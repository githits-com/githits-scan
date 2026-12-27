//! Compact report causes reuse the exact search witness and Go issue wording.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use serde_json::Value;

use super::super::project_verification::{self, PYTHON_OVERRIDE};
use crate::api::audit::remediation::{
    added::Issue, decisions::Cause, project_verification::Verification, reasons::Request,
};
use crate::api::audit::wire::Coordinate;
use crate::commands::audit::presentation::added::{IssueSubject, issue_lines};
use crate::commands::audit::view::remediation::{Finding, PathExplanation, Record, Remediation};

use super::{SearchWitness, context, owner, request_text, safe, stopped, subject, unavailable};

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

fn candidate_advisory(cause: &Cause) -> Option<(Coordinate, Vec<&str>)> {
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
        .and_then(Value::as_array)
        .and_then(|ids| ids.iter().map(Value::as_str).collect::<Option<_>>())
        .unwrap_or_default();
    Some((release, ids))
}

fn advisory_blocker(cause: &Cause) -> Option<String> {
    let (release, ids) = candidate_advisory(cause)?;
    let release = safe(&release.to_string());
    Some(if ids.is_empty() {
        format!("An advisory affects {release}. The service supplied no advisory ID.")
    } else {
        format!(
            "The advisory check for {release} found {}.",
            ids.into_iter().map(safe).collect::<Vec<_>>().join(", ")
        )
    })
}

fn blocking_request(cause: &Cause) -> Option<Request> {
    (cause.reason == "required_request_excludes_target")
        .then(|| request_witness(cause))
        .flatten()
}

fn candidate_request(request: &Request, record: &Record) -> Option<String> {
    if request.basis != "exact_parent" {
        return None;
    }
    let name = request.dependency_name.as_deref()?;
    let range = request.requested_requirement.as_deref()?;
    let change = record.changes.iter().find(|c| {
        c.data.name == request.owner.name
            && request.owner.version.as_deref() == Some(&c.data.target_version)
            && c.data.paths.contains(&request.path)
    })?;
    let mut targets = record
        .changes
        .iter()
        .filter(|c| {
            c.data.registry == change.data.registry
                && c.data.name == name
                && c.data.paths.contains(&request.path)
        })
        .map(|c| &c.data.target_version);
    let installed = || {
        let mut locked = change
            .locked_dependencies
            .iter()
            .filter(|(path, coordinate)| path == &request.path && coordinate.name == name)
            .map(|(_, coordinate)| &coordinate.version);
        locked
            .next()
            .filter(|v| locked.all(|other| other == *v))
            .map(|v| format!(". The project has {}", safe(v)))
    };
    let known = targets
        .next()
        .map_or_else(installed, |first| {
            targets
                .all(|v| v == first)
                .then(|| format!(". This candidate sets it to {}", safe(first)))
        })
        .unwrap_or_default();
    Some(format!(
        "{} {} also needs {} {}{known} [{}].",
        safe(&change.data.name),
        safe(&change.data.target_version),
        safe(name),
        safe(range),
        safe(&request.path)
    ))
}

fn affected(check: &crate::api::audit::remediation::added::CheckedCoordinate) -> bool {
    check.comparison_side.is_none() && check.advisory_status == "affected"
}

/// Keep advisory evidence with the candidate that was actually displayed.
pub(in crate::commands::audit) fn candidate_advisories<'a>(
    records: &(impl Iterator<Item = &'a Record> + Clone),
    causes: impl Iterator<Item = &'a Cause>,
    still_open: &BTreeSet<&str>,
) -> Vec<String> {
    let mut tried = causes.filter_map(candidate_advisory);
    if records.clone().all(|r| r.changes.is_empty()) {
        return tried
            .next()
            .map(|_| "Checked versions are still affected. See --details.".into())
            .into_iter()
            .collect();
    }
    let checks = records
        .clone()
        .flat_map(|r| &r.advisory_checks)
        .filter(|c| affected(c))
        .map(|c| {
            (
                c.coordinate.clone(),
                c.advisory_ids.iter().map(String::as_str).collect(),
            )
        });
    let causes = records.clone().flat_map(|r| r.causes.iter().flatten());
    let mut by_release = BTreeMap::<_, BTreeSet<_>>::new();
    for (release, ids) in checks
        .chain(causes.filter_map(candidate_advisory))
        .filter(|(_, ids)| !ids.is_empty())
    {
        by_release.entry(release).or_default().extend(ids);
    }
    let other = tried.any(|(release, _)| {
        !by_release.contains_key(&release)
            && !records
                .clone()
                .flat_map(|r| &r.changes)
                .any(|c| c.data.matches_target(&release))
    });
    let mut groups = BTreeMap::<_, Vec<_>>::new();
    for (release, ids) in by_release {
        groups.entry(ids).or_default().push(release_name(&release));
    }
    groups
        .into_iter()
        .map(|(ids, releases)| {
            let repeated = ids.intersection(still_open).count();
            let mut references: Vec<_> = ids.difference(still_open).map(|id| safe(id)).collect();
            references
                .extend((repeated > 0).then(|| format!("{repeated} of the advisories below")));
            let verb = if releases.len() == 1 { "is" } else { "are" };
            format!(
                "{} {verb} still affected by {}.",
                releases.join(", "),
                references.join(", ")
            )
        })
        .chain(other.then(|| "Other checked versions are also affected. See --details.".into()))
        .collect()
}

fn release_name(release: &Coordinate) -> String {
    format!("{} {}", safe(&release.name), safe(&release.version))
}

/// Exact requester, dependency and input for one blocking requirement.
pub(in crate::commands::audit) type Requirement = [String; 5];

/// Match project requests by manifest whether the evidence names the manifest or its lockfile.
pub(in crate::commands::audit) fn requirement_key(
    owner: &str,
    version: &str,
    package: &str,
    range: &str,
    path: &str,
) -> Requirement {
    use crate::catalog::{Owner, Role, classify, sibling_path};
    use std::path::Path;

    let mut key = [owner, version, package, range, path].map(str::to_owned);
    if owner.is_empty()
        && let Some(Role::Lockfile(Owner::Named(manifest))) =
            classify(Path::new(path)).map(|file| file.role)
    {
        key[4] = sibling_path(path, manifest);
    }
    key
}

fn requirement(request: &Request) -> Option<Requirement> {
    let owner = if request.owner_role == "project" {
        ""
    } else {
        &request.owner.name
    };
    let version = if owner.is_empty() {
        ""
    } else {
        request.owner.version.as_deref()?
    };
    Some(requirement_key(
        owner,
        version,
        request.dependency_name.as_deref()?,
        request.requested_requirement.as_deref()?,
        &request.path,
    ))
}

fn same_override(cause: &Cause, key: &Requirement) -> bool {
    let [owner, _, dependency, range, path] = key;
    let issue = cause.witness.get("issue");
    let field = |field| issue?.pointer(field)?.as_str();
    cause.reason == PYTHON_OVERRIDE
        && field("/owner") == Some(owner.as_str())
        && field("/coordinate/name") == Some(dependency.as_str())
        && field("/requested_requirement") == Some(range.as_str())
        && cause
            .witness
            .get("source")
            .and_then(|v| v.get("path"))
            .and_then(Value::as_str)
            == Some(path.as_str())
}

/// Compact checks retain distinct blocking requirements and group selector failures.
pub(in crate::commands::audit::presentation) fn native_checks(
    record: &Record,
    shared_uv: &BTreeMap<String, usize>,
    shown: &mut BTreeSet<Requirement>,
) -> (Vec<Decision>, bool) {
    let mut checks = Vec::new();
    let mut known_advisories = record
        .advisory_checks
        .iter()
        .any(|c| affected(c) && !c.advisory_ids.is_empty());
    let mut unchecked = BTreeMap::<_, BTreeSet<_>>::new();
    let mut selectors = BTreeMap::<_, BTreeSet<_>>::new();
    let causes = record.causes.iter().flatten();
    let evidence: Vec<_> = causes
        .clone()
        .map(|cause| {
            let request = blocking_request(cause);
            let edit = (cause.reason == "project_request_change")
                .then(|| request_witness(cause))
                .flatten();
            let key = request.as_ref().or(edit.as_ref()).and_then(requirement);
            (cause, request, key)
        })
        .collect();
    let requirements: BTreeSet<_> = evidence
        .iter()
        .filter_map(|(_, _, key)| key.as_ref())
        .collect();
    for (cause, request, key) in &evidence {
        let affected = candidate_advisory(cause).is_some_and(|(_, ids)| !ids.is_empty());
        known_advisories |= affected;
        if affected
            || cause.reason == "checked_occurrence_changed_by_other_recommendation"
            || requirements
                .iter()
                .filter(|key| same_override(cause, key))
                .count()
                == 1
            || project_verification::uv_cause_note(cause)
                .is_some_and(|note| shared_uv.contains_key(&note))
            || shared_uv_request(cause, shared_uv)
        {
            continue;
        }
        if let Some((dependency, path, owner)) = unrecorded_selector(cause) {
            selectors
                .entry((dependency, path))
                .or_default()
                .insert(owner);
            continue;
        }
        if key.as_ref().is_some_and(|key| shown.contains(key))
            || cause.reason == "project_request_change"
                && request_witness(cause).is_some_and(|r| has_edit(record, &r))
        {
            continue;
        }
        let own = request.as_ref().and_then(|r| candidate_request(r, record));
        if group_unchecked(cause, &mut unchecked) {
            continue;
        }
        shown.extend(key.iter().cloned());
        let changes = || {
            record
                .changes
                .iter()
                .map(|c| (&c.data.name, &c.data.target_version))
        };
        let target = |r: &Request| target(r, changes());
        let summary = own
            .or_else(|| request.as_ref().map(|r| exclusion(r, target(r))))
            .or_else(|| compact_request(cause, target));
        let mut check = explain_check(cause, true);
        if let Some(summary) = summary {
            check.summary = summary;
            check
                .details
                .retain(|line| next_action(&cause.next_action) == Some(line.as_str()));
        }
        append_check(&mut checks, cause, check);
    }
    checks.extend(
        selectors
            .into_iter()
            .map(|((dependency, path), owners)| Decision {
                summary: format!(
                    "GitHits could not evaluate the {} requirement of {} [{}].",
                    safe(&dependency),
                    super::super::list(&owners),
                    safe(&path)
                ),
                details: Vec::new(),
            }),
    );
    checks.extend(
        unchecked
            .into_iter()
            .map(|(dependency, requests)| unchecked_check(&dependency, requests)),
    );
    (checks, known_advisories)
}

fn unchecked_check(dependency: &str, requests: BTreeSet<String>) -> Decision {
    Decision {
        summary: format!(
            "GitHits did not check these {} requirements: {}.",
            safe(dependency),
            requests.into_iter().collect::<Vec<_>>().join(", ")
        ),
        details: Vec::new(),
    }
}

fn compact_request<'a>(
    cause: &Cause,
    target: impl Fn(&Request) -> Option<&'a str>,
) -> Option<String> {
    if cause.reason == "project_request_change" {
        let request = request_witness(cause)?;
        return Some(format!(
            "{}. Trying this update would require changing the project requirement to allow {}.",
            request_text(&request),
            safe(target(&request).unwrap_or("the proposed version"))
        ));
    }
    None
}

fn group_unchecked(cause: &Cause, groups: &mut BTreeMap<String, BTreeSet<String>>) -> bool {
    let routine =
        cause.reason == "native_applicability_not_checked" && cause.next_action == "none_available";
    let mut requests = routine
        .then(|| {
            serde_json::from_value::<SearchWitness>(Value::Object(cause.witness.clone()))
                .ok()?
                .request_checks
        })
        .flatten()
        .into_iter()
        .flatten()
        .flat_map(|check| check.clauses)
        .filter(|clause| {
            clause.effective_membership.reason.as_deref()
                == Some("native_applicability_not_checked")
        })
        .filter_map(|clause| {
            let request = clause.request;
            let owner = owner(&request.owner.name, request.owner.version.as_deref());
            let requirement = safe(request.requested_requirement.as_deref()?);
            Some((
                request.dependency_name?,
                format!("{owner} needs {requirement} [{}]", safe(&request.path)),
            ))
        })
        .peekable();
    let found = requests.peek().is_some();
    for (dependency, request) in requests {
        groups.entry(dependency).or_default().insert(request);
    }
    found
}

fn unrecorded_selector(cause: &Cause) -> Option<(String, String, String)> {
    if cause.reason != "unsupported_selector" || cause.next_action != "none_available" {
        return None;
    }
    let request: Request = serde_json::from_value(cause.witness.get("request")?.clone()).ok()?;
    if request.requirement_status != "not_recorded" {
        return None;
    }
    let owner = format!(
        "{} {}",
        safe(&request.owner.name),
        safe(request.owner.version.as_deref()?)
    );
    Some((request.dependency_name?, request.path, owner))
}

fn has_edit(record: &Record, request: &Request) -> bool {
    record
        .project_verification
        .iter()
        .flat_map(|v| &v.scopes)
        .flat_map(|s| s.edits.iter().flatten())
        .any(|edit| {
            edit.path == request.path
                && request.dependency_name.as_deref() == Some(&edit.selector)
                && request.requested_requirement.as_deref() == Some(&edit.previous)
        })
}

fn shared_uv_request(cause: &Cause, shared_uv: &BTreeMap<String, usize>) -> bool {
    if shared_uv.is_empty() || cause.reason != "unsupported_selector" {
        return false;
    }
    let value = Value::Object(cause.witness.clone());
    let source = value
        .pointer("/qualification/scope/root_project")
        .and_then(Value::as_bool);
    let path = value.pointer("/request/path").and_then(Value::as_str);
    source == Some(true)
        && value.pointer("/request/owner_role").and_then(Value::as_str) == Some("project")
        && value
            .pointer("/request/requirement_status")
            .and_then(Value::as_str)
            == Some("not_recorded")
        && path.is_some_and(|path| {
            path.rsplit('/').next() == Some("uv.lock")
                && shared_uv.contains_key(&project_verification::uv_note([path]))
        })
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

/// Summarize the reason and distinct active findings covered by each search check.
pub(in crate::commands::audit) fn search_reasons<'a>(
    data: &'a Remediation,
    active: &BTreeSet<usize>,
) -> (Vec<String>, BTreeSet<&'a str>) {
    let candidates = data.path_explanations.iter().flat_map(|path| {
        path.causes
            .iter()
            .map(|c| (c, Some(path.finding_refs.as_slice()), false))
    });
    let scoped = data
        .scope_causes
        .iter()
        .map(|s| (&s.cause, s.finding_refs.as_deref(), s.scope == "report"));
    let mut reasons = BTreeMap::<_, (BTreeSet<usize>, bool)>::new();
    let mut counted = BTreeSet::new();
    for (cause, refs, whole_report) in candidates.chain(scoped) {
        if !whole_report
            && refs.map_or(active.is_empty(), |refs| {
                !refs.iter().any(|i| active.contains(i))
            })
        {
            continue;
        }
        counted.insert(cause.reason.as_str());
        let label = present_reason(cause);
        let (findings, report) = reasons.entry(label).or_default();
        *report |= whole_report;
        if let Some(refs) = refs {
            findings.extend(refs.iter().filter(|idx| active.contains(idx)));
        } else if !whole_report {
            findings.extend(active);
        }
    }
    let mut reasons: Vec<_> = reasons.into_iter().collect();
    reasons.sort_by_key(|(_, (refs, _))| std::cmp::Reverse(refs.len()));
    let lines = reasons
        .into_iter()
        .map(|(reason, (refs, report))| {
            let count = crate::commands::plural(refs.len(), "finding");
            let scope = match (refs.is_empty(), report) {
                (true, _) => "across the report".into(),
                (false, true) => format!("{count} and a report-wide check"),
                _ => count,
            };
            format!("{reason} — {scope}.")
        })
        .collect();
    (lines, counted)
}

fn present_reason(cause: &Cause) -> String {
    super::super::capitalize(obstacle(cause).map_or_else(
        || super::super::remediation::explanation(&cause.reason),
        str::to_owned,
    ))
}

/// Retain a candidate with a concrete next step under its first active package.
pub(in crate::commands::audit) fn actionable_candidates<'a>(
    data: &'a Remediation,
    view: &'a super::super::View,
    refs: &'a [usize],
) -> impl Iterator<Item = Section> + 'a {
    data.path_explanations
        .iter()
        .filter(move |path| {
            path.finding_refs
                .iter()
                .find(|&&i| !view.vulnerabilities[i].ignored)
                .is_some_and(|i| refs.contains(i))
                && has_action(&path.causes, path.project_verification.as_ref())
        })
        .map(|path| {
            candidate(
                path,
                path.causes
                    .iter()
                    .filter(|cause| specific_action(&cause.next_action))
                    .map(|cause| explain_check(cause, true))
                    .collect(),
            )
        })
}

/// Retain the combinations that were checked for these exact findings.
pub(in crate::commands::audit) fn scoped_paths<'a>(
    data: &'a Remediation,
    refs: &'a [usize],
) -> impl Iterator<Item = &'a PathExplanation> + Clone {
    data.path_explanations
        .iter()
        .filter(|path| refs.iter().any(|i| path.finding_refs.contains(i)))
}

/// Prefer a witnessed requirement conflict over a general search limit.
pub(in crate::commands::audit) fn unresolved_reason(
    data: &Remediation,
    refs: &[usize],
) -> Option<String> {
    let paths = scoped_paths(data, refs);
    let known = paths.clone().find_map(|path| {
        let changes = || {
            path.changes
                .iter()
                .map(|c| (&c.coordinate.name, &c.target_version))
        };
        path.causes
            .iter()
            .filter_map(blocking_request)
            .filter(|r| r.basis != "exact_parent")
            .find_map(|r| target(&r, changes()).map(|v| exclusion(&r, Some(v))))
    });
    let other = paths
        .flat_map(|path| &path.causes)
        .find(|cause| candidate_advisory(cause).is_none());
    if let Some(reason) = known.or_else(|| other.map(|cause| format!("{}.", present_reason(cause))))
    {
        return Some(reason);
    }
    data.recommendations
        .iter()
        .filter(|record| refs.iter().any(|i| record.finding_indices.contains(i)))
        .flat_map(|record| &record.limitations)
        .find(|limit| super::super::remediation::search_only_limit(limit))
        .map(|limit| {
            format!(
                "{}.",
                super::super::capitalize(super::super::remediation::explanation(limit))
            )
        })
}

fn target<'a>(
    request: &Request,
    changes: impl Iterator<Item = (&'a String, &'a String)>,
) -> Option<&'a str> {
    let mut versions = changes
        .filter(|(name, _)| Some(name.as_str()) == request.dependency_name.as_deref())
        .map(|(_, v)| v.as_str());
    versions
        .next()
        .filter(|first| versions.all(|v| v == *first))
}

fn exclusion(request: &Request, version: Option<&str>) -> String {
    let path = format!(" [{}]", safe(&request.path));
    let description = request_text(request);
    let version = safe(version.unwrap_or("this combination"));
    format!(
        "{}, which excludes {version}{path}.",
        description.strip_suffix(&path).unwrap_or(&description)
    )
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
