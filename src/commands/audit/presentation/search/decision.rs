//! Compact report causes reuse the exact search witness and Go issue wording.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use serde_json::Value;

use crate::api::audit::remediation::{added::Issue, decisions::Cause, reasons::Request};
use crate::commands::audit::presentation::added::{IssueSubject, issue_lines};
use crate::commands::audit::view::remediation::{Finding, Remediation};

use super::{SearchWitness, context, request_text, safe, stopped, subject, unavailable};

/// One observed check and the supplied evidence that supports it.
#[derive(Serialize)]
pub(in crate::commands::audit) struct Decision {
    /// The check, its subject, and result.
    pub summary: String,
    /// Supporting inputs and any supplied next action.
    pub details: Vec<String>,
}

/// An unselected candidate or a scoped search limitation.
#[derive(Serialize)]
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

pub(in crate::commands::audit::presentation) fn explain(cause: &Cause) -> Decision {
    let facts = Value::Object(cause.witness.clone());
    let witness = serde_json::from_value::<SearchWitness>(facts).unwrap_or_default();
    let (summary, mut details) = message(cause, &witness);
    if let Some(action) = next_action(&cause.next_action) {
        details.push(action.into());
    }
    Decision { summary, details }
}

fn message(cause: &Cause, witness: &SearchWitness) -> (String, Vec<String>) {
    if cause.operation == "advisories"
        && let Some(message) = advisory_blocker(cause)
    {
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
    (
        unavailable(
            &cause.operation,
            std::slice::from_ref(&cause.reason),
            witness,
        ),
        context(witness, subject(witness, Some(&cause.operation))),
    )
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
    if let Some(version) = cause.witness.get("target_version").and_then(Value::as_str) {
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
    let paths = data.path_explanations.iter().map(|path| Section {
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
        checks: path.causes.iter().map(explain).collect(),
        project_verification: path.project_verification.as_ref().map(|verification| {
            super::super::project_verification::path(verification, &path.changes)
        }),
    });
    let mut sections: Vec<_> = paths.collect();
    let mut positions = BTreeMap::new();
    for scoped in &data.scope_causes {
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
        sections[position].checks.push(explain(&scoped.cause));
    }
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
