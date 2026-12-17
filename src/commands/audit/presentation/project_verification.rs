//! Shared wording for project verification on selected and rejected actions.
use super::safe;
use crate::api::audit::remediation::{
    project_verification::{Edit, Outcome, PathChange, Reason, Scope, Verification},
    reasons::GoDirective,
    search::RejectedAction,
};
use crate::commands::audit::view::remediation::{Record, reasons::Reason as ChangeReason};
use serde::Serialize;

/// Explanation of a selected action's report evidence.
#[derive(Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::commands::audit) struct Explanation {
    pub summary: &'static str,
    pub details: Vec<String>,
}

pub(super) fn selected(record: &Record) -> Option<Explanation> {
    if record.changes.is_empty() {
        return None;
    }
    let Some(verification) = &record.project_verification else {
        return Some(Explanation {
            summary: "This report contains no project verification for these changes.",
            details: Vec::new(),
        });
    };
    let changes: Vec<_> = record
        .changes
        .iter()
        .map(|change| {
            let change = &change.data;
            change_label(
                &change.registry,
                &change.name,
                &change.from_version,
                &change.target_version,
            )
        })
        .collect();
    Some(Explanation {
        summary: summary(&verification.outcome),
        details: details(verification, &changes, |scope, edit| {
            !scope.change_refs.iter().filter_map(|&index| record.changes.get(index))
                .flat_map(|change| change.reasons.iter().flatten())
                .any(|reason| matches!(reason, ChangeReason::GoDirective(go) if same_go_edit(edit, go)))
        }),
    })
}

pub(super) fn rejected(action: &RejectedAction) -> (String, Vec<String>) {
    let changes = path_labels(&action.changes);
    (
        format!(
            "Rejected candidate {}. {}",
            changes.join(" and "),
            summary(&action.project_verification.outcome),
        ),
        details(&action.project_verification, &changes, |_, _| true),
    )
}

pub(super) fn path(verification: &Verification, changes: &[PathChange]) -> Explanation {
    Explanation {
        summary: summary(&verification.outcome),
        details: details(verification, &path_labels(changes), |_, _| true),
    }
}

fn path_labels(changes: &[PathChange]) -> Vec<String> {
    changes
        .iter()
        .map(|change| {
            change_label(
                &change.coordinate.registry,
                &change.coordinate.name,
                &change.coordinate.version,
                &change.target_version,
            )
        })
        .collect()
}

fn same_go_edit(edit: &Edit, reason: &GoDirective) -> bool {
    edit.kind == "project_setting"
        && edit.selector == "go"
        && edit.path == reason.path
        && edit.previous == reason.current_go_version
        && edit.proposed == reason.required_go_version
}

pub(super) fn has_details(verification: &Verification) -> bool {
    !matches!(verification.outcome, Outcome::NotChecked)
        || verification.scopes.iter().any(|scope| {
            scope.edits.is_some()
                || scope.contexts.is_some()
                || scope.conditions.is_some()
                || scope
                    .reason
                    .as_ref()
                    .is_some_and(|reason| !routine_reason(scope, reason))
        })
}

/// A rejected candidate can stop before replay without an edit or a next action.
pub(super) fn stopped_before_replay(verification: &Verification) -> bool {
    matches!(verification.outcome, Outcome::NotChecked)
        && verification.scopes.iter().all(|scope| {
            matches!(scope.outcome, Outcome::NotChecked)
                && scope.conditions.is_none()
                && scope.contexts.is_none()
                && scope.edits.is_none()
                && scope.reason.as_ref().is_some_and(|reason| {
                    reason.code == "project_replay_not_reached"
                        && reason.next_action.as_deref() == Some("none_available")
                })
        })
}

fn routine_reason(scope: &Scope, reason: &Reason) -> bool {
    matches!(scope.outcome, Outcome::NotChecked)
        && reason.code == "whole_project_replay_not_run"
        && reason.message == "Audit recorded no whole-project replay for this action and source."
        && matches!(reason.next_action.as_deref(), None | Some("none_available"))
}

fn change_label(registry: &str, name: &str, previous: &str, proposed: &str) -> String {
    format!(
        "{}:{} {} -> {}",
        safe(registry),
        safe(name),
        safe(previous),
        safe(proposed),
    )
}

const fn summary(outcome: &Outcome) -> &'static str {
    match outcome {
        Outcome::Resolved => "Project verification found a solution under the reported inputs.",
        Outcome::Conflict => "Project verification found a conflict for these changes.",
        Outcome::Incomplete => "Project verification could not fully check these changes.",
        Outcome::NotChecked => {
            "The service did not check whether these changes work with the whole project."
        }
        Outcome::Unrecognized(_) => {
            "Scan could not interpret the service's project verification result."
        }
    }
}

fn details(
    verification: &Verification,
    changes: &[String],
    keep: impl Fn(&Scope, &Edit) -> bool,
) -> Vec<String> {
    verification
        .scopes
        .iter()
        .flat_map(|scope| {
            let covers_action = verification.scopes.len() == 1
                && scope.change_refs.len() == changes.len()
                && scope.outcome == verification.outcome;
            scope_lines(scope, changes, covers_action, &keep)
        })
        .collect()
}

fn scope_heading(scope: &Scope, changes: &[String], covers_action: bool) -> String {
    let paths = scope
        .paths
        .iter()
        .map(|path| safe(path))
        .collect::<Vec<_>>()
        .join(", ");
    if covers_action {
        return if paths.is_empty() {
            "The report identified no source for these changes.".into()
        } else {
            format!("Project inputs include {paths}.")
        };
    }
    let scoped_changes = scope
        .change_refs
        .iter()
        .filter_map(|&index| changes.get(index).map(String::as_str))
        .collect::<Vec<_>>()
        .join(" and ");
    let source = if paths.is_empty() {
        "an unidentified source"
    } else {
        &paths
    };
    let result = match scope.outcome {
        Outcome::Resolved => "the changes resolve",
        Outcome::Conflict => "the changes conflict",
        Outcome::Incomplete => "the check is incomplete",
        Outcome::NotChecked => "replay was not reached",
        Outcome::Unrecognized(_) => "Scan could not interpret the result",
    };
    format!("For {scoped_changes} in {source}, {result}.")
}

fn scope_lines(
    scope: &Scope,
    changes: &[String],
    covers_action: bool,
    keep: &impl Fn(&Scope, &Edit) -> bool,
) -> Vec<String> {
    let mut lines = vec![scope_heading(scope, changes, covers_action)];
    lines.extend(
        scope
            .edits
            .iter()
            .flatten()
            .filter(|edit| keep(scope, edit))
            .map(edit),
    );
    if let Some(contexts) = &scope.contexts {
        let contexts = contexts
            .iter()
            .map(|context| safe(context))
            .collect::<Vec<_>>()
            .join(", ");
        lines.push(format!("Checked contexts include {contexts}."));
    }
    lines.extend(
        scope
            .conditions
            .iter()
            .flatten()
            .map(|condition| safe(&condition.message)),
    );
    if let Some(reason) = &scope.reason {
        if !reason.message.is_empty() && !routine_reason(scope, reason) {
            lines.push(safe(&reason.message));
        }
        lines.extend(
            reason
                .next_action
                .as_deref()
                .and_then(next_action)
                .map(str::to_owned),
        );
    }
    if matches!(
        scope.outcome,
        Outcome::Conflict | Outcome::Incomplete | Outcome::NotChecked
    ) && scope
        .reason
        .as_ref()
        .is_none_or(|reason| reason.message.is_empty())
    {
        lines.push("The service supplied no explanation for this scope.".into());
    }
    lines
}

fn edit(edit: &Edit) -> String {
    let selector = safe(&edit.selector);
    let field = match edit.kind.as_str() {
        "requirement" => format!("the {selector} requirement"),
        "project_setting" => format!("the {selector} setting"),
        _ => selector,
    };
    format!(
        "The proposed edit changes {field} in {} from {} to {}.",
        safe(&edit.path),
        safe(&edit.previous),
        safe(&edit.proposed),
    )
}

fn next_action(action: &str) -> Option<&'static str> {
    match action {
        "review_requirement" => Some("Review the recorded requirement."),
        "consider_another_release" => Some("Consider a different release for this edit."),
        "supply_project_input" => Some("Supply the project input identified by the check."),
        "retry" => Some("Run the audit again to retry this check."),
        "retry_after_provider_recovers" => Some("Retry the check after the provider recovers."),
        "none_available" => None,
        _ => Some("Scan could not interpret the next step supplied by the service."),
    }
}
