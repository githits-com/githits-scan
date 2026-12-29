//! Shared wording for project verification on selected and rejected actions.
use super::safe;
use crate::api::audit::remediation::{
    decisions::Cause,
    project_verification::{Edit, Outcome, PathChange, Reason, Scope, Verification},
    reasons::GoDirective,
    search::RejectedAction,
};
use crate::commands::audit::view::remediation::{Record, reasons::Reason as ChangeReason};
use serde::Serialize;
use serde_json::Value;

/// Explanation of a selected action's report evidence.
#[derive(Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::commands::audit) struct Explanation {
    pub summary: &'static str,
    pub details: Vec<String>,
}

pub(super) fn selected(record: &Record) -> Option<Explanation> {
    selected_with_npm_steps(record, false)
}

pub(super) fn compact_selected(record: &Record) -> Option<Explanation> {
    selected_with_npm_steps(record, true)
}

fn selected_with_npm_steps(record: &Record, shared: bool) -> Option<Explanation> {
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
        details: details(
            verification,
            &changes,
            |scope| shared && standard_npm_edit(record, scope),
            |scope, edit| {
                !scope.change_refs.iter().filter_map(|&index| record.changes.get(index))
                .flat_map(|change| change.reasons.iter().flatten())
                .any(|reason| matches!(reason, ChangeReason::GoDirective(go) if same_go_edit(edit, go)))
            },
        ),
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
        details(
            &action.project_verification,
            &changes,
            |_| false,
            |_, _| true,
        ),
    )
}

pub(super) fn path(verification: &Verification, changes: &[PathChange]) -> Explanation {
    Explanation {
        summary: summary(&verification.outcome),
        details: details(verification, &path_labels(changes), |_| false, |_, _| true),
    }
}

pub(super) fn has_standard_npm_edit(record: &Record) -> bool {
    record
        .project_verification
        .iter()
        .flat_map(|verification| &verification.scopes)
        .any(|scope| standard_npm_edit(record, scope))
}

pub(super) struct PeerConflicts<'a> {
    pub paths: &'a [String],
    pub message: &'a str,
    conflicts: Vec<&'a str>,
}

impl PeerConflicts<'_> {
    pub(super) fn summary(&self) -> String {
        format!(
            "{} existing peer conflicts can prevent updating {}. For example, {}. See --details for all peer requirements.",
            self.conflicts.len(),
            super::list(self.paths),
            safe(self.conflicts[0])
        )
    }
}

pub(super) fn long_peer_conflicts(record: &Record) -> impl Iterator<Item = PeerConflicts<'_>> {
    record
        .project_verification
        .iter()
        .flat_map(|verification| &verification.scopes)
        .filter(|scope| !scope.paths.is_empty())
        .flat_map(|scope| {
            scope
                .conditions
                .iter()
                .flatten()
                .map(move |condition| (&scope.paths, condition))
        })
        .filter_map(|(paths, condition)| {
            if condition.code != "npm_existing_peer_conflicts" {
                return None;
            }
            let conflicts: Vec<_> = condition
                .message
                .strip_prefix("Existing peer conflicts can stop npm install. ")?
                .strip_suffix('.')?
                .split(". ")
                .collect();
            (conflicts.len() > 3
                && conflicts
                    .iter()
                    .all(|line| line.contains(" requires ") && line.ends_with(" is installed")))
            .then_some(PeerConflicts {
                paths,
                message: &condition.message,
                conflicts,
            })
        })
}

fn standard_npm_edit(record: &Record, scope: &Scope) -> bool {
    let Some(reason) = scope
        .reason
        .as_ref()
        .filter(|reason| reason.code == "npm_recorded_requirements_checked")
    else {
        return false;
    };
    scope.edits.iter().flatten().any(|edit| edit.kind == "requirement")
        && scope.conditions.iter().flatten().any(standard_npm_override)
        && scope.change_refs.iter().filter_map(|&i| record.changes.get(i)).any(|change| {
            let change = &change.data;
            change.registry == "npm" && reason.message == format!("The recorded requirements and peers accept this edit. Run npm install and confirm the lockfile selects {} {}. Audit the result if npm selects a different version.", change.name, change.target_version)
        })
}

fn standard_npm_override(
    condition: &crate::api::audit::remediation::project_verification::Condition,
) -> bool {
    condition.code == "npm_direct_override"
        && condition.message
            == "If package.json pins this direct dependency in overrides, make the override agree with the new requirement before running npm install."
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

pub(super) fn explains_failure(verification: &Verification) -> bool {
    !matches!(verification.outcome, Outcome::Resolved) && has_details(verification)
}

pub(super) fn has_details(verification: &Verification) -> bool {
    !matches!(verification.outcome, Outcome::NotChecked)
        || verification.scopes.iter().any(|scope| {
            scope.edits.is_some()
                || scope.contexts.is_some()
                || scope.conditions.is_some()
                || scope.reason.as_ref().is_none_or(|reason| {
                    !routine_reason(scope, reason) || !reason_text(scope, reason).is_empty()
                })
        })
}

pub(super) const UV_UNVERIFIED: &str = "uv_recorded_project_unverified";
pub(super) const PYTHON_OVERRIDE: &str = "python_override_policy_not_in_manifest";

pub(super) fn selected_uv_notes(record: &Record) -> impl Iterator<Item = String> + '_ {
    record
        .project_verification
        .iter()
        .flat_map(|verification| &verification.scopes)
        .filter_map(uv_scope_note)
}

pub(super) fn uv_scope_note(scope: &Scope) -> Option<String> {
    let reason = scope.reason.as_ref()?;
    (reason.code == UV_UNVERIFIED).then(|| uv_note(scope.paths.iter().map(String::as_str)))
}

pub(super) fn uv_cause_note(cause: &Cause) -> Option<String> {
    if cause.reason != UV_UNVERIFIED {
        return None;
    }
    let source = cause.witness.get("source").and_then(|v| v.get("path"));
    let issue = cause.witness.get("issue").and_then(|v| v.get("path"));
    let paths = cause.witness.get("paths").and_then(Value::as_array);
    Some(uv_note(
        source
            .into_iter()
            .chain(issue)
            .chain(paths.into_iter().flatten())
            .filter_map(Value::as_str),
    ))
}

pub(super) fn uv_note<'a>(paths: impl IntoIterator<Item = &'a str>) -> String {
    use std::collections::BTreeSet;

    let mut locks = BTreeSet::new();
    let mut manifests = BTreeSet::new();
    for path in paths {
        let (directory, name) = path.rsplit_once('/').unwrap_or(("", path));
        match name {
            "uv.lock" => {
                locks.insert(directory);
            }
            "pyproject.toml" => {
                manifests.insert(directory);
            }
            _ => {}
        }
    }
    // A named lockfile identifies its expected sibling, even if the witness
    // also lists project files from other directories.
    let directory = match (locks.len(), manifests.len()) {
        (1, _) => locks.first(),
        (0, 1) => manifests.first(),
        _ => None,
    };
    let files = directory.map_or_else(
        || "the project's uv.lock to its pyproject.toml".into(),
        |directory| {
            let prefix = if directory.is_empty() {
                String::new()
            } else {
                format!("{}/", safe(directory))
            };
            format!("{prefix}uv.lock to {prefix}pyproject.toml")
        },
    );
    format!(
        "GitHits could not match {files}, so it did not check these updates against your project's own requirements. Upload both files together."
    )
}

fn scope_reason(scope: &Scope, reason: &Reason) -> Option<String> {
    if let Some(note) = uv_scope_note(scope) {
        return Some(note);
    }
    let message = match (reason.code.as_str(), reason_text(scope, reason)) {
        (_, "") => return None,
        ("cargo_virtual_workspace_policy_missing", "Cargo virtual workspace policy missing") => {
            "The service could not check the proposed changes because the Cargo virtual workspace settings were unavailable."
        }
        (PYTHON_OVERRIDE, "Python override policy not in manifest") => {
            "A version did not meet a requirement in the combination GitHits checked, and GitHits found no override that allows it."
        }
        (_, message) => message,
    };
    Some(safe(message))
}

/// The scope only repeats the standard wording for a missing override.
pub(super) fn routine_override(scope: &Scope) -> bool {
    scope.reason.as_ref().is_some_and(|reason| {
        reason.code == PYTHON_OVERRIDE
            && matches!(reason.next_action.as_deref(), None | Some("none_available"))
    })
}

fn routine_reason(scope: &Scope, reason: &Reason) -> bool {
    unchecked_reason(scope, reason)
        && matches!(reason.next_action.as_deref(), None | Some("none_available"))
}

fn unchecked_reason(scope: &Scope, reason: &Reason) -> bool {
    matches!(scope.outcome, Outcome::NotChecked) && reason.code == "whole_project_replay_not_run"
}

fn reason_text<'a>(scope: &Scope, reason: &'a Reason) -> &'a str {
    if !unchecked_reason(scope, reason) {
        return &reason.message;
    }
    // Older reports put the routine preamble and material caveats in one field.
    reason
        .message
        .strip_prefix("Audit recorded no whole-project replay for this action and source.")
        .unwrap_or(&reason.message)
        .trim()
}

pub(super) fn compact_copy_placements(line: &str) -> Option<String> {
    const START: &str = "The package manager may install a second copy of ";
    const END: &str = ". This placement was not checked.";
    let placements = line
        .strip_suffix(END)?
        .split(". This placement was not checked. ")
        .map(|part| part.strip_prefix(START))
        .collect::<Option<std::collections::BTreeSet<_>>>()?;
    (placements.len() > 1).then(|| {
        format!("The package manager may install additional copies of {}, with those placements unchecked.",
            placements.into_iter().collect::<Vec<_>>().join(", "))
    })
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
            "GitHits did not check whether this change works with the rest of your project."
        }
        Outcome::Unrecognized(_) => {
            "Scan could not interpret the service's project verification result."
        }
    }
}

fn details(
    verification: &Verification,
    changes: &[String],
    shared_npm: impl Fn(&Scope) -> bool,
    keep: impl Fn(&Scope, &Edit) -> bool,
) -> Vec<String> {
    verification
        .scopes
        .iter()
        .flat_map(|scope| {
            let covers_action = verification.scopes.len() == 1
                && scope.change_refs.len() == changes.len()
                && scope.outcome == verification.outcome;
            scope_lines(scope, changes, covers_action, shared_npm(scope), &keep)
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
        Outcome::NotChecked => "GitHits did not run the project check",
        Outcome::Unrecognized(_) => "Scan could not interpret the result",
    };
    format!("For {scoped_changes} in {source}, {result}.")
}

fn scope_lines(
    scope: &Scope,
    changes: &[String],
    covers_action: bool,
    shared_npm: bool,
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
            .filter(|condition| !shared_npm || !standard_npm_override(condition))
            .map(|condition| safe(&condition.message)),
    );
    if let Some(reason) = &scope.reason {
        let confirmed = scope.conditions.iter().flatten().any(|condition| {
            condition.code == "npm_recorded_manifest_requirement"
                && condition.message
                    == "Confirm that package.json still has the recorded requirement."
        });
        lines.extend((!shared_npm).then(|| scope_reason(scope, reason)).flatten());
        lines.extend(
            reason
                .next_action
                .as_deref()
                .filter(|action| !(shared_npm && confirmed && *action == "review_requirement"))
                .and_then(next_action)
                .map(str::to_owned),
        );
    }
    if matches!(
        scope.outcome,
        Outcome::Conflict | Outcome::Incomplete | Outcome::NotChecked
    ) && scope.reason.as_ref().is_none_or(|reason| {
        reason.message.is_empty()
            && reason.code != UV_UNVERIFIED
            && !unchecked_reason(scope, reason)
    }) {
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
