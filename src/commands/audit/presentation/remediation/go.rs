//! Go directive edits and mutually exclusive recommendations.

use std::collections::BTreeSet;

use crate::api::audit::remediation::Change;

use super::{ChangeView, Reason, Record, safe};

pub(super) fn directive_edits(change: &ChangeView, index: usize, record: &Record) -> String {
    let shared = record
        .project_verification
        .iter()
        .flat_map(|verification| &verification.scopes)
        .filter(|scope| scope.change_refs.contains(&index))
        .flat_map(|scope| scope.edits.iter().flatten());
    let mut edits = Vec::new();
    for reason in change.reasons.iter().flatten() {
        let Reason::GoDirective(edit) = reason else {
            continue;
        };
        let verified = shared
            .clone()
            .find(|authored| super::project_verification::same_go_edit(authored, edit));
        let (path, previous, proposed) = verified.map_or(
            (
                &edit.path,
                &edit.current_go_version,
                &edit.required_go_version,
            ),
            |authored| (&authored.path, &authored.previous, &authored.proposed),
        );
        let line = format!(
            " and set go {} in {} (currently go {}, required by {}@{})",
            safe(proposed),
            safe(path),
            safe(previous),
            safe(&edit.requester.name),
            safe(&edit.requester.version)
        );
        if !edits.contains(&line) {
            edits.push(line);
        }
    }
    edits.concat()
}

/// Identify competing Go writes using the report's change occurrences and target versions.
pub(in crate::commands::audit) fn choices<'a>(
    mut records: impl Iterator<Item = &'a Record> + Clone,
) -> Vec<String> {
    let mut choices = BTreeSet::new();
    while let Some(record) = records.next() {
        let competing = records
            .clone()
            .flat_map(|other| conflicting_changes(record, other));
        choices.extend(competing.map(|(change, other)| {
            format!(
                "Choose either {} {} or {} for the same module requirement.",
                safe(&change.name),
                safe(&change.target_version),
                safe(&other.target_version)
            )
        }));
    }
    choices.into_iter().collect()
}

fn conflicting_changes<'a>(
    record: &'a Record,
    other: &'a Record,
) -> impl Iterator<Item = (&'a Change, &'a Change)> {
    record
        .changes
        .iter()
        .map(|change| &change.data)
        .filter(|change| change.registry == "go" && !change.conflicting_target_versions.is_empty())
        .flat_map(move |change| {
            other
                .changes
                .iter()
                .map(|competing| &competing.data)
                .filter(move |competing| conflicting_write(change, competing))
                .map(move |competing| (change, competing))
        })
}

fn conflicting_write(change: &Change, competing: &Change) -> bool {
    let (Some(occurrences), Some(other_occurrences)) =
        (&change.occurrence_refs, &competing.occurrence_refs)
    else {
        return false;
    };
    competing.registry == change.registry
        && competing.name == change.name
        && change.target_version != competing.target_version
        && change
            .conflicting_target_versions
            .contains(&competing.target_version)
        && occurrences
            .iter()
            .any(|reference| other_occurrences.contains(reference))
}
