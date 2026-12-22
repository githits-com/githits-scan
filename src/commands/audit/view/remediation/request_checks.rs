//! Select request evidence relevant to a proposed action.
use super::Change;
use crate::api::audit::{
    remediation::{
        reasons::Request,
        request_checks::{Clause, RequestCheck},
    },
    wire::Coordinate,
};

pub(super) fn retained(checks: Vec<RequestCheck>, changes: &[Change]) -> Vec<RequestCheck> {
    checks
        .into_iter()
        .filter_map(|mut check| {
            if check.result != "matched" {
                return Some(check);
            }
            let joint = linked_changes(&check, changes);
            check.clauses = std::mem::take(&mut check.clauses)
                .into_iter()
                .filter(|clause| {
                    qualified(clause)
                        || clause.effective_membership.reason.is_some()
                        || !matches!(clause.conditions.as_deref(), Some([]))
                        || (joint && replacement(&check, clause).is_some())
                })
                .collect();
            (!check.clauses.is_empty()).then_some(check)
        })
        .collect()
}

/// Whether this matched check connects two unambiguous proposed changes in its file.
pub(in crate::commands::audit) fn linked_changes(check: &RequestCheck, changes: &[Change]) -> bool {
    let Some(owner_version) = check.owner.version.as_deref() else {
        return false;
    };
    let mut changes = changes
        .iter()
        .map(|change| &change.data)
        .filter(|change| change.paths.contains(&check.path));
    let mut requesters = changes
        .clone()
        .filter(|change| change.name == check.owner.name && change.target_version == owner_version);
    let Some(requester) = requesters.next() else {
        return false;
    };
    // The owner has no registry. A second registry would make this match ambiguous.
    if requesters.any(|other| other.registry != requester.registry) {
        return false;
    }
    let Coordinate {
        registry,
        name,
        version,
        ..
    } = &check.target;
    if &requester.registry == registry
        && &requester.name == name
        && &requester.target_version == version
    {
        return false;
    }
    changes.any(|change| change.matches_target(&check.target))
}

/// The recorded requirement and range proved by a matched replacement release clause.
pub(in crate::commands::audit) fn replacement<'a>(
    check: &RequestCheck,
    clause: &'a Clause,
) -> Option<(&'a Request, &'a str)> {
    let request = &clause.request;
    let range = request.requested_requirement.as_deref()?;
    (!range.trim().is_empty()
        && request.basis == "exact_parent"
        && request.owner_role == "third_party"
        && request.requirement_status == "recorded"
        && request.owner == check.owner
        && request.path == check.path
        && !qualified(clause)
        && clause.effective_membership.strength.as_deref() == Some("required"))
    .then_some((request, range))
}

/// Whether a clause qualifies the aggregate matched result.
pub(in crate::commands::audit) fn qualified(clause: &Clause) -> bool {
    clause.effective_membership.status != "matched"
        || !matches!(
            clause.effective_membership.strength.as_deref(),
            Some("required" | "preference")
        )
        || clause.participation.status != "required"
        || clause.binding.as_deref() != Some("bound")
        || clause.declaration_capture.as_deref() != Some("complete")
}
