//! Evidence for the exact proposed releases, scoped to one recommendation.
use super::{Record, owner, safe};
use crate::api::audit::{
    remediation::{
        Change,
        reasons::Request,
        request_checks::{Clause, RequestCheck},
    },
    wire::Coordinate,
};
use crate::commands::audit::presentation::search;
use std::collections::BTreeSet;

pub(super) struct CargoPin<'a> {
    check: &'a RequestCheck,
    clause: &'a Clause,
    current: &'a str,
    name: &'a str,
}

impl CargoPin<'_> {
    pub(super) fn line(&self, change: &Change) -> String {
        format!(
            "Edit the {} pin in {} from {} to ={}.",
            safe(self.name),
            safe(&self.check.path),
            safe(self.current),
            safe(&change.target_version),
        )
    }

    fn covers(&self, clause: &Clause) -> bool {
        std::ptr::eq(self.clause, clause)
    }
}

// The service retains the original mismatched member pin on a proved edit.
pub(super) fn cargo_pin(record: &Record) -> Option<CargoPin<'_>> {
    let [change] = record.changes.as_slice() else {
        return None;
    };
    let change = &change.data;
    if change.registry != "crates" {
        return None;
    }
    let mut pins = record
        .request_checks
        .iter()
        .flatten()
        .filter(|check| check.result == "blocked" && change.matches_target(&check.target))
        .flat_map(|check| {
            check
                .clauses
                .iter()
                .filter_map(|clause| cargo_pin_clause(check, clause))
        });
    let pin = pins.next()?;
    pins.next().is_none().then_some(pin)
}

fn cargo_pin_clause<'a>(check: &'a RequestCheck, clause: &'a Clause) -> Option<CargoPin<'a>> {
    let request = &clause.request;
    let current = request.requested_requirement.as_deref()?;
    let name = request.dependency_name.as_deref()?;
    (request.owner_role == "project"
        && request.basis == "manifest"
        && request.requirement_status == "recorded"
        && request.path == check.path
        && request.owner == check.owner
        && clause.binding.as_deref() == Some("bound")
        && clause.participation.status == "required"
        && clause.effective_membership.status == "mismatched"
        && clause.effective_membership.strength.as_deref() == Some("required")
        && current.trim_start().starts_with('='))
    .then_some(CargoPin {
        check,
        clause,
        current,
        name,
    })
}

pub(super) struct Proof<'a> {
    check: &'a RequestCheck,
    request: &'a Request,
    range: &'a str,
}

impl Proof<'_> {
    pub(super) fn covers(&self, target: &Coordinate, path: &str, request: &Request) -> bool {
        &self.check.target == target && self.check.path == path && self.request == request
    }

    fn line(&self) -> String {
        let name = self
            .request
            .dependency_name
            .as_deref()
            .or(self.check.dependency_name.as_deref())
            .unwrap_or(&self.check.target.name);
        format!(
            "Checked together: {} requires {} {}, which {} satisfies [{}].",
            owner(
                &self.request.owner.name,
                self.request.owner.version.as_deref()
            ),
            safe(name),
            safe(self.range),
            safe(&self.check.target.to_string()),
            safe(&self.check.path)
        )
    }
}

pub(super) fn proofs(record: &Record) -> Vec<Proof<'_>> {
    record
        .request_checks
        .iter()
        .flatten()
        .filter(|check| check.result == "matched" && linked_changes(check, record))
        .flat_map(|check| {
            check
                .clauses
                .iter()
                .filter_map(|clause| replacement(check, clause))
        })
        .collect()
}

fn linked_changes(check: &RequestCheck, record: &Record) -> bool {
    let Some(owner_version) = check.owner.version.as_deref() else {
        return false;
    };
    let mut changes = record
        .changes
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
    changes.any(|change| {
        &change.registry == registry && &change.name == name && &change.target_version == version
    })
}

fn replacement<'a>(check: &'a RequestCheck, clause: &'a Clause) -> Option<Proof<'a>> {
    let request = &clause.request;
    let range = request.requested_requirement.as_deref()?;
    (!range.trim().is_empty()
        && request.basis == "exact_parent"
        && request.owner_role == "third_party"
        && request.requirement_status == "recorded"
        && request.owner == check.owner
        && request.path == check.path
        && clause.binding.as_deref() == Some("bound")
        && clause.declaration_capture.as_deref() == Some("complete")
        && clause.participation.status == "required"
        && clause.effective_membership.status == "matched"
        && clause.effective_membership.strength.as_deref() == Some("required"))
    .then_some(Proof {
        check,
        request,
        range,
    })
}

pub(super) fn lines(proofs: &[Proof<'_>]) -> Vec<String> {
    let mut seen = BTreeSet::new();
    proofs
        .iter()
        .map(Proof::line)
        .filter(|line| seen.insert(line.clone()))
        .collect()
}

pub(super) fn details(record: &Record, cargo_pin: Option<&CargoPin<'_>>) -> Vec<String> {
    let mut lines = Vec::new();
    let mut seen = BTreeSet::new();
    for check in record.request_checks.iter().flatten() {
        let mut clauses = check
            .clauses
            .iter()
            .filter(|clause| !cargo_pin.is_some_and(|pin| pin.covers(clause)))
            .filter(|clause| check.result != "matched" || clause_limits(clause))
            .peekable();
        if clauses.peek().is_none() && (check.result == "matched" || !check.clauses.is_empty()) {
            continue;
        }
        let mut block = vec![format!(
            "Dependency check for {} [{}]: {}.",
            safe(&check.target.to_string()),
            safe(&check.path),
            search::request_check_result(&check.result),
        )];
        block.extend(clauses.map(|clause| qualified_clause_line(clause, &check.target)));
        if seen.insert(block.clone()) {
            lines.extend(block);
        }
    }
    lines
}

fn qualified_clause_line(clause: &Clause, target: &Coordinate) -> String {
    let mut line = search::request_clause(clause, target);
    let reason = clause
        .effective_membership
        .reason
        .as_deref()
        .and_then(search::known_cause);
    for qualification in [
        binding_limit(clause.binding.as_deref()),
        capture_limit(clause.declaration_capture.as_deref()),
    ]
    .into_iter()
    .flatten()
    .filter(|message| Some(*message) != reason)
    {
        line.push(' ');
        line.push_str(&super::sentence(super::capitalize(qualification.into())));
    }
    line
}

fn clause_limits(clause: &Clause) -> bool {
    clause.effective_membership.status != "matched"
        || !matches!(
            clause.effective_membership.strength.as_deref(),
            Some("required" | "preference")
        )
        || clause.participation.status != "required"
        || binding_limit(clause.binding.as_deref()).is_some()
        || capture_limit(clause.declaration_capture.as_deref()).is_some()
}

fn binding_limit(binding: Option<&str>) -> Option<&'static str> {
    match binding {
        Some("bound") => None,
        Some("possible") => search::request_cause("request_binding_not_established"),
        Some(_) => Some("Scan cannot interpret the supplied dependency binding; see JSON."),
        None => Some("The report does not say which dependency this requirement applies to."),
    }
}

fn capture_limit(capture: Option<&str>) -> Option<&'static str> {
    capture.map_or(
        Some("The report does not say whether the dependency declarations are complete."),
        search::declaration_capture,
    )
}
