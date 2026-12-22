//! Evidence for the exact proposed releases, scoped to one recommendation.
use super::{Record, owner, safe};
use crate::api::audit::{
    remediation::{
        reasons::Request,
        request_checks::{Clause, RequestCheck},
    },
    wire::Coordinate,
};
use crate::commands::audit::presentation::search;
use crate::commands::audit::view::remediation::request_checks::{
    linked_changes, qualified, replacement,
};
use std::collections::BTreeSet;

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
        .filter(|check| check.result == "matched" && linked_changes(check, &record.changes))
        .flat_map(|check| {
            check.clauses.iter().filter_map(|clause| {
                let (request, range) = replacement(check, clause)?;
                Some(Proof {
                    check,
                    request,
                    range,
                })
            })
        })
        .collect()
}

pub(super) fn lines(proofs: &[Proof<'_>]) -> Vec<String> {
    let mut seen = BTreeSet::new();
    proofs
        .iter()
        .map(Proof::line)
        .filter(|line| seen.insert(line.clone()))
        .collect()
}

pub(super) fn details(record: &Record) -> Vec<String> {
    let mut lines = Vec::new();
    let mut seen = BTreeSet::new();
    for check in record.request_checks.iter().flatten() {
        let mut clauses = check
            .clauses
            .iter()
            .filter(|clause| check.result != "matched" || qualified(clause))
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
