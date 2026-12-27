//! Checked effects and supporting evidence at their owning change.
use super::{joint::Proof, owner, request_requirement, safe};
use crate::api::audit::remediation::reasons::Request;
use crate::commands::audit::view::remediation::{Change, Finding, Record, reasons::Reason};
use serde::Serialize;
use std::collections::BTreeSet;

/// Selects concise report explanations or their supporting evidence.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::commands::audit) enum ReasonDetail {
    /// Show checked effects without a request inventory.
    Summary,
    /// Also show request evidence, unavailable and unknown reason states.
    Evidence,
}

/// A checked effect or an explicit reason-evidence gap.
#[derive(Serialize)]
pub(in crate::commands::audit) struct Explanation {
    /// Concise explanation owned by the changed package.
    pub summary: String,
    /// Supporting requests, included for detailed output.
    pub evidence: Vec<String>,
}

pub(super) fn explain(
    change: &Change,
    record: &Record,
    detail: ReasonDetail,
    proofs: &[Proof<'_>],
) -> Vec<Explanation> {
    let mut seen = BTreeSet::new();
    change
        .reasons
        .iter()
        .flatten()
        .filter_map(|r| explanation(r, change, record, detail, proofs))
        .filter(|r| seen.insert((r.summary.clone(), r.evidence.clone())))
        .collect()
}

fn explanation(
    reason: &Reason,
    change: &Change,
    record: &Record,
    detail: ReasonDetail,
    proofs: &[Proof<'_>],
) -> Option<Explanation> {
    let mut requests = Vec::new();
    let summary = match reason {
        Reason::Advisory { findings } => {
            if findings.is_empty() || redundant(findings, record, detail) {
                return None;
            }
            let changed = format!(
                "{}:{}@{}",
                change.data.registry, change.data.name, change.data.from_version
            );
            format!(
                "why: addresses {}",
                super::finding_names(findings, &[], &changed)
            )
        }
        Reason::Enables {
            dependency,
            path,
            original_requests,
            replacement_requests,
        } => {
            requests.extend(evidence("original request", original_requests, detail));
            let covered = |request: &Request| {
                proofs
                    .iter()
                    .any(|proof| proof.covers(dependency, path, request))
            };
            let remaining = replacement_requests
                .iter()
                .filter(|request| !covered(request));
            let target = safe(&dependency.to_string());
            let source = file(path, change);
            if !replacement_requests.is_empty() && replacement_requests.iter().all(covered) {
                format!("why: the current requested range excludes {target}{source}")
            } else {
                requests.extend(evidence("replacement request", remaining, detail));
                format!("why: accepts {target}, which the current requested range excludes{source}")
            }
        }
        Reason::Removes {
            dependency,
            path,
            original_requests,
        } => {
            requests.extend(evidence("original request", original_requests, detail));
            format!(
                "why: removes a route to {}{}",
                safe(&dependency.to_string()),
                file(path, change)
            )
        }
        Reason::Unavailable if detail == ReasonDetail::Evidence => {
            "The report does not include a checked explanation for this change.".into()
        }
        Reason::Unknown { code } if detail == ReasonDetail::Evidence => {
            super::super::search::reported_reason(code)
        }
        // The Go directive appears in the action itself.
        Reason::GoDirective(_) | Reason::Unavailable | Reason::Unknown { .. } => return None,
    };
    Some(Explanation {
        summary,
        evidence: requests,
    })
}
fn redundant(findings: &[Finding], record: &Record, detail: ReasonDetail) -> bool {
    detail == ReasonDetail::Summary
        && record.changes.len() == 1
        && findings.iter().collect::<BTreeSet<_>>() == record.addressed_findings.iter().collect()
}
fn file(path: &str, change: &Change) -> String {
    if change.data.paths.len() == 1 && change.data.paths[0] == path {
        String::new()
    } else {
        format!(" [{}]", safe(path))
    }
}
fn evidence<'a>(
    label: &str,
    requests: impl IntoIterator<Item = &'a Request>,
    detail: ReasonDetail,
) -> Vec<String> {
    if detail != ReasonDetail::Evidence {
        return Vec::new();
    }
    requests
        .into_iter()
        .map(|request| {
            format!(
                "{label}: {} {} [{}]",
                owner(&request.owner.name, request.owner.version.as_deref()),
                request_requirement(
                    request.dependency_name.as_deref(),
                    request.requested_requirement.as_deref(),
                    &request.requirement_status
                ),
                safe(&request.path)
            )
        })
        .collect()
}
