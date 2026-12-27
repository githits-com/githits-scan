//! Only consumed reference bounds and scoped-negative prerequisites are checked here.
use std::collections::BTreeSet;

use crate::api::audit::{
    remediation::Reason,
    report::{Data, FixExplanation},
};

pub(crate) const UNVERIFIED: &str =
    "mitigation recommendation references or search domain are unverified";

/// Bind the optional explanations without affecting the other remediation evidence.
pub(crate) fn fix_explanations(
    report: &Data,
) -> Result<Option<Vec<FixExplanation<Vec<usize>>>>, ()> {
    let Some(rows) = &report.fix_explanations else {
        return Ok(None);
    };
    let mut seen = BTreeSet::new();
    rows.iter()
        .map(|row| {
            let finding_refs: Vec<usize> =
                serde_json::from_value(row.finding_refs.clone()).map_err(|_| ())?;
            if finding_refs.is_empty()
                || !finding_refs.is_sorted()
                || !finding_refs.iter().all(|&index| {
                    index < report.findings.vulnerabilities.len() && seen.insert(index)
                })
            {
                return Err(());
            }
            Ok(FixExplanation {
                finding_refs,
                reason: row.reason.clone(),
                message: row.message.clone(),
                next_step: row.next_step.clone(),
                facts: row.facts.clone(),
            })
        })
        .collect::<Result<Vec<_>, _>>()
        .map(Some)
}

pub(super) fn verified(report: &Data) -> bool {
    let Some(remediation) = &report.remediation else {
        return true;
    };
    let valid_ref = |&index: &usize| index < report.findings.vulnerabilities.len();
    let scoped_refs_valid = remediation
        .scope_causes
        .iter()
        .flatten()
        .filter_map(|scoped| scoped.scope.findings())
        .flatten()
        .all(valid_ref);
    let path_refs_valid = remediation
        .path_explanations
        .iter()
        .flatten()
        .flat_map(|path| &path.finding_refs)
        .all(valid_ref);

    scoped_refs_valid
        && path_refs_valid
        && remediation.recommendations.iter().all(|r| {
            r.finding_refs().all(valid_ref)
                && r.changes
                    .iter()
                    .flat_map(|c| c.reasons.iter().flatten())
                    .flat_map(|reason| match reason {
                        Reason::Advisory(data) => data.finding_refs.as_slice(),
                        _ => &[],
                    })
                    .all(valid_ref)
                && (r.outcome != "no_upgrade_path" || r.search_domain.is_some())
        })
}
