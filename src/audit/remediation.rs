//! Only consumed reference bounds and scoped-negative prerequisites are checked here.
use crate::api::audit::{remediation::Reason, report::Data};

pub(crate) const UNVERIFIED: &str =
    "mitigation recommendation references or search domain are unverified";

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
            r.finding_refs
                .iter()
                .chain(&r.addressed_finding_refs)
                .chain(&r.remaining_finding_refs)
                .all(valid_ref)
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
