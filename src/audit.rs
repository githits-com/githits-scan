//! Pure interpretation of native audit evidence, never an advisory or upgrade solver.
use crate::api::audit::components::{Finding, Gap, Row};
use crate::api::audit::wire::{AdvisoryCheckGap, MetadataCoverage};
use crate::coverage::Attention;
use std::collections::BTreeSet;

mod assessment;
pub(crate) mod dependency_context;
pub(crate) mod explain;
pub(crate) mod inventory;
mod lifecycle;
pub(crate) mod locations;
pub(crate) mod remediation;
pub(crate) mod saved;
#[cfg(test)]
mod test_support;
pub(crate) use assessment::{BundledAssessment, assess, supplier_package};

pub(crate) struct Summary {
    pub dependencies: u64,
    pub vulnerabilities: u64,
    pub lifecycle: u64,
    pub retained_lifecycle_warnings: u64,
    pub outdated: u64,
    pub duplicates: u64,
}

/// Exact, case-sensitive match on a reported main ID.
/// Package and bundled findings use only this rule; their aliases stay evidence.
pub(crate) fn ignored<'a>(
    policy: &'a crate::config::Audit,
    id: &str,
) -> Option<&'a crate::config::AdvisoryIgnore> {
    policy.ignore.iter().find(|ignore| ignore.id == id)
}

/// The only ignore rule for component findings. The service can rename a finding,
/// so an entry also matches a linked ID. When the finding names several CVEs,
/// only the main ID matches: a linked entry may cover just one of them.
pub(crate) fn ignored_component<'a>(
    policy: &'a crate::config::Audit,
    finding: &Finding,
) -> Option<&'a crate::config::AdvisoryIgnore> {
    let exact = ignored(policy, &finding.advisory_id);
    let linked = || finding.aliases.iter().chain(&finding.related_advisory_ids);
    let cves: BTreeSet<_> = std::iter::once(&finding.advisory_id)
        .chain(linked())
        .filter(|id| id.starts_with("CVE-"))
        .collect();
    if exact.is_some() || cves.len() > 1 {
        return exact;
    }
    linked().find_map(|id| ignored(policy, id))
}

/// Publisher diagnostics inherit an ignore only through one finding in this usage.
pub(crate) fn component_attention(
    row: &Row,
    gap: &Gap,
    policy: &crate::config::Audit,
) -> Attention {
    let gap = &gap.evidence;
    match (gap.check.as_str(), gap.reason.as_str()) {
        ("repository_advisories", "github_advisories_unavailable")
        | ("publisher_cve", "publisher_version_ranges_unavailable")
        | ("artifact_applicability", "artifact_scope_unproved") => Attention::Informational,
        (
            "publisher_fix",
            "publisher_product_fix_boundary_unproved"
            | "publisher_product_fix_not_published"
            | "publisher_product_fix_unproved",
        )
        | ("publisher_release", "publisher_release_disagreement")
            if linked_to_ignored_finding(row, gap, policy) =>
        {
            Attention::Informational
        }
        _ => Attention::Actionable,
    }
}

fn linked_to_ignored_finding(
    row: &Row,
    gap: &AdvisoryCheckGap,
    policy: &crate::config::Audit,
) -> bool {
    let Some(id) = gap
        .advisory_id
        .as_deref()
        .filter(|id| !id.trim().is_empty())
    else {
        return false;
    };
    // Count findings, since several evidence records can identify the same finding.
    let mut matches = row.findings.iter().filter(|finding| {
        finding.advisory_id == id || finding.evidence.iter().any(|e| e.advisory_id == id)
    });
    let Some(finding) = matches.next() else {
        return false;
    };
    matches.next().is_none() && ignored_component(policy, finding).is_some()
}

pub(crate) struct Assessment {
    pub summary: Summary,
    pub bundled: Option<BundledAssessment>,
    pub unverified: BTreeSet<&'static str>,
    pub attention: bool,
    pub incomplete: bool,
    pub actionable_incomplete: bool,
}

/// Whether outdated metadata remains unchecked.
pub(crate) const fn metadata_gap(c: &MetadataCoverage) -> bool {
    c.checked_count != c.candidates_count
        || c.unknown_count != 0
        || c.not_collected_count != 0
        || !c.not_collected_registries.is_empty()
}

fn metadata_total(c: &MetadataCoverage) -> Option<u64> {
    c.checked_count
        .checked_add(c.unknown_count)
        .and_then(|n| n.checked_add(c.not_collected_count))
}

#[cfg(test)]
mod tests;

// PyPI treats runs of dots, dashes and underscores as a single dash.
fn pypi_name(name: &str) -> String {
    name.split(['.', '-', '_'])
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("-")
        .to_ascii_lowercase()
}
