//! Checks possible from compact evidence, without reconstructing an inventory.
use std::collections::{BTreeMap, BTreeSet};

use super::{Assessment, Summary, metadata_gap};
use crate::api::audit::bundled::{Bundled, Group};
use crate::api::audit::report::{Data, Duplicate};
use crate::api::audit::wire::Coordinate;
use crate::api::upload::check_path;

type Warnings = BTreeSet<&'static str>;

pub(crate) fn assess(
    report: &crate::api::audit::Report,
    policy: &crate::config::Audit,
) -> Assessment {
    let r = &report.data;
    let mut unverified = Warnings::new();
    coverage(r, &mut unverified);
    counts(r, &mut unverified);
    attribution(r, &mut unverified);
    if r.lifecycle
        .as_ref()
        .is_some_and(|lifecycle| !super::lifecycle::verified(lifecycle, r.summary.dependencies))
    {
        unverified.insert("native lifecycle coverage or attribution is inconsistent");
    }
    if !super::remediation::verified(r) {
        unverified.insert(super::remediation::UNVERIFIED);
    }
    let bundled = r
        .bundled
        .as_ref()
        .map(|facts| assess_bundled(facts, policy, r.components.as_ref()));
    if bundled
        .as_ref()
        .is_some_and(|b| b.groups.iter().any(|g| !g.attributed))
    {
        unverified.insert("some bundled advisory matches could not be attributed to an archive and its input evidence");
    }
    let (component_gaps, actionable_component_gaps, component_findings) = r
        .components
        .as_ref()
        .map_or((false, false, false), |facts| {
            components(facts, policy, &mut unverified)
        });
    let incomplete = !unverified.is_empty()
        || has_gaps(r, true)
        || component_gaps
        || bundled.as_ref().is_some_and(|b| b.incomplete);
    let actionable_incomplete = !unverified.is_empty()
        || has_gaps(r, false)
        || actionable_component_gaps
        || bundled.as_ref().is_some_and(|b| b.actionable_incomplete);
    let summary = Summary {
        dependencies: r.summary.dependencies,
        vulnerabilities: r.findings.vulnerabilities.len() as u64,
        lifecycle: r.lifecycle.as_ref().map_or(0, |l| l.findings.len() as u64),
        retained_lifecycle_warnings: r
            .lifecycle
            .as_ref()
            .map_or(0, |l| l.retained_warnings.len() as u64),
        outdated: r.findings.outdated.len() as u64,
        duplicates: r.findings.duplicates.len() as u64,
    };
    let attention = actionable_incomplete
        || component_findings
        || r.findings
            .vulnerabilities
            .iter()
            .any(|finding| super::ignored(policy, &finding.advisory_id).is_none())
        || bundled
            .as_ref()
            .is_some_and(BundledAssessment::has_unignored_match)
        || summary.lifecycle != 0
        || summary.retained_lifecycle_warnings != 0
        || r.findings
            .deprecated
            .as_ref()
            .is_some_and(|rows| !rows.is_empty())
        || summary.outdated != 0
        || summary.duplicates != 0
        || !r.findings.manifest_lock_mismatches.is_empty();
    Assessment {
        summary,
        bundled,
        unverified,
        attention,
        incomplete,
        actionable_incomplete,
    }
}

fn components(
    facts: &crate::api::audit::components::Components,
    policy: &crate::config::Audit,
    warnings: &mut Warnings,
) -> (bool, bool, bool) {
    let mut ids = BTreeSet::new();
    let mut counts = (0_usize, 0_usize);
    let mut actionable = false;
    let mut findings = false;
    for row in &facts.rows {
        let id = row.observation.id.as_str();
        if id.trim().is_empty() || !ids.insert(id) {
            warnings.insert("component usages in the audit report have missing or repeated IDs");
        }
        counts.0 += row.findings.len();
        counts.1 += row.incomplete_checks.len();
        actionable |= row.incomplete_checks.iter().any(|gap| {
            super::component_attention(row, gap, policy) == crate::coverage::Attention::Actionable
        });
        findings |= row
            .findings
            .iter()
            .any(|finding| super::ignored_component(policy, finding).is_none());
    }
    if facts.rows.is_empty()
        || facts.summary.observations != facts.rows.len() as u64
        || (facts.summary.findings, facts.summary.gaps) != (counts.0 as u64, counts.1 as u64)
    {
        warnings.insert(
            "component findings or incomplete checks do not account for the reported usages",
        );
    }
    (counts.1 != 0, actionable, findings)
}

/// Local interpretation kept separate from producer archive and advisory facts.
pub(crate) struct BundledAssessment {
    pub groups: Vec<BundledGroup>,
    /// Actionability in the producer's archive-result order.
    pub archive_actionability: Vec<bool>,
    /// Every explicit bundled coverage gap contributes to the audit outcome.
    pub gaps_actionable: bool,
    pub incomplete: bool,
    pub actionable_incomplete: bool,
}

impl BundledAssessment {
    /// A valid match can warrant attention before the actual installation is known.
    pub(crate) fn has_unignored_match(&self) -> bool {
        self.groups.iter().any(|g| g.attributed && g.unignored != 0)
    }
}

/// Whether one group has a usable binding, with exact-ID local policy applied.
pub(crate) struct BundledGroup {
    pub attributed: bool,
    pub unignored: usize,
    pub ignores: Vec<crate::config::AdvisoryIgnore>,
}

// Archive evidence uses the assessed release. Display and selection keep
// the supplied target, including its original spelling and version.
fn supplier_coordinate(usage: &crate::api::audit::components::Observation) -> String {
    let Some(supplied) = &usage.version else {
        return usage.target.clone();
    };
    let version = usage.assessed_version.as_ref().unwrap_or(supplied);
    format!("{}@{version}", supplier_package(usage))
}

/// Canonical package subject shared by bundled attribution and support targets.
pub(crate) fn supplier_package(usage: &crate::api::audit::components::Observation) -> String {
    let Some(supplied) = &usage.version else {
        return usage.target.clone();
    };
    let target = usage
        .target
        .strip_suffix(&format!("@{supplied}"))
        .unwrap_or(&usage.target);
    match target.split_once(':') {
        Some(("pypi", name)) => format!("pypi:{}", super::pypi_name(name)),
        Some(("nuget", _)) => target.to_ascii_lowercase(),
        _ => target.to_owned(),
    }
}

fn assess_bundled(
    facts: &Bundled,
    policy: &crate::config::Audit,
    components: Option<&crate::api::audit::components::Components>,
) -> BundledAssessment {
    let ids = components.map(|c| {
        c.rows
            .iter()
            .map(|row| {
                (
                    row.observation.id.as_str(),
                    supplier_coordinate(&row.observation),
                )
            })
            .collect::<BTreeMap<_, _>>()
    });
    let groups = facts
        .groups
        .iter()
        .map(|group| assess_group(group, policy, ids.as_ref()))
        .collect();
    let c = &facts.coverage;
    let archive_actionability: Vec<_> = c
        .checked_artifacts
        .iter()
        .map(|a| !matches!(a.status.as_str(), "checked" | "unsupported"))
        .collect();
    let gaps_actionable = !c.gaps.is_empty();
    let actionable_incomplete = gaps_actionable || archive_actionability.contains(&true);
    let incomplete = actionable_incomplete
        || !c.unchecked_formats.is_empty()
        || c.checked_artifacts
            .iter()
            .any(|a| a.status == "unsupported");
    BundledAssessment {
        groups,
        archive_actionability,
        gaps_actionable,
        incomplete,
        actionable_incomplete,
    }
}

fn assess_group(
    group: &Group,
    policy: &crate::config::Audit,
    observations: Option<&BTreeMap<&str, String>>,
) -> BundledGroup {
    let ids: BTreeSet<_> = group
        .advisory_ids
        .iter()
        .filter(|id| !id.is_empty())
        .collect();
    let ignores: Vec<_> = ids
        .iter()
        .filter_map(|id| super::ignored(policy, id))
        .cloned()
        .collect();
    let attributed = ids.len() == group.advisory_ids.len()
        && ids.len() as u64 == group.advisory_count
        && archive_group_bound(group, observations);
    BundledGroup {
        attributed,
        unignored: ids.len() - ignores.len(),
        ignores,
    }
}

fn archive_group_bound(group: &Group, submitted: Option<&BTreeMap<&str, String>>) -> bool {
    if [
        &group.coordinate.name,
        &group.coordinate.registry,
        &group.coordinate.version,
        &group.platform,
        &group.artifact_path,
        &group.artifact_digest,
        &group.component,
        &group.component_version,
    ]
    .into_iter()
    .any(String::is_empty)
    {
        return false;
    }
    let inputs = group.inputs.as_deref().unwrap_or_default();
    let observations = group
        .component_observation_ids
        .as_deref()
        .unwrap_or_default();
    match group.scope.as_str() {
        "locked_artifact" => {
            observations.is_empty()
                && !inputs.is_empty()
                && inputs.iter().all(|i| check_path(&i.path).is_ok())
                && inputs
                    .iter()
                    .map(|i| (&i.path, &i.libc))
                    .collect::<BTreeSet<_>>()
                    .len()
                    == inputs.len()
        }
        "selected_component" => {
            let supplier = group.coordinate.to_string();
            inputs.is_empty()
                && distinct_nonempty(observations)
                && submitted.is_none_or(|ids| {
                    observations
                        .iter()
                        .all(|id| ids.get(id.as_str()) == Some(&supplier))
                })
        }
        _ => false,
    }
}

fn has_gaps(r: &Data, include_expected: bool) -> bool {
    let u = &r.unknowns;
    !u.vulnerabilities.is_empty()
        || u.metadata
            .iter()
            .any(|gap| !gap.deprecation_not_collected())
        || u.sources
            .iter()
            .any(|g| include_expected || !crate::coverage::source_limits_only(&g.reasons))
        || u.resolution.iter().any(|g| {
            include_expected
                || crate::coverage::resolution_attention(&g.reason)
                    == crate::coverage::Attention::Actionable
        })
        || u.excluded_dependencies
            .iter()
            .any(|g| include_expected || !crate::coverage::expected_exclusion(&g.reason))
        || r.coverage.vulnerabilities.checked_count != r.coverage.vulnerabilities.candidates_count
        || !r.coverage.vulnerabilities.unsupported_registries.is_empty()
        || r.lifecycle.as_ref().is_some_and(|l| !l.unknowns.is_empty())
        || r.coverage
            .deprecation
            .as_ref()
            .is_some_and(|c| c.metadata.unknown_count != 0)
        || metadata_gap(&r.coverage.outdated)
}

fn coverage(r: &Data, warnings: &mut Warnings) {
    let v = &r.coverage.vulnerabilities;
    let total = v
        .checked_count
        .checked_add(v.unknown_count)
        .and_then(|n| n.checked_add(v.unsupported_count));
    if v.candidates_count != r.summary.dependencies || total != Some(v.candidates_count) {
        warnings.insert("vulnerability coverage does not account for eligible packages");
    }
    let c = &r.coverage.outdated;
    let total = super::metadata_total(c);
    if c.candidates_count != r.summary.dependencies || total != Some(c.candidates_count) {
        warnings.insert("metadata coverage does not account for eligible packages");
    }
    if let Some(deprecation) = &r.coverage.deprecation {
        let c = &deprecation.metadata;
        let total = super::metadata_total(c)
            .and_then(|n| n.checked_add(deprecation.not_applicable_count.unwrap_or(0)));
        if c.candidates_count != r.summary.dependencies || total != Some(c.candidates_count) {
            warnings.insert("deprecation coverage does not account for eligible packages");
        }
    }
}

fn counts(r: &Data, warnings: &mut Warnings) {
    let s = &r.summary;
    let f = &r.findings;
    let sources: BTreeSet<_> = r.unknowns.sources.iter().map(|g| &g.path).collect();
    let excluded: BTreeSet<_> = r
        .unknowns
        .excluded_dependencies
        .iter()
        .map(|g| (&g.name, &g.version, &g.reason))
        .collect();
    let v = &r.coverage.vulnerabilities;
    let lifecycle = r.lifecycle.as_ref();
    let deprecated = r.findings.deprecated.as_ref().map(|rows| rows.len() as u64);
    let checks = v
        .unknown_count
        .checked_add(v.unsupported_count)
        .and_then(|n| n.checked_add(r.unknowns.metadata.len() as u64))
        .and_then(|n| n.checked_add(lifecycle.map_or(0, |l| l.unknowns.len() as u64)));
    if s.vulnerabilities != f.vulnerabilities.len() as u64
        || s.lifecycle != lifecycle.map(|l| l.findings.len() as u64)
        || s.retained_lifecycle_warnings != lifecycle.map(|l| l.retained_warnings.len() as u64)
        || s.deprecated != deprecated
        || s.outdated != f.outdated.len() as u64
        || s.duplicates != f.duplicates.len() as u64
        || s.manifest_lock_mismatches
            .is_some_and(|n| n != f.manifest_lock_mismatches.len() as u64)
        || s.incomplete_sources != sources.len() as u64
        || s.excluded_dependencies != excluded.len() as u64
        || checks != Some(s.incomplete_checks)
        || sources.len() != r.unknowns.sources.len()
        || excluded.len() != r.unknowns.excluded_dependencies.len()
    {
        warnings.insert("producer summary does not match report evidence");
    }
}

pub(super) fn distinct_nonempty(values: &[String]) -> bool {
    !values.is_empty()
        && values.iter().all(|value| !value.is_empty())
        && values.iter().collect::<BTreeSet<_>>().len() == values.len()
}

fn attribution(r: &Data, warnings: &mut Warnings) {
    let f = &r.findings;
    let u = &r.unknowns;
    let paths = f
        .vulnerabilities
        .iter()
        .map(|x| &x.paths)
        .chain(f.outdated.iter().map(|x| &x.paths))
        .chain(f.deprecated.iter().flatten().map(|x| &x.paths))
        .chain(u.vulnerabilities.iter().map(|x| &x.paths))
        .chain(u.metadata.iter().map(|x| &x.paths))
        .chain(u.excluded_dependencies.iter().map(|x| &x.paths));
    if paths.into_iter().any(|p| !distinct_nonempty(p))
        || u.sources.iter().any(|x| x.path.is_empty())
        || u.resolution.iter().any(|x| x.path.is_empty())
        || f.manifest_lock_mismatches
            .iter()
            .any(|x| x.path.is_empty() || x.declaration_path.is_empty())
    {
        warnings.insert("finding or gap file attribution is empty or repeated");
    }
    if u.resolution.iter().any(|x| {
        !requirement_valid(
            x.requirement_status.as_deref(),
            x.requested_requirement.as_deref(),
        )
    }) || f.manifest_lock_mismatches.iter().any(|x| {
        !requirement_valid(
            Some(&x.requirement_status),
            x.requested_requirement.as_deref(),
        )
    }) {
        warnings.insert("native requests or declarations lack a recorded requirement");
    }
    let groups: BTreeSet<_> = f
        .duplicates
        .iter()
        .map(|d| (&d.registry, &d.name))
        .collect();
    if groups.len() != f.duplicates.len() || f.duplicates.iter().any(|d| !duplicate_valid(d)) {
        warnings.insert("duplicate versions or requesting origins have inconsistent attribution");
    }
    // The native compact report deliberately omits the full inventory.
    let mut coordinates: BTreeSet<_> = f
        .vulnerabilities
        .iter()
        .map(|x| &x.coordinate)
        .chain(f.outdated.iter().map(|x| &x.coordinate))
        .chain(f.deprecated.iter().flatten().map(|x| &x.coordinate))
        .chain(u.vulnerabilities.iter().map(|x| &x.coordinate))
        .chain(u.metadata.iter().map(|x| &x.coordinate))
        .map(key)
        .collect();
    coordinates.extend(
        r.lifecycle
            .iter()
            .flat_map(super::lifecycle::coordinates)
            .map(key),
    );
    for d in &f.duplicates {
        coordinates.extend(
            d.versions
                .iter()
                .map(|v| (d.registry.as_str(), d.name.as_str(), v.version.as_str())),
        );
    }
    if coordinates.len() as u64 > r.summary.dependencies {
        warnings.insert("reported package coordinates exceed the dependency count");
    }
}

fn requirement_valid(status: Option<&str>, requirement: Option<&str>) -> bool {
    status != Some("recorded") || requirement.is_some_and(|r| !r.is_empty())
}

fn key(c: &Coordinate) -> (&str, &str, &str) {
    (&c.registry, &c.name, &c.version)
}

fn duplicate_valid(d: &Duplicate) -> bool {
    let versions: BTreeSet<_> = d.versions.iter().map(|v| &v.version).collect();
    if versions.len() < 2 || versions.len() != d.versions.len() {
        return false;
    }
    d.versions.iter().all(|v| {
        let paths: BTreeSet<_> = v.paths.iter().collect();
        let origin_paths: BTreeSet<_> = v.origins.iter().map(|o| &o.path).collect();
        distinct_nonempty(&v.paths)
            && paths == origin_paths
            && v.origins.iter().all(|o| {
                o.status != "recorded"
                    || (o.requester.is_some()
                        && o.requested_requirement
                            .as_ref()
                            .is_some_and(|s| !s.is_empty()))
            })
    }) && d.unattributed_requirements.iter().all(|u| {
        !u.path.is_empty()
            && (u.requirement_status != "recorded"
                || u.requested_requirement
                    .as_ref()
                    .is_some_and(|s| !s.is_empty()))
    })
}
