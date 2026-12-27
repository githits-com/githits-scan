//! Native compact report projection; only useful evidence enters the shared output.
use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;

use super::super::Format;
use super::{
    Duplicate, DuplicateVersion, Finding, Issue, Issues, MissingRequest, Origin, Unattributed,
    View, add_issue, compact_issue, coordinate, coverage_issues, reason, reasons, reasons_with,
    report_issues,
};
use crate::api::audit::report::{Data, Requester, ResolutionGap, SourceGap, VulnerabilityGap};
use crate::api::audit::wire::{AdvisoryCheckGap, Coordinate};
use crate::audit::Assessment;
use crate::coverage::{self, Attention};

pub(super) fn populate(view: &mut View, r: &Data) {
    for f in &r.findings.vulnerabilities {
        let mut item = finding(&f.coordinate, &f.paths);
        item.advisory = Some(f.advisory_id.clone());
        item.title = f.summary.clone().filter(|s| !s.is_empty());
        item.severity = f
            .severity_score
            .map(|score| super::severity(score, f.severity_type.as_deref()));
        item.severity_score = f.severity_score;
        item.severity_type.clone_from(&f.severity_type);
        item.aliases.clone_from(&f.aliases);
        item.proposed_fixes.clone_from(&f.fixed_in_versions);
        item.verified_advisory_fixes
            .clone_from(&f.verified_remedies);
        item.malicious = f.malicious;
        view.vulnerabilities.push(item);
    }
    for f in &r.findings.outdated {
        let mut item = finding(&f.coordinate, &f.paths);
        item.latest = Some(f.latest_version.clone());
        item.change = Some(f.change_type.clone());
        item.routine_update.clone_from(&f.routine_update);
        view.outdated.push(item);
    }
    for d in &r.findings.duplicates {
        view.duplicates.push(Duplicate {
            package: format!("{}:{}", d.registry, d.name),
            versions: d
                .versions
                .iter()
                .map(|v| DuplicateVersion {
                    version: v.version.clone(),
                    files: v.paths.iter().cloned().collect(),
                    origins: v
                        .origins
                        .iter()
                        .map(|o| Origin {
                            file: o.path.clone(),
                            requester: o.requester.as_ref().map(requester),
                            requested_requirement: o.requested_requirement.clone(),
                            status: o.status.clone(),
                            attribution_basis: o.attribution_basis.clone(),
                        })
                        .collect(),
                })
                .collect(),
            unattributed_requirements: d
                .unattributed_requirements
                .iter()
                .map(|u| Unattributed {
                    file: u.path.clone(),
                    requester: requester(&u.requester),
                    requested_requirement: u.requested_requirement.clone(),
                    requirement_status: u.requirement_status.clone(),
                    target_status: u.target_status.clone(),
                })
                .collect(),
        });
    }
    view.manifest_lock_mismatches
        .clone_from(&r.findings.manifest_lock_mismatches);
    view.summary.manifest_lock_mismatches =
        (!view.manifest_lock_mismatches.is_empty()).then_some(view.manifest_lock_mismatches.len());
}

pub(super) fn attach_coverage_notes(view: &mut View, report: &Data) {
    let mut matched = BTreeMap::new();
    for row in &report.unknowns.vulnerabilities {
        for gap in &row.coverage_gaps {
            matched
                .entry(&row.coordinate)
                .or_insert_with(Vec::new)
                .push(gap);
        }
    }
    let malicious: BTreeSet<_> = report
        .findings
        .vulnerabilities
        .iter()
        .filter(|f| f.malicious)
        .map(|f| &f.coordinate)
        .collect();
    for finding in &report.findings.vulnerabilities {
        let Some(gaps) = matched.remove(&finding.coordinate) else {
            continue;
        };
        let pin = malicious.contains(&finding.coordinate);
        let compact = compact_coverage(&finding.coordinate, &gaps, pin);
        if !compact.is_empty() {
            view.compact_coverage_notes
                .insert(coordinate(&finding.coordinate), compact);
        }
        let mut seen = BTreeSet::new();
        let notes = gaps
            .into_iter()
            .flat_map(|gap| coverage_advice(&finding.coordinate, gap, pin))
            .filter(|text| !text.is_empty() && seen.insert(text.clone()))
            .collect();
        view.coverage_notes
            .insert(coordinate(&finding.coordinate), notes);
    }
}

fn compact_coverage(c: &Coordinate, gaps: &[&AdvisoryCheckGap], pin: bool) -> Vec<String> {
    let named = |gap: &&AdvisoryCheckGap| {
        gap.reason == "related_package_named" && gap.advisory_id.is_some()
    };
    let related: BTreeSet<_> = gaps
        .iter()
        .copied()
        .filter(named)
        .filter_map(|g| g.advisory_id.as_ref())
        .collect();
    if related.len() < 2 {
        return Vec::new();
    }
    let summary = format!(
        "{} name other packages. The service could not tell whether the affected code ships here.",
        super::super::presentation::list(related)
    );
    let mut seen = BTreeSet::new();
    std::iter::once(summary)
        .chain(gaps.iter().flat_map(|gap| {
            let [message, action] = coverage_advice(c, gap, pin);
            (!named(gap)).then_some(message).into_iter().chain([action])
        }))
        .filter(|text| !text.is_empty() && seen.insert(text.clone()))
        .collect()
}

fn coverage_advice(c: &Coordinate, gap: &AdvisoryCheckGap, malicious: bool) -> [String; 2] {
    use crate::commands::safe;
    let message = gap.message.trim();
    let action = gap.next_step.trim();
    // Only expand the generic npm advice. Preserve specific replacement guidance.
    if malicious
        && c.registry == "npm"
        && gap.check == "release_metadata"
        && gap.reason == "version_not_listed"
        && action == "Check your lockfile and cached copies."
        && message
            == format!(
                "A malware advisory affects {0} {1}. npm does not list {0} {1}.",
                c.name, c.version
            )
    {
        return [
            format!("Your lockfile still pins {} {}. npm no longer lists this version, but cached copies may still contain malware.", safe(&c.name), safe(&c.version)),
            "Replace the affected version and regenerate the lockfile. Remove cached copies of this version before reinstalling.".into()
        ];
    }
    [
        safe(&message.replace('\n', " ")),
        safe(&action.replace('\n', " ")),
    ]
}

fn requester(r: &Requester) -> String {
    r.version
        .as_ref()
        .map_or_else(|| r.name.clone(), |v| format!("{}@{v}", r.name))
}

fn finding(c: &Coordinate, paths: &[String]) -> Finding {
    Finding {
        package_name: format!("{}:{}", c.registry, c.name),
        package: coordinate(c),
        version: c.version.clone(),
        files: paths.iter().cloned().collect(),
        ..Finding::default()
    }
}

pub(super) fn issues(view: &View, r: &Data, a: &Assessment, format: Format) -> Vec<Issue> {
    let mut groups = Issues::new();
    let mut counted_vulnerability_issues = Vec::new();
    report_issues(a, &mut groups);
    for g in &r.unknowns.vulnerabilities {
        let issue = vulnerability_issue(g, format);
        // Matching samples do not establish that the unnamed IDs overlap.
        if issue.unnamed_advisory_count.is_some() {
            counted_vulnerability_issues.push(issue);
        } else {
            add_issue(&mut groups, issue);
        }
    }
    for g in &r.unknowns.metadata {
        add_issue(
            &mut groups,
            Issue {
                attention: if g.deprecation_not_collected() {
                    Attention::Informational
                } else {
                    Attention::Actionable
                },
                check: g.check.clone(),
                status: g.status.clone(),
                reason: g
                    .reason
                    .as_deref()
                    .map_or_else(String::new, |s| reason(s).into()),
                packages: BTreeSet::from([coordinate(&g.coordinate)]),
                registries: BTreeSet::from([g.coordinate.registry.clone()]),
                files: g.paths.iter().cloned().collect(),
                ..Issue::default()
            },
        );
    }
    for g in &r.unknowns.sources {
        source_gap(g, view.failed_composer_selection(&g.path), &mut groups);
    }
    for g in &r.unknowns.resolution {
        add_issue(&mut groups, resolution_issue(view, r, g));
    }
    for g in &r.unknowns.excluded_dependencies {
        let package = g
            .version
            .as_ref()
            .map_or_else(|| g.name.clone(), |v| format!("{}@{v}", g.name));
        add_issue(
            &mut groups,
            Issue {
                attention: coverage::exclusion_attention(&g.reason),
                summarize_coverage: g.reason == coverage::JSR_ADVISORIES,
                check: "package checks".into(),
                status: "excluded".into(),
                reason: coverage::exclusion_note(&g.reason)
                    .unwrap_or_else(|| reason(&g.reason))
                    .into(),
                packages: BTreeSet::from([package]),
                files: g.paths.iter().cloned().collect(),
                ..Issue::default()
            },
        );
    }
    if let Some(lifecycle) = &r.lifecycle {
        lifecycle_issues(lifecycle, &mut groups);
    }
    if let Some(c) = &r.coverage.deprecation {
        let metadata = &c.metadata;
        super::coverage_issue(
            "deprecation",
            metadata.checked_count,
            metadata
                .candidates_count
                .saturating_sub(c.not_applicable_count.unwrap_or(0)),
            metadata.unknown_count != 0,
            &mut groups,
        );
    }
    coverage_issues(
        &r.coverage.vulnerabilities,
        &r.coverage.outdated,
        &mut groups,
    );
    groups
        .into_values()
        .map(compact_issue)
        .chain(counted_vulnerability_issues)
        .collect()
}

fn vulnerability_issue(g: &VulnerabilityGap, format: Format) -> Issue {
    let mut advisories: BTreeSet<_> = g.advisory_ids.iter().cloned().collect();
    let mut unnamed_advisory_count = 0_u64;
    // Keep text and SARIF grouping based on the original issue-level IDs.
    let coverage_gaps = if format.includes_fact_json() {
        g.coverage_gaps.as_slice()
    } else {
        &[]
    };
    for gap in coverage_gaps {
        let named: BTreeSet<_> = gap
            .advisory_id
            .iter()
            .chain(gap.sample_advisory_ids.iter().flatten())
            .collect();
        // The producer count applies to this gap alone. IDs can overlap across gaps.
        let unnamed = gap
            .advisory_count
            .unwrap_or_default()
            .saturating_sub(named.len() as u64);
        unnamed_advisory_count = unnamed_advisory_count.saturating_add(unnamed);
        advisories.extend(named.into_iter().cloned());
    }
    Issue {
        check: g.check.clone(),
        status: g.status.clone(),
        reason: reasons_with(&g.reasons, |value| {
            if !format.includes_fact_json()
                && let Some(message) = crate::commands::evidence::cve_reason(value)
            {
                return message;
            }
            reason(value)
        }),
        packages: BTreeSet::from([coordinate(&g.coordinate)]),
        registries: BTreeSet::from([g.coordinate.registry.clone()]),
        files: g.paths.iter().cloned().collect(),
        advisories,
        unnamed_advisory_count: NonZeroU64::new(unnamed_advisory_count),
        ..Issue::default()
    }
}

fn resolution_issue(view: &View, r: &Data, g: &ResolutionGap) -> Issue {
    let attention = coverage::resolution_attention(&g.reason);
    let source = r.unknowns.sources.iter().find(|s| {
        (g.name.is_none() || (g.reason == "unmet_dependency" && g.requester.is_some()))
            && s.path == g.path
            && s.reasons.contains(&g.reason)
            && (!coverage::expected_git(&g.reason) || s.reasons.len() == 1)
            && s.reasons
                .iter()
                .all(|r| coverage::source_attention(r) == attention)
    });
    let (check, diagnostic) = source.map_or_else(
        || ("resolution", reason(&g.reason).into()),
        |s| ("dependency information", reasons(&s.reasons)),
    );
    let missing = missing_request(g);
    let replaced_by_platform = source.is_none()
        && g.required_path.is_none()
        && missing.is_none()
        && super::composer_platform::represents(&r.composer_platform, g);
    let replaced_by_selection = super::composer_advisory::Reason::from_wire(&g.reason).is_some()
        || (g.reason == "composer_assignment_unverified"
            && view.failed_composer_selection(&g.path));
    Issue {
        attention,
        details_only: coverage::composer_resolution_limit(&g.reason),
        display_packages: (replaced_by_platform || replaced_by_selection).then(BTreeSet::new),
        check: check.into(),
        status: "incomplete".into(),
        reason: diagnostic,
        required_files: g.required_path.iter().cloned().collect(),
        packages: if missing.is_some() {
            BTreeSet::new()
        } else {
            g.name.iter().cloned().collect()
        },
        missing_requests: missing.into_iter().collect(),
        files: BTreeSet::from([g.path.clone()]),
        ..Issue::default()
    }
}

fn source_gap(g: &SourceGap, filtered_selection: bool, groups: &mut Issues) {
    let (informational, actionable): (Vec<_>, Vec<_>) = g
        .reasons
        .iter()
        .cloned()
        .partition(|r| coverage::expected_source(r));
    let mut rows: Vec<_> = informational
        .iter()
        .map(|r| {
            (
                Attention::Informational,
                reason(r).to_owned(),
                r == coverage::DENO_INLINE_IMPORT_OWNERSHIP,
                r == coverage::DENO_URL_MODULES,
            )
        })
        .collect();
    if !actionable.is_empty() || g.reasons.is_empty() {
        let details_only = filtered_selection
            && !actionable.is_empty()
            && actionable.iter().all(|reason| {
                matches!(
                    reason.as_str(),
                    "unresolved_dependency" | "untargeted_requirement"
                )
            });
        rows.push((
            Attention::Actionable,
            reasons(&actionable),
            details_only,
            false,
        ));
    }
    for (attention, reason, details_only, summarize_coverage) in rows {
        add_issue(
            groups,
            Issue {
                attention,
                details_only,
                summarize_coverage,
                check: "dependency information".into(),
                status: "incomplete".into(),
                reason,
                files: BTreeSet::from([g.path.clone()]),
                ..Issue::default()
            },
        );
    }
}

fn lifecycle_issues(data: &crate::api::audit::lifecycle::Lifecycle, groups: &mut Issues) {
    for g in &data.unknowns {
        add_issue(
            groups,
            Issue {
                check: super::lifecycle_check(&g.check).into(),
                status: "unknown".into(),
                reason: super::lifecycle_reason(&g.reason).into(),
                packages: BTreeSet::from([coordinate(&g.coordinate)]),
                registries: BTreeSet::from([g.coordinate.registry.clone()]),
                files: g.paths.iter().cloned().collect(),
                ..Issue::default()
            },
        );
    }
}

fn missing_request(g: &ResolutionGap) -> Option<MissingRequest> {
    if g.reason != "unmet_dependency" {
        return None;
    }
    Some(MissingRequest {
        name: g.name.clone()?,
        requester: requester(g.requester.as_ref()?),
        requested_requirement: g.requested_requirement.clone(),
        requirement_status: g.requirement_status.clone(),
        kind: g.kind.clone(),
        requester_scope: g.requester_scope.clone(),
        conditions: g.context.clone().filter(|c| !c.is_empty()),
    })
}
