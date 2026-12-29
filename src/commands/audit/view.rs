//! Focused command results shared by human and JSON output, without wire telemetry.
use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;

use serde::Serialize;

use super::Format;
use crate::api::audit::report::{
    Deprecated, DeprecationCoverage, FixExplanation, ManifestLockMismatch, NativeConditions,
};
use crate::api::audit::routine::RoutineUpdate;
use crate::api::audit::{
    Report, bundled,
    wire::{Coordinate, MetadataCoverage, VulnerabilityCoverage},
};
use crate::audit::Assessment;
use crate::coverage::Attention;

pub(super) mod components;
pub(super) mod composer_advisory;
pub(super) mod composer_platform;
pub(super) mod remediation;
mod report;
pub(super) mod support;

pub(super) const INVALID_FIX_EXPLANATIONS: &str =
    "The report contains invalid fix explanation data, so Scan withheld the explanations.";

#[derive(Serialize)]
pub(super) struct View {
    #[serde(skip)]
    pub locations: crate::audit::locations::Locations,
    schema_version: u8,
    pub incomplete: bool,
    pub actionable_incomplete: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub analysis: Option<crate::audit::saved::Provenance>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub minimum_release_age_days: Option<u16>,
    pub summary: Summary,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skipped_components: Option<Vec<crate::audit::inventory::Skipped>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lifecycle: Option<crate::api::audit::lifecycle::Lifecycle>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deprecation_coverage: Option<DeprecationCoverage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deprecated: Option<Vec<Deprecated>>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub vulnerabilities: Vec<Finding>,
    /// Validated references into `vulnerabilities`, which retains producer order.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix_explanations: Option<Vec<FixExplanation>>,
    #[serde(skip)]
    pub coverage_notes: BTreeMap<String, Vec<CoverageNote>>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    dependency_copies: BTreeMap<String, Vec<crate::audit::dependency_context::Copy>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bundled: Option<Bundled>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub components: Option<components::Components>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub outdated: Vec<Finding>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub duplicates: Vec<Duplicate>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub manifest_lock_mismatches: Vec<ManifestLockMismatch>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub issues: Vec<Issue>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub composer_advisory_selection: BTreeMap<String, composer_advisory::Selection>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub composer_platform: Vec<composer_platform::Platform>,
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub manifests: BTreeSet<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub limitations: Vec<String>,
    #[serde(skip_serializing_if = "remediation::State::omitted")]
    pub remediation: remediation::State,
}

pub(super) struct CoverageNote {
    pub lines: [String; 2],
    pub group: Option<CoverageNoteGroup>,
}

pub(super) enum CoverageNoteGroup {
    RelatedPackage(String),
    CompetingManifests(String),
}

#[derive(Serialize)]
pub(super) struct CompactView {
    #[serde(flatten)]
    audit: View,
    #[serde(skip_serializing_if = "remediation::State::omitted")]
    remediation: remediation::CompactState,
}

impl View {
    pub(super) fn compact(mut self) -> CompactView {
        let remediation = std::mem::replace(&mut self.remediation, remediation::State::Unavailable);
        CompactView {
            audit: self,
            remediation: remediation.compact(),
        }
    }
}

#[derive(Serialize)]
pub(super) struct Bundled {
    pub groups: Vec<BundledMatch>,
    pub coverage: BundledCoverage,
    #[serde(skip)]
    pub coverage_incomplete: bool,
    #[serde(skip)]
    pub has_unignored_match: bool,
}

#[derive(Serialize)]
pub(super) struct BundledCoverage {
    requested_platforms: Option<Vec<String>>,
    supported_platforms: Vec<String>,
    pub checked_artifacts: Vec<ArchiveCheck<bundled::CheckedArtifact>>,
    pub unchecked_formats: Vec<String>,
    pub gaps: Vec<ArchiveCheck<bundled::Gap>>,
}

#[derive(Serialize)]
pub(super) struct ArchiveCheck<T> {
    #[serde(flatten)]
    pub facts: T,
    actionable: bool,
}

#[derive(Serialize)]
pub(super) struct BundledMatch {
    #[serde(flatten)]
    pub facts: bundled::Group,
    #[serde(skip)]
    pub unignored: usize,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub attribution_unverified: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ignored_advisories: Vec<crate::config::AdvisoryIgnore>,
}

impl Bundled {
    fn new(report: &Report, assessment: &Assessment) -> Option<Self> {
        let facts = report.data.bundled.as_ref()?;
        let assessed = assessment.bundled.as_ref()?;
        Some(Self {
            groups: facts
                .groups
                .iter()
                .zip(&assessed.groups)
                .map(|(facts, assessed)| BundledMatch {
                    facts: facts.clone(),
                    unignored: assessed.unignored,
                    attribution_unverified: !assessed.attributed,
                    ignored_advisories: assessed.ignores.clone(),
                })
                .collect(),
            coverage: BundledCoverage {
                requested_platforms: facts.coverage.requested_platforms.clone(),
                supported_platforms: facts.coverage.supported_platforms.clone(),
                checked_artifacts: facts
                    .coverage
                    .checked_artifacts
                    .iter()
                    .zip(&assessed.archive_actionability)
                    .map(|(facts, &actionable)| ArchiveCheck {
                        facts: facts.clone(),
                        actionable,
                    })
                    .collect(),
                unchecked_formats: facts.coverage.unchecked_formats.clone(),
                gaps: facts
                    .coverage
                    .gaps
                    .iter()
                    .map(|facts| ArchiveCheck {
                        facts: facts.clone(),
                        actionable: assessed.gaps_actionable,
                    })
                    .collect(),
            },
            coverage_incomplete: assessed.incomplete,
            has_unignored_match: assessed.has_unignored_match(),
        })
    }
}
#[derive(Serialize)]
pub(super) struct Summary {
    pub dependencies: u64,
    pub vulnerabilities: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ignored_vulnerabilities: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lifecycle: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retained_lifecycle_warnings: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deprecated: Option<u64>,
    pub outdated: u64,
    pub duplicates: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manifest_lock_mismatches: Option<usize>,
}
#[derive(Default, Serialize)]
pub(super) struct Finding {
    // Preserve the registry and name without parsing a display coordinate containing @.
    #[serde(skip)]
    pub package_name: String,
    #[serde(skip)]
    pub version: String,
    #[serde(skip)]
    pub support: Vec<String>,
    #[serde(skip)]
    pub update_warnings: Vec<String>,
    pub package: String,
    pub files: BTreeSet<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) coordinate: Option<Coordinate>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub advisory: Option<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub ignored: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ignore: Option<crate::config::AdvisoryIgnore>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub severity: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub severity_score: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub severity_type: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub proposed_fixes: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub verified_advisory_fixes: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub change: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub routine_update: Option<RoutineUpdate>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub malicious: bool,
}
#[derive(Serialize)]
pub(super) struct Duplicate {
    pub package: String,
    pub versions: Vec<DuplicateVersion>,
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub unattributed_requirements: BTreeSet<Unattributed>,
}
#[derive(Serialize)]
pub(super) struct DuplicateVersion {
    pub version: String,
    pub files: BTreeSet<String>,
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub origins: BTreeSet<Origin>,
}
#[derive(Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Origin {
    pub file: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requester: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requested_requirement: Option<String>,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attribution_basis: Option<String>,
}
#[derive(Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Unattributed {
    pub file: String,
    pub requester: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requested_requirement: Option<String>,
    pub requirement_status: String,
    pub target_status: String,
}
#[derive(Default, Serialize)]
pub(super) struct Issue {
    #[serde(rename = "actionable")]
    pub attention: Attention,
    #[serde(skip)]
    pub details_only: bool,
    #[serde(skip)]
    pub summarize_coverage: bool,
    #[serde(skip)]
    pub display_packages: Option<BTreeSet<String>>,
    #[serde(skip)]
    has_unnamed_human_row: bool,
    pub check: String,
    pub status: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub reason: String,
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub packages: BTreeSet<String>,
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub files: BTreeSet<String>,
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub required_files: BTreeSet<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub missing_requests: Vec<MissingRequest>,
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub advisories: BTreeSet<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unnamed_advisory_count: Option<NonZeroU64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package_count: Option<usize>,
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub registries: BTreeSet<String>,
}

impl Issue {
    pub(super) fn has_human_issue(&self) -> bool {
        self.has_unnamed_human_row
            || self
                .display_packages
                .as_ref()
                .is_none_or(|packages| !packages.is_empty())
    }

    pub(super) fn human_packages(&self) -> &BTreeSet<String> {
        self.display_packages.as_ref().unwrap_or(&self.packages)
    }
}

#[derive(Serialize)]
pub(super) struct MissingRequest {
    pub name: String,
    pub requester: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requested_requirement: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requirement_status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requester_scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub conditions: Option<NativeConditions>,
}

pub(super) fn coordinate(c: &Coordinate) -> String {
    c.to_string()
}

fn severity(score: f64, kind: Option<&str>) -> String {
    // Preserve source spelling in JSON independently of human severity labels.
    format!("{} {score}", kind.unwrap_or("score"))
}

pub(super) fn human_severity(score: Option<f64>, kind: Option<&str>) -> Option<String> {
    let score = score?;
    Some(match kind {
        Some("CVSS" | "CVSS_V2" | "CVSS_V3" | "CVSS_V4") => format!("CVSS {score}"),
        Some("SEVERITY_LABEL") => format!("estimated severity {score}"),
        None | Some("") => format!("severity {score}"),
        Some(source) => format!("severity {score}; source: {source}"),
    })
}

impl Finding {
    pub(super) fn human_severity(&self) -> Option<String> {
        human_severity(self.severity_score, self.severity_type.as_deref())
    }
}

type IssueKey = (
    Attention,
    String,
    String,
    String,
    BTreeSet<String>,
    BTreeSet<String>,
);
type Issues = BTreeMap<IssueKey, Issue>;

fn add_issue(groups: &mut Issues, mut issue: Issue) {
    let key = (
        issue.attention,
        issue.check.clone(),
        issue.status.clone(),
        issue.reason.clone(),
        issue.advisories.clone(),
        issue.files.clone(),
    );
    let group = groups.entry(key).or_default();
    group.has_unnamed_human_row |= issue.display_packages.is_none() && issue.packages.is_empty();
    if group.display_packages.is_some() || issue.display_packages.is_some() {
        group
            .display_packages
            .get_or_insert_with(|| group.packages.clone())
            .extend(
                issue
                    .display_packages
                    .take()
                    .unwrap_or_else(|| issue.packages.clone()),
            );
    }
    group.attention = issue.attention;
    group.details_only = issue.details_only;
    group.summarize_coverage = issue.summarize_coverage;
    group.check = issue.check;
    group.status = issue.status;
    group.reason = issue.reason;
    group.advisories = issue.advisories;
    group.registries.append(&mut issue.registries);
    group.packages.append(&mut issue.packages);
    group.files.append(&mut issue.files);
    group.required_files.append(&mut issue.required_files);
    group.missing_requests.append(&mut issue.missing_requests);
}
impl View {
    pub(super) fn attach_dependency_context(&mut self, data: &crate::api::audit::report::Data) {
        self.schema_version = 3;
        let context = crate::audit::dependency_context::for_findings(data);
        self.dependency_copies = context.rows;
        // The view preserves producer order when building vulnerability findings.
        for (finding, fact) in self
            .vulnerabilities
            .iter_mut()
            .zip(&data.findings.vulnerabilities)
            .filter(|(finding, _)| context.ambiguous_labels.contains(&finding.package))
        {
            finding.coordinate = Some(fact.coordinate.clone());
        }
    }

    pub(super) fn new(
        report: &Report,
        a: &Assessment,
        manifests: Vec<String>,
        policy: &crate::config::Audit,
        format: Format,
    ) -> Self {
        let s = &a.summary;
        let mut view = Self {
            locations: BTreeMap::new(),
            schema_version: 2,
            incomplete: a.incomplete,
            actionable_incomplete: a.actionable_incomplete,
            analysis: None,
            skipped_components: None,
            minimum_release_age_days: report.data.minimum_release_age_days,
            summary: Summary {
                dependencies: s.dependencies,
                vulnerabilities: s.vulnerabilities,
                ignored_vulnerabilities: None,
                lifecycle: report.data.lifecycle.as_ref().map(|_| s.lifecycle),
                retained_lifecycle_warnings: report
                    .data
                    .lifecycle
                    .as_ref()
                    .map(|_| s.retained_lifecycle_warnings),
                deprecated: report.data.summary.deprecated,
                outdated: s.outdated,
                duplicates: s.duplicates,
                manifest_lock_mismatches: None,
            },
            lifecycle: report.data.lifecycle.clone(),
            deprecated: report.data.findings.deprecated.clone(),
            deprecation_coverage: report.data.coverage.deprecation.clone(),
            vulnerabilities: Vec::new(),
            fix_explanations: None,
            coverage_notes: BTreeMap::new(),
            dependency_copies: BTreeMap::new(),
            bundled: Bundled::new(report, a),
            components: report
                .data
                .components
                .as_ref()
                .map(|facts| components::Components::new(facts, policy)),
            outdated: Vec::new(),
            duplicates: Vec::new(),
            manifest_lock_mismatches: Vec::new(),
            issues: Vec::new(),
            composer_advisory_selection: composer_advisory::collect(&report.data),
            composer_platform: report
                .data
                .composer_platform
                .iter()
                .map(|platform| composer_platform::Platform::new(platform, &manifests))
                .collect(),
            manifests: manifests.into_iter().collect(),
            limitations: coverage_notices(report),
            remediation: remediation::State::Unavailable,
        };
        report::populate(&mut view, &report.data);
        if matches!(format, Format::Text) {
            report::attach_coverage_notes(&mut view, &report.data);
        }
        view.issues = report::issues(&view, &report.data, a, format);
        for finding in &mut view.vulnerabilities {
            finding.ignore = finding
                .advisory
                .as_deref()
                .and_then(|id| crate::audit::ignored(policy, id))
                .cloned();
            finding.ignored = finding.ignore.is_some();
        }
        let ignored = view.vulnerabilities.iter().filter(|f| f.ignored).count();
        view.summary.ignored_vulnerabilities = (ignored != 0).then_some(ignored as u64);
        match crate::audit::remediation::fix_explanations(&report.data) {
            Ok(rows) => view.fix_explanations = rows,
            Err(()) => view.limitations.push(INVALID_FIX_EXPLANATIONS.into()),
        }
        view.remediation = remediation::State::new(report, a);
        support::attach(&mut view, &report.data);
        view
    }

    pub(super) fn failed_composer_selection(&self, path: &str) -> bool {
        self.composer_advisory_selection
            .get(path)
            .is_some_and(|group| group.filtered_pool_unsatisfied.is_some())
    }

    pub(super) fn tentative_composer_finding(
        &self,
        files: &BTreeSet<String>,
        malicious: bool,
    ) -> bool {
        !malicious
            && !files.is_empty()
            && files
                .iter()
                .all(|file| self.failed_composer_selection(file))
    }
}

fn compact_issue(mut issue: Issue) -> Issue {
    if matches!(issue.status.as_str(), "unsupported" | "not_collected")
        && issue.advisories.is_empty()
    {
        issue.package_count = Some(issue.packages.len());
        issue.packages.clear();
    }
    issue
}

fn report_issues(a: &Assessment, groups: &mut Issues) {
    for reason in &a.unverified {
        add_issue(
            groups,
            Issue {
                check: "report".into(),
                status: "unverified".into(),
                reason: (*reason).into(),
                ..Issue::default()
            },
        );
    }
}

fn coverage_issues(v: &VulnerabilityCoverage, outdated: &MetadataCoverage, groups: &mut Issues) {
    coverage_issue(
        "vulnerabilities",
        v.checked_count,
        v.candidates_count,
        v.checked_count != v.candidates_count,
        groups,
    );
    coverage_issue(
        "outdated",
        outdated.checked_count,
        outdated.candidates_count,
        crate::audit::metadata_gap(outdated),
        groups,
    );
}

fn coverage_issue(check: &str, checked: u64, total: u64, incomplete: bool, groups: &mut Issues) {
    if !incomplete {
        return;
    }
    // A package-specific explanation is more useful in the summary than a second
    // line counting the same incomplete checks. Keep totals in details and JSON.
    let details_only = check == "vulnerabilities"
        && total.checked_sub(checked)
            == Some(
                groups
                    .values()
                    .filter(|issue| issue.check == check && !issue.reason.is_empty())
                    .flat_map(|issue| &issue.packages)
                    .collect::<BTreeSet<_>>()
                    .len() as u64,
            );
    let reason = format!("the service completed {checked} of {total} package checks");
    add_issue(
        groups,
        Issue {
            details_only,
            check: check.into(),
            status: "incomplete".into(),
            reason,
            ..Issue::default()
        },
    );
}

fn coverage_notices(report: &Report) -> Vec<String> {
    let mut notices = Vec::new();
    let native_facets = report
        .data
        .lifecycle
        .iter()
        .flat_map(|l| l.coverage.facets());
    for (check, facet) in native_facets {
        let check = lifecycle_check(check);
        let uncollected_noun = if facet.not_collected_count == 1 {
            "dependency"
        } else {
            "dependencies"
        };
        let inapplicable_noun = if facet.not_applicable_count == 1 {
            "dependency"
        } else {
            "dependencies"
        };
        if facet.not_collected_count != 0 {
            notices.push(format!(
                "{check} was not collected for {} {uncollected_noun} ({}).",
                facet.not_collected_count,
                facet.not_collected_registries.join(", ")
            ));
        }
        if facet.not_applicable_count != 0 {
            notices.push(format!(
                "{check} does not apply to {} {inapplicable_noun} ({}); this is not a checked negative.",
                facet.not_applicable_count,
                facet.not_applicable_registries.join(", ")
            ));
        }
    }
    if let Some(coverage) = &report.data.coverage.deprecation {
        notices.extend(legacy_deprecation_notices(coverage));
    }
    notices
}

fn legacy_deprecation_notices(coverage: &DeprecationCoverage) -> impl Iterator<Item = String> + '_ {
    [
        (
            "were not collected for",
            coverage.metadata.not_collected_count,
            coverage.metadata.not_collected_registries.as_slice(),
        ),
        (
            "do not apply to",
            coverage.not_applicable_count.unwrap_or(0),
            coverage
                .not_applicable_registries
                .as_deref()
                .unwrap_or_default(),
        ),
    ]
    .into_iter()
    .filter(|(_, count, _)| *count != 0)
    .map(|(check, count, registries)| {
        let noun = if count == 1 {
            "dependency"
        } else {
            "dependencies"
        };
        format!(
            "Deprecation checks {check} {count} {noun} ({}).",
            registries.join(", ")
        )
    })
}

pub(super) fn lifecycle_check(value: &str) -> &'static str {
    match value {
        "deprecation" => "deprecation",
        "withdrawal" => "withdrawal",
        "registry_archival" => "registry archival",
        "repository_archival" => "repository archival",
        _ => "an unfamiliar lifecycle check",
    }
}

fn lifecycle_reason(value: &str) -> &'static str {
    match value {
        "lookup_failed" => "the service could not obtain the package metadata",
        "metadata_unavailable" => "the package metadata was unavailable",
        "native_evidence_unavailable" => {
            "the stored metadata does not include the native observation needed for this check"
        }
        _ => "the service supplied no recognized explanation for this outcome",
    }
}

fn reason(value: &str) -> &str {
    crate::commands::evidence::reason(value).unwrap_or(value)
}

fn reasons(values: &[String]) -> String {
    reasons_with(values, reason)
}

fn reasons_with(values: &[String], describe: impl Fn(&str) -> &str) -> String {
    values
        .iter()
        .map(|v| describe(v))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>()
        .join(", ")
}
