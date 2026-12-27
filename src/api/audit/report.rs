//! Common audit evidence and version-specific lifecycle or deprecation facts.
use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use super::routine::RoutineUpdate;
use super::wire::{
    Additional, AdvisoryCheckGap, Coordinate, MetadataCoverage, VulnerabilityCoverage, nullable,
    optional,
};

#[derive(Debug, Deserialize, Serialize)]
pub(crate) struct Data {
    #[serde(flatten, skip_serializing)]
    pub _additional: Additional,
    pub generated_at: String,
    #[serde(
        default,
        deserialize_with = "super::wire::optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub minimum_release_age_days: Option<u16>,
    pub summary: Summary,
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub lifecycle: Option<super::lifecycle::Lifecycle>,
    pub findings: Findings,
    #[serde(skip_deserializing, skip_serializing_if = "Option::is_none")]
    /// Optional v6 guidance retained by the version-aware report envelope.
    pub fix_explanations: Option<FixExplanationSection>,
    pub coverage: Coverage,
    pub unknowns: Unknowns,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub composer_platform: Vec<super::composer_platform::Platform>,
    #[serde(
        default,
        deserialize_with = "super::wire::optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub remediation: Option<super::remediation::Remediation>,
    #[serde(
        default,
        deserialize_with = "super::wire::optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub bundled: Option<super::bundled::Bundled>,
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub components: Option<super::components::Components>,
}

/// The optional section is stored as null in the archive if its shape was invalid.
#[derive(Debug, Serialize)]
#[serde(untagged)]
pub(crate) enum FixExplanationSection {
    /// Validly shaped rows in producer order.
    Rows(Vec<FixExplanation>),
    /// A supplied section could not be decoded.
    Malformed,
}

/// One service-authored explanation shared by a set of vulnerability findings.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct FixExplanation {
    #[serde(flatten, skip_serializing)]
    pub _additional: Additional,
    /// References into the report's vulnerability list.
    pub finding_refs: Vec<usize>,
    /// Open service reason.
    pub reason: String,
    /// Reader-facing explanation.
    pub message: String,
    /// Reader-facing action when the service has evidence for one.
    #[serde(deserialize_with = "nullable")]
    pub next_step: Option<String>,
    /// Open service facts, retained for machine consumers.
    pub facts: serde_json::Map<String, serde_json::Value>,
}

impl Data {
    /// Enforce the version-specific required evidence without defaulting missing checks.
    pub(super) fn valid_layout(&self, native: bool, compact: bool) -> bool {
        self.lifecycle.is_some() == native
            && self.summary.lifecycle.is_some() == native
            && self.summary.retained_lifecycle_warnings.is_some() == native
            && self.summary.deprecated.is_some() != native
            && self.findings.deprecated.is_some() != native
            && self.coverage.deprecation.is_some() != native
            && (!compact || self.remediation.is_some())
            && self
                .remediation
                .as_ref()
                .is_none_or(|r| r.valid_layout(compact))
    }
}

#[derive(Debug, Deserialize, Serialize)]
pub(crate) struct Summary {
    #[serde(flatten, skip_serializing)]
    pub _additional: Additional,
    pub dependencies: u64,
    pub vulnerabilities: u64,
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub lifecycle: Option<u64>,
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub retained_lifecycle_warnings: Option<u64>,
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub deprecated: Option<u64>,
    pub outdated: u64,
    pub duplicates: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_lock_mismatches: Option<u64>,
    pub excluded_dependencies: u64,
    pub incomplete_sources: u64,
    pub incomplete_checks: u64,
}

#[derive(Debug, Deserialize, Serialize)]
pub(crate) struct Coverage {
    #[serde(flatten, skip_serializing)]
    pub _additional: Additional,
    pub vulnerabilities: VulnerabilityCoverage,
    #[serde(
        default,
        deserialize_with = "legacy_deprecation",
        skip_serializing_if = "Option::is_none"
    )]
    pub deprecation: Option<DeprecationCoverage>,
    pub outdated: MetadataCoverage,
}

#[derive(Debug, Deserialize, Serialize)]
pub(crate) struct Findings {
    #[serde(flatten, skip_serializing)]
    pub _additional: Additional,
    pub vulnerabilities: Vec<Vulnerability>,
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub deprecated: Option<Vec<Deprecated>>,
    pub outdated: Vec<Outdated>,
    pub duplicates: Vec<Duplicate>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub manifest_lock_mismatches: Vec<ManifestLockMismatch>,
}

// V3 producers and archives may carry extra legacy deprecation fields. Only V4
// uses this facet, and its layout check rejects a missing or unparseable value.
fn legacy_deprecation<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<DeprecationCoverage>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Field {
        Coverage(DeprecationCoverage),
        Extra(serde::de::IgnoredAny),
    }
    Ok(match Field::deserialize(d)? {
        Field::Coverage(coverage) => Some(coverage),
        Field::Extra(_) => None,
    })
}

/// The version 2 deprecation facet also used by compact version 4 reports.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct DeprecationCoverage {
    #[serde(flatten)]
    pub metadata: MetadataCoverage,
    /// Versions for which the registry does not provide a deprecation signal.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub not_applicable_count: Option<u64>,
    /// Registries which reported deprecation as inapplicable.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional"
    )]
    pub not_applicable_registries: Option<Vec<String>>,
}

/// A legacy exact-coordinate deprecation warning, without native source classification.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct Deprecated {
    #[serde(flatten, skip_serializing)]
    _additional: Additional,
    /// The release affected by the registry warning.
    pub coordinate: Coordinate,
    /// The source files where this release was found.
    pub paths: Vec<String>,
    /// The producer-supplied warning.
    pub reason: String,
}

#[derive(Debug, Deserialize, Serialize)]
pub(crate) struct Vulnerability {
    #[serde(flatten, skip_serializing)]
    pub _additional: Additional,
    pub coordinate: Coordinate,
    pub paths: Vec<String>,
    pub advisory_id: String,
    pub aliases: Vec<String>,
    #[serde(deserialize_with = "nullable")]
    pub summary: Option<String>,
    #[serde(deserialize_with = "nullable")]
    pub severity_score: Option<f64>,
    #[serde(deserialize_with = "nullable")]
    pub severity_type: Option<String>,
    pub malicious: bool,
    pub fixed_in_versions: Vec<String>,
    pub verified_remedies: Vec<String>,
}

#[derive(Debug, Deserialize, Serialize)]
pub(crate) struct Outdated {
    #[serde(flatten, skip_serializing)]
    pub _additional: Additional,
    pub coordinate: Coordinate,
    pub paths: Vec<String>,
    pub latest_version: String,
    pub change_type: String,
    #[serde(
        default,
        deserialize_with = "super::wire::optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub routine_update: Option<RoutineUpdate>,
}

impl Outdated {
    pub(super) fn routine_update_valid(&self, minimum_release_age_days: Option<u16>) -> bool {
        let Some(update) = &self.routine_update else {
            return true;
        };
        let paths: BTreeSet<_> = self.paths.iter().collect();
        !update.paths.is_empty()
            && update.paths.iter().all(|path| paths.contains(path))
            && update.advice.matches_window(minimum_release_age_days)
    }
}

#[derive(Debug, Deserialize, Serialize)]
pub(crate) struct Duplicate {
    #[serde(flatten, skip_serializing)]
    pub _additional: Additional,
    pub registry: String,
    pub name: String,
    pub versions: Vec<DuplicateVersion>,
    pub unattributed_requirements: Vec<Unattributed>,
}

#[derive(Debug, Deserialize, Serialize)]
pub(crate) struct DuplicateVersion {
    #[serde(flatten, skip_serializing)]
    pub _additional: Additional,
    pub version: String,
    pub paths: Vec<String>,
    pub origins: Vec<Origin>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct Requester {
    #[serde(flatten, skip_serializing)]
    pub _additional: Additional,
    pub name: String,
    #[serde(deserialize_with = "nullable")]
    pub version: Option<String>,
}

#[derive(Debug, Deserialize, Serialize)]
pub(crate) struct Origin {
    #[serde(flatten, skip_serializing)]
    pub _additional: Additional,
    pub path: String,
    #[serde(deserialize_with = "nullable")]
    pub requester: Option<Requester>,
    #[serde(deserialize_with = "nullable")]
    pub requested_requirement: Option<String>,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attribution_basis: Option<String>,
}

#[derive(Debug, Deserialize, Serialize)]
pub(crate) struct Unattributed {
    #[serde(flatten, skip_serializing)]
    pub _additional: Additional,
    pub path: String,
    pub requester: Requester,
    #[serde(deserialize_with = "nullable")]
    pub requested_requirement: Option<String>,
    pub requirement_status: String,
    pub target_status: String,
}

#[derive(Debug, Deserialize, Serialize)]
pub(crate) struct Unknowns {
    #[serde(flatten, skip_serializing)]
    pub _additional: Additional,
    pub vulnerabilities: Vec<VulnerabilityGap>,
    pub metadata: Vec<MetadataGap>,
    pub sources: Vec<SourceGap>,
    pub resolution: Vec<ResolutionGap>,
    pub excluded_dependencies: Vec<Excluded>,
}

#[derive(Debug, Deserialize, Serialize)]
pub(crate) struct VulnerabilityGap {
    #[serde(flatten, skip_serializing)]
    pub _additional: Additional,
    pub coordinate: Coordinate,
    pub paths: Vec<String>,
    pub check: String,
    pub status: String,
    pub reasons: Vec<String>,
    pub advisory_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub coverage_gaps: Vec<AdvisoryCheckGap>,
}

#[derive(Debug, Deserialize, Serialize)]
pub(crate) struct MetadataGap {
    #[serde(flatten, skip_serializing)]
    pub _additional: Additional,
    pub coordinate: Coordinate,
    pub paths: Vec<String>,
    pub check: String,
    pub status: String,
    #[serde(deserialize_with = "nullable")]
    pub reason: Option<String>,
}

impl MetadataGap {
    /// Legacy deprecation collection limits, like native collection limits, are informational.
    pub(crate) fn deprecation_not_collected(&self) -> bool {
        self.check == "deprecation" && self.status == "not_collected"
    }
}

#[derive(Debug, Deserialize, Serialize)]
pub(crate) struct SourceGap {
    #[serde(flatten, skip_serializing)]
    pub _additional: Additional,
    pub path: String,
    pub reasons: Vec<String>,
}

#[derive(Debug, Deserialize, Serialize)]
pub(crate) struct ResolutionGap {
    #[serde(flatten, skip_serializing)]
    pub _additional: Additional,
    pub path: String,
    #[serde(deserialize_with = "nullable")]
    pub name: Option<String>,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requester: Option<Requester>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_requirement: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requirement_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "no_conditions")]
    pub context: Option<NativeConditions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requester_scope: Option<String>,
    #[serde(
        default,
        deserialize_with = "super::composer_advisory::contexts",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub declaration_contexts: Vec<super::composer_advisory::Context>,
}

#[derive(Debug, Deserialize, Serialize)]
pub(crate) struct Excluded {
    #[serde(flatten, skip_serializing)]
    pub _additional: Additional,
    pub name: String,
    #[serde(deserialize_with = "nullable")]
    pub version: Option<String>,
    pub paths: Vec<String>,
    pub reason: String,
}

/// Consumed native declaration/lock disagreement; opaque remediation text is ignored.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct ManifestLockMismatch {
    pub path: String,
    pub declaration_path: String,
    pub name: String,
    #[serde(deserialize_with = "nullable")]
    pub requested_requirement: Option<String>,
    pub requirement_status: String,
    pub locked_versions: Vec<String>,
    pub recorded_requirements: Vec<String>,
    pub declared_scope: String,
    pub recorded_scopes: Vec<String>,
    pub reason: String,
}

/// Known native conditions, retained as facts without inferring activation.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
pub(crate) struct NativeConditions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub marker: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requires_python: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub marker_unavailable: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub requested_extras: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dependency_group: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundler_source_pinned: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bun_bundled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paket_restriction: Option<NativeRestriction>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub(crate) struct NativeRestriction {
    pub syntax: String,
    pub expression: String,
}

impl NativeConditions {
    /// Whether the native context contains no consumed condition facts.
    pub(crate) fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

#[expect(
    clippy::ref_option,
    reason = "serde skip_serializing_if borrows the optional field"
)]
fn no_conditions(value: &Option<NativeConditions>) -> bool {
    value.as_ref().is_none_or(NativeConditions::is_empty)
}
