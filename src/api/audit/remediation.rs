//! Consumed recommendation facts; compact output and saved analysis have distinct projections.
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::wire::{Additional, Coordinate, nullable, optional};

/// Registry selection and advisory evidence for candidate additions.
pub(crate) mod added;
/// Compact decision evidence in producer versions 4 through 6.
pub(crate) mod decisions;
/// Evidence for whole-project replay of one exact action.
pub(crate) mod project_verification;
/// Checked reason DTOs used by recommendation changes.
pub(crate) mod reasons;
/// Source-local requirements checked against a specific target.
pub(crate) mod request_checks;
/// Typed search evidence consumed from recommendation details.
pub(crate) mod search;
/// The wire reason type attached to a recommendation change.
pub(crate) use reasons::Reason;

#[derive(Debug, Deserialize, Serialize)]
pub(crate) struct Remediation {
    #[serde(flatten, skip_serializing)]
    pub _additional: Additional,
    pub status: String,
    pub recommendations: Vec<Recommendation>,
    /// Unselected candidate paths retained by the compact planner.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub path_explanations: Option<Vec<decisions::Path>>,
    /// Observed stops and unavailable inputs affecting a wider search scope.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub scope_causes: Option<Vec<decisions::Scoped>>,
    pub trace: Trace,
    pub limits: Limits,
}

#[derive(Debug, Deserialize, Serialize)]
pub(crate) struct Recommendation {
    #[serde(flatten, skip_serializing)]
    pub _additional: Additional,
    pub subject: Coordinate,
    pub finding_refs: Vec<usize>,
    pub occurrence_refs: Vec<usize>,
    pub outcome: String,
    pub changes: Vec<Change>,
    /// Whole-project replay evidence retained for this exact recommendation.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub project_verification: Option<project_verification::Verification>,
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub blockers: Option<Vec<Blocker>>,
    /// Exact decision answers in compact remediation.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub causes: Option<Vec<decisions::Cause>>,
    /// Optional per-release advisory results for this action.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub advisory_checks: Vec<added::CheckedCoordinate>,
    pub checks: Checks,
    /// Requirements checked for this recommendation. Older reports can omit them.
    #[serde(
        default,
        deserialize_with = "request_checks::decode",
        skip_serializing_if = "Option::is_none"
    )]
    pub request_checks: Option<Vec<request_checks::RequestCheck>>,
    pub addressed_finding_refs: Vec<usize>,
    pub remaining_finding_refs: Vec<usize>,
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub remaining_occurrence_refs: Option<Vec<usize>>,
    pub limitations: Vec<String>,
    pub detail_status: String,
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub search_domain: Option<SearchDomain>,
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    /// Whether the whole search-detail collection survived output allocation.
    pub search_detail_status: Option<String>,
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    /// Whole-search obstacles, independent of selected-action checks.
    pub search_details: Option<Vec<search::Detail>>,
}

// These selected facts have identical meanings in the command's compact JSON.
// Explicit fields and skipped Additional prevent raw producer data escaping.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct Change {
    #[serde(flatten, skip_serializing)]
    pub _additional: Additional,
    pub registry: String,
    pub name: String,
    pub from_version: String,
    pub target_version: String,
    pub strategy: String,
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub occurrence_refs: Option<Vec<usize>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflicting_target_versions: Vec<String>,
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub availability_source: Option<String>,
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub prerelease_target: Option<bool>,
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub deprecated_target: Option<bool>,
    /// Optional checked explanations for the recommended change.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub reasons: Option<Vec<Reason>>,
    /// Checked branches for new dependency requests made by this change.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub added_dependencies: Option<Vec<added::Branch>>,
}

impl Change {
    /// Match the exact release proposed by this change.
    pub(crate) fn matches_target(&self, coordinate: &Coordinate) -> bool {
        (&self.registry, &self.name, &self.target_version)
            == (&coordinate.registry, &coordinate.name, &coordinate.version)
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct Blocker {
    #[serde(flatten, skip_serializing)]
    pub _additional: Additional,
    pub owner: Owner,
    pub owner_role: String,
    pub path: String,
    pub kind: String,
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub dependency_name: Option<String>,
    #[serde(deserialize_with = "nullable")]
    pub requested_requirement: Option<String>,
    pub requirement_status: String,
    pub basis: String,
    pub context: BTreeMap<String, serde_json::Value>,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub other_target_versions: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct Owner {
    #[serde(flatten, skip_serializing)]
    pub _additional: Additional,
    pub name: String,
    #[serde(deserialize_with = "nullable")]
    pub version: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct Checks {
    #[serde(flatten, skip_serializing)]
    pub _additional: Additional,
    pub release_availability: String,
    pub availability_source: String,
    pub withdrawal: String,
    pub advisories: String,
    pub requirements: String,
    pub preference_differences: u64,
    pub native_resolution: String,
    pub parent_search: String,
    pub catalog_freshness: String,
    pub prerelease_target: bool,
    pub deprecated_target: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct SearchDomain {
    #[serde(flatten, skip_serializing)]
    pub _additional: Additional,
    pub constraint_scope: String,
    pub release_scope: String,
    pub packages: Vec<SearchPackage>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct SearchPackage {
    #[serde(flatten, skip_serializing)]
    pub _additional: Additional,
    pub coordinate: Coordinate,
    pub versions: Vec<String>,
}

#[derive(Debug, Deserialize, Serialize)]
pub(crate) struct Trace {
    #[serde(flatten, skip_serializing)]
    pub _additional: Additional,
    pub status: String,
    pub occurrences: Vec<super::trace::Occurrence>,
    pub relations: Vec<super::trace::Relation>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct Limits {
    #[serde(flatten, skip_serializing)]
    pub _additional: Additional,
    pub reasons: Vec<String>,
    pub omitted_recommendations: u64,
    pub omitted_occurrences: u64,
    pub omitted_relations: u64,
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    /// Omitted search entries across recommendations and alternatives.
    pub omitted_search_details: Option<u64>,
    /// Scoped decisions omitted from a compact report.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub omitted_scope_causes: Option<u64>,
    /// Candidate paths omitted from a compact report.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub omitted_path_explanations: Option<u64>,
}

impl Recommendation {
    /// Vulnerabilities this candidate considers, addresses or leaves unresolved.
    pub(crate) fn finding_refs(&self) -> impl Iterator<Item = &usize> {
        self.finding_refs
            .iter()
            .chain(&self.addressed_finding_refs)
            .chain(&self.remaining_finding_refs)
    }

    /// Check that supplied project scopes address their containing changes.
    pub(super) fn project_verification_valid(&self) -> bool {
        self.project_verification
            .as_ref()
            .is_none_or(|verification| verification.valid(self.changes.len()))
    }

    /// Verify paired optional fields and whole-collection omission.
    pub(super) fn search_collection_valid(&self) -> bool {
        match (&self.search_detail_status, &self.search_details) {
            (None, None) => true,
            (Some(status), Some(details)) => status != "not_retained" || details.is_empty(),
            _ => false,
        }
    }
}

impl Remediation {
    /// Check fields that distinguish compact decisions from legacy recommendations.
    pub(super) fn valid_layout(&self, compact: bool) -> bool {
        self.path_explanations.is_some() == compact
            && self.scope_causes.is_some() == compact
            && self.limits.omitted_path_explanations.is_some() == compact
            && self.limits.omitted_scope_causes.is_some() == compact
            && self
                .scope_causes
                .iter()
                .flatten()
                .all(|scoped| scoped.scope.valid())
            && self
                .path_explanations
                .iter()
                .flatten()
                .all(decisions::Path::valid)
            && self.recommendations.iter().all(|r| {
                r.causes.is_some() == compact
                    && r.blockers.is_some() != compact
                    && (!compact || r.search_details.is_none())
                    && r.search_collection_valid()
            })
    }
}
