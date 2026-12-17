//! Compact decisions retain their report-local scopes and exact witnesses.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::project_verification::{PathChange, Verification};
use crate::api::audit::wire::{Additional, optional};

/// One decisive answer, unavailable input, or observed stop.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct Cause {
    #[serde(flatten, skip_serializing)]
    _additional: Additional,
    /// Whether a check refuted the path, lacked an answer, or stopped.
    pub kind: String,
    /// The check or search stage.
    pub operation: String,
    /// The producer's reason for this result.
    pub reason: String,
    /// Screened operation-specific evidence.
    pub witness: Map<String, Value>,
    /// The action the service identified, if any.
    pub next_action: String,
}

/// A candidate the service could not verify or found blocked.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct Path {
    #[serde(flatten, skip_serializing)]
    _additional: Additional,
    /// Findings this candidate was evaluated against.
    pub finding_refs: Vec<usize>,
    /// Actual candidate edits and their inputs.
    pub changes: Vec<PathChange>,
    /// Whether the path was blocked or unverified.
    pub state: String,
    /// The decisive checks for this path.
    pub causes: Vec<Cause>,
    /// Project replay of these candidate changes, when supplied.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub project_verification: Option<Verification>,
}

impl Path {
    pub(super) fn valid(&self) -> bool {
        !self.finding_refs.is_empty()
            && !self.changes.is_empty()
            && !self.causes.is_empty()
            && self
                .project_verification
                .as_ref()
                .is_none_or(|v| v.valid(self.changes.len()))
    }
}

/// A decision that applies to search scope beyond a selected recommendation.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct Scoped {
    #[serde(flatten, skip_serializing)]
    _additional: Additional,
    /// The scope to which the check applies.
    pub scope: Scope,
    /// The reason this scope was incomplete.
    pub cause: Cause,
}

/// References to findings or an explicit wider report scope.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(untagged, deny_unknown_fields)]
pub(crate) enum Scope {
    /// References to individual vulnerability findings.
    Findings {
        /// Indices in the producer's vulnerability list.
        finding_refs: Vec<usize>,
    },
    /// A stop affecting the entire vulnerability search.
    Vulnerabilities {
        /// True when this applies to all vulnerability findings.
        all_vulnerability_findings: bool,
    },
    /// A stop affecting the report as a whole.
    Report {
        /// True when this applies to the whole report.
        report: bool,
    },
}

impl Scope {
    /// Report-local finding indices, when the producer supplied individual references.
    pub(crate) fn findings(&self) -> Option<&[usize]> {
        match self {
            Self::Findings { finding_refs } => Some(finding_refs),
            Self::Vulnerabilities { .. } | Self::Report { .. } => None,
        }
    }

    /// Check the three supported scope shapes.
    pub(super) const fn valid(&self) -> bool {
        match self {
            Self::Findings { finding_refs } => !finding_refs.is_empty(),
            Self::Vulnerabilities {
                all_vulnerability_findings,
            } => *all_vulnerability_findings,
            Self::Report { report } => *report,
        }
    }
}
