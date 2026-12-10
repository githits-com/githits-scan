//! Typed advisory evidence for code shipped inside package archives.
use serde::{Deserialize, Serialize};

use super::wire::{Additional, Coordinate, nullable, optional};

/// Bundled advisory groups and their archive-check coverage.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct Bundled {
    #[serde(flatten, skip_serializing)]
    pub _additional: Additional,
    /// Advisory matches tied to specific archives and shipped components.
    pub groups: Vec<Group>,
    /// Archive checks performed and any gaps reported by the producer.
    pub coverage: Coverage,
}

/// Advisory matches associated with one package archive and component version.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct Group {
    #[serde(flatten, skip_serializing)]
    pub _additional: Additional,
    /// Package release that supplied the archive.
    pub coordinate: Coordinate,
    /// Platform associated with this archive. Unrecognized values are retained.
    pub platform: String,
    /// Registry path identifying the archive.
    pub artifact_path: String,
    /// Producer-supplied digest identifying the archive.
    pub artifact_digest: String,
    /// Name of the component observed inside the archive.
    pub component: String,
    /// Version of the component observed inside the archive.
    pub component_version: String,
    /// Producer scope describing how the archive was selected.
    pub scope: String,
    /// Producer description of how the component was matched.
    pub match_basis: String,
    /// Paths inside the archive that provide component evidence.
    pub member_paths: Vec<String>,
    /// Uploaded files binding this group when the scope uses lockfile inputs.
    /// Omission differs from an explicitly empty binding list.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub inputs: Option<Vec<Input>>,
    /// Submitted component observations binding this group when selected directly.
    /// Omission differs from an explicitly empty binding list.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub component_observation_ids: Option<Vec<String>>,
    /// Advisory identifiers associated with this archive and component.
    pub advisory_ids: Vec<String>,
    /// Number of distinct advisory matches in this group.
    pub advisory_count: u64,
}

/// An uploaded file that identifies a locked archive.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct Input {
    #[serde(flatten, skip_serializing)]
    pub _additional: Additional,
    /// Repository-relative path of the identifying upload.
    pub path: String,
    /// libc variants recorded for this input. Unrecognized values are retained.
    pub libc: Vec<String>,
}

/// Requested platforms, checked archives, and archive-analysis gaps.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct Coverage {
    #[serde(flatten, skip_serializing)]
    pub _additional: Additional,
    /// Platforms requested for the audit, or `None` when unrestricted.
    #[serde(deserialize_with = "nullable")]
    pub requested_platforms: Option<Vec<String>>,
    /// Platforms represented by available archive checks.
    pub supported_platforms: Vec<String>,
    /// Per-archive results, including partial and unsupported checks.
    pub checked_artifacts: Vec<CheckedArtifact>,
    /// npm lockfile formats whose archive selections were not verified.
    pub unchecked_formats: Vec<String>,
    /// Archive checks that were incomplete, unavailable, or not fully covered.
    pub gaps: Vec<Gap>,
}

/// Coverage status for a specific package archive.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct CheckedArtifact {
    #[serde(flatten, skip_serializing)]
    pub _additional: Additional,
    /// Package release that supplied the archive.
    pub coordinate: Coordinate,
    /// Platform associated with this archive. Unrecognized values are retained.
    pub platform: String,
    /// Registry path identifying the archive.
    pub artifact_path: String,
    /// Producer-supplied digest identifying the archive.
    pub artifact_digest: String,
    /// Producer coverage status. Unrecognized values are retained as unconfirmed.
    pub status: String,
}

/// A producer-reported gap in bundled archive checks.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct Gap {
    #[serde(flatten, skip_serializing)]
    pub _additional: Additional,
    /// Package release associated with the check when known.
    pub coordinate: Coordinate,
    /// Platform associated with the archive, when supplied.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub platform: Option<String>,
    /// Registry path identifying the archive, when supplied.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub artifact_path: Option<String>,
    /// Producer-supplied archive digest, when supplied.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub artifact_digest: Option<String>,
    /// Name of the archive check that has a gap.
    pub check: String,
    /// Producer reason for the gap.
    pub reason: String,
    /// Producer explanation of the gap.
    pub message: String,
    /// Action suggested by the producer.
    pub next_step: String,
    /// Time after which the gap may be retried, or `None` when not supplied.
    #[serde(deserialize_with = "nullable")]
    pub retry_at: Option<String>,
}
