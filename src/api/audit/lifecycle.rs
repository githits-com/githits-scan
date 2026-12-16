//! Source-qualified native events, independent checks and retained warning evidence.
use serde::{Deserialize, Serialize};

use super::wire::{Additional, Coordinate, nullable};

#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct Lifecycle {
    #[serde(flatten, skip_serializing)]
    pub _additional: Additional,
    pub findings: Vec<Event>,
    pub retained_warnings: Vec<Warning>,
    pub coverage: Coverage,
    pub unknowns: Vec<Unknown>,
    pub content_safety: ContentSafety,
    #[serde(
        default,
        deserialize_with = "super::wire::optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub upstream_support: Option<Vec<super::support::SupportLine>>,
    #[serde(
        default,
        deserialize_with = "super::wire::optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub upstream_support_gap: Option<super::support::Gap>,
}

impl Lifecycle {
    pub(super) fn support_layout(&self, version: u64) -> bool {
        if version != super::SCHEMA_VERSION {
            return self.upstream_support.is_none() && self.upstream_support_gap.is_none();
        }
        let Some(lines) = &self.upstream_support else {
            return false;
        };
        // An exact target cannot have two assessments. Only the producer can resolve conflicts.
        let mut targets = std::collections::BTreeSet::new();
        lines.iter().all(|line| {
            line.status_evidence
                .as_ref()
                .is_none_or(|claims| !claims.is_empty())
                && line
                    .targets
                    .iter()
                    .all(|target| targets.insert((&line.subject, target)))
        })
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct Event {
    #[serde(flatten, skip_serializing)]
    pub _additional: Additional,
    pub registry: String,
    pub name: String,
    #[serde(deserialize_with = "nullable")]
    pub version: Option<String>,
    pub category: String,
    pub kind: String,
    pub scope: String,
    pub source: String,
    pub observations: Vec<Observation>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct Observation {
    #[serde(flatten, skip_serializing)]
    pub _additional: Additional,
    #[serde(deserialize_with = "nullable")]
    pub source_version: Option<String>,
    #[serde(deserialize_with = "nullable")]
    pub observed_at: Option<String>,
    #[serde(deserialize_with = "nullable")]
    pub reason: Option<String>,
    #[serde(deserialize_with = "nullable")]
    pub replacement: Option<String>,
    pub reason_codes: Vec<String>,
    pub affected: Vec<Reference>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct Reference {
    #[serde(flatten, skip_serializing)]
    pub _additional: Additional,
    pub coordinate: Coordinate,
    pub paths: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct Warning {
    #[serde(flatten, skip_serializing)]
    pub _additional: Additional,
    pub coordinate: Coordinate,
    pub paths: Vec<String>,
    pub classification: String,
    pub reason: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct Unknown {
    #[serde(flatten, skip_serializing)]
    pub _additional: Additional,
    pub coordinate: Coordinate,
    pub paths: Vec<String>,
    pub check: String,
    pub status: String,
    pub reason: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct Coverage {
    #[serde(flatten, skip_serializing)]
    pub _additional: Additional,
    pub deprecation: Facet,
    pub withdrawal: Facet,
    pub registry_archival: Facet,
    pub repository_archival: Facet,
}

impl Coverage {
    pub(crate) const fn facets(&self) -> [(&'static str, &Facet); 4] {
        [
            ("deprecation", &self.deprecation),
            ("withdrawal", &self.withdrawal),
            ("registry_archival", &self.registry_archival),
            ("repository_archival", &self.repository_archival),
        ]
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct Facet {
    #[serde(flatten, skip_serializing)]
    pub _additional: Additional,
    pub candidates_count: u64,
    pub checked_count: u64,
    pub unknown_count: u64,
    pub not_collected_count: u64,
    pub not_collected_registries: Vec<String>,
    pub not_applicable_count: u64,
    pub not_applicable_registries: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct ContentSafety {
    #[serde(flatten, skip_serializing)]
    pub _additional: Additional,
    pub filtered: bool,
}
