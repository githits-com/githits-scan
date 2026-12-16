//! Upstream schedules are separate from registry lifecycle events and their counts.
use serde::{Deserialize, Serialize};

use super::wire::{Additional, nullable, optional};

#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct SupportLine {
    #[serde(flatten)]
    pub subject: Subject,
    pub product: String,
    pub scope: String,
    pub line: String,
    pub status: String,
    #[serde(deserialize_with = "nullable")]
    pub ends_on: Option<String>,
    pub stale: bool,
    pub security_evidence: Vec<Dated>,
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub status_evidence: Option<Vec<Undated>>,
    pub gaps: Vec<Gap>,
    pub selected: Vec<Selection>,
    pub targets: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(untagged, try_from = "Identity")]
pub(crate) enum Subject {
    Package { registry: String, name: String },
    Repository { repository_url: String },
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct Selection {
    #[serde(flatten, skip_serializing)]
    _additional: Additional,
    pub version: String,
    pub paths: Vec<String>,
    pub component_ids: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct Dated {
    #[serde(flatten)]
    pub claim: Claim,
    pub ends_on: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct Undated {
    #[serde(flatten)]
    pub claim: Claim,
    pub status: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct Claim {
    pub source: String,
    pub authority: String,
    pub method: String,
    pub observed_at: String,
    #[serde(deserialize_with = "nullable")]
    pub revision: Option<String>,
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub r#override: Option<Override>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct Override {
    #[serde(flatten, skip_serializing)]
    _additional: Additional,
    pub author: String,
    pub reason: String,
    pub supersedes: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct Gap {
    #[serde(flatten, skip_serializing)]
    _additional: Additional,
    pub source: String,
    pub reason: String,
}

// Only identity fields are exclusive. Future facts on the enclosing line
// must not discard the entire completed audit.
#[derive(Deserialize)]
struct Identity {
    #[serde(default, deserialize_with = "optional")]
    registry: Option<String>,
    #[serde(default, deserialize_with = "optional")]
    name: Option<String>,
    #[serde(default, deserialize_with = "optional")]
    repository_url: Option<String>,
}

impl TryFrom<Identity> for Subject {
    type Error = &'static str;
    fn try_from(identity: Identity) -> Result<Self, Self::Error> {
        match (identity.registry, identity.name, identity.repository_url) {
            (Some(registry), Some(name), None) => Ok(Self::Package { registry, name }),
            (None, None, Some(repository_url)) => Ok(Self::Repository { repository_url }),
            _ => Err("expected one package or repository identity"),
        }
    }
}
