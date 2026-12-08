//! Whole-search obstacles, independent of selected-action checks and findings.
use super::added::Branch;
use super::project_verification::{PathChange, Verification};
use crate::api::audit::wire::{Additional, Coordinate, nullable, optional};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _};
use serde_json::Value;
use std::num::NonZeroU64;
/// Screened witness fields used by Scan's explanations.
pub(crate) mod witness;
use witness::{SearchWitness, Source};

/// An unavailable answer, observed work stop, or uninterpretable future kind.
/// Detailed payloads are boxed so a future-kind entry does not reserve a full witness.
#[derive(Debug, Clone)]
pub(crate) enum Detail {
    /// A search answer could not be obtained.
    Unavailable(Box<Unavailable>),
    /// Work stopped at a reported search stage.
    Stopped(Box<Stopped>),
    /// Evidence for an added dependency considered during the search.
    AddedDependency(Box<AddedDependency>),
    /// Project replay evidence for a rejected action and its own ordered changes.
    ProjectVerification(Box<RejectedAction>),
    /// An unfamiliar kind, without interpreting its payload.
    Unrecognized {
        /// The service kind, retained without interpreting its additional fields.
        kind: String,
    },
}
/// Consumed evidence for an unavailable search answer.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct Unavailable {
    #[serde(flatten, skip_serializing)]
    _additional: Additional,
    /// The operation whose answer is missing.
    pub operation: String,
    /// Producer-supplied causes, not inferred from plan limitations.
    pub reasons: Vec<String>,
    /// The affected source, request or candidate.
    pub witness: SearchWitness,
}
/// Consumed evidence for an observed search stop.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct Stopped {
    #[serde(flatten, skip_serializing)]
    _additional: Additional,
    /// The stage at which work stopped.
    pub stage: String,
    /// The producer-supplied reason.
    pub reason: String,
    /// Observed use, paired with the allowed count; never invented for deadlines.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub used: Option<u64>,
    /// The producer's positive limit, in its own counting unit.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub allowed: Option<NonZeroU64>,
    /// Coordinate and budget scope of the observed stop.
    pub witness: SearchWitness,
}

/// A candidate's new dependency request and the branch evidence retained by search.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct AddedDependency {
    #[serde(flatten, skip_serializing)]
    _additional: Additional,
    /// Candidate release and project source where it surfaced.
    pub witness: AddedDependencyWitness,
    /// Registry branch considered for this request.
    #[serde(rename = "added_dependency")]
    pub branch: Branch,
}

/// Candidate identity and source for an added-dependency search detail.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct AddedDependencyWitness {
    #[serde(flatten, skip_serializing)]
    _additional: Additional,
    /// The release considered by search, which the schema permits to be null.
    #[serde(deserialize_with = "nullable")]
    pub coordinate: Option<Coordinate>,
    /// The project source considered for that release.
    pub source: Source,
}

/// Exact rejected action from the v3 search, independent of the selected action.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct RejectedAction {
    #[serde(flatten, skip_serializing)]
    _additional: Additional,
    /// Ordered changes considered by the replay.
    pub changes: Vec<PathChange>,
    /// References into the original vulnerability inventory, retained in archives.
    pub finding_refs: Vec<usize>,
    /// Verdict and scope evidence for this rejected action.
    pub project_verification: Verification,
}

impl Detail {
    fn valid(&self) -> bool {
        match self {
            Self::Unavailable(d) => !d.reasons.is_empty(),
            Self::Stopped(d) => {
                d.used.is_some() == d.allowed.is_some()
                    && d.witness.coordinate.is_some()
                    && d.witness.budget_scope.is_some()
            }
            Self::ProjectVerification(d) => {
                !d.finding_refs.is_empty() && d.project_verification.valid(d.changes.len())
            }
            Self::AddedDependency(_) | Self::Unrecognized { .. } => true,
        }
    }
}
impl<'de> Deserialize<'de> for Detail {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let Value::Object(object) = Value::deserialize(d)? else {
            return Err(D::Error::custom("search detail must be an object"));
        };
        let Some(Value::String(kind)) = object.get("kind") else {
            return Err(D::Error::custom("search detail kind must be a string"));
        };
        let detail = match kind.as_str() {
            "unavailable" => Self::Unavailable(
                serde_json::from_value(Value::Object(object)).map_err(D::Error::custom)?,
            ),
            "stopped" => Self::Stopped(
                serde_json::from_value(Value::Object(object)).map_err(D::Error::custom)?,
            ),
            "added_dependency" => Self::AddedDependency(
                serde_json::from_value(Value::Object(object)).map_err(D::Error::custom)?,
            ),
            "project_verification" => Self::ProjectVerification(
                serde_json::from_value(Value::Object(object)).map_err(D::Error::custom)?,
            ),
            _ => Self::Unrecognized { kind: kind.clone() },
        };
        if !detail.valid() {
            return Err(D::Error::custom("invalid search detail relationships"));
        }
        Ok(detail)
    }
}
#[derive(Serialize)]
#[serde(tag = "kind")]
enum DetailRef<'a> {
    #[serde(rename = "unavailable")]
    Unavailable(&'a Unavailable),
    #[serde(rename = "stopped")]
    Stopped(&'a Stopped),
    #[serde(rename = "added_dependency")]
    AddedDependency(&'a AddedDependency),
    #[serde(rename = "project_verification")]
    ProjectVerification(&'a RejectedAction),
}
impl Serialize for Detail {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Unavailable(d) => DetailRef::Unavailable(d).serialize(s),
            Self::Stopped(d) => DetailRef::Stopped(d).serialize(s),
            Self::AddedDependency(d) => DetailRef::AddedDependency(d).serialize(s),
            Self::ProjectVerification(d) => DetailRef::ProjectVerification(d).serialize(s),
            Self::Unrecognized { kind } => {
                use serde::ser::SerializeMap as _;
                let mut object = s.serialize_map(Some(1))?;
                object.serialize_entry("kind", kind)?;
                object.end()
            }
        }
    }
}

#[cfg(test)]
mod tests;
