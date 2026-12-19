//! Source-local recorded dependency evidence and screened request qualifiers.
use serde::{Deserialize, Serialize};

use super::remediation::{Owner, Trace};
use super::wire::{Additional, Coordinate, nullable};

#[derive(Debug, Deserialize, Serialize)]
pub(crate) struct Occurrence {
    #[serde(flatten, skip_serializing)]
    pub _additional: Additional,
    pub path: String,
    pub name: String,
    #[serde(deserialize_with = "nullable")]
    pub version: Option<String>,
    pub kind: String,
    #[serde(deserialize_with = "nullable")]
    pub coordinate: Option<Coordinate>,
    pub project_root: bool,
    #[serde(deserialize_with = "nullable")]
    pub dependency_coverage: Option<Coverage>,
}

#[derive(Debug, Deserialize, Serialize)]
pub(crate) struct Coverage {
    #[serde(flatten, skip_serializing)]
    pub _additional: Additional,
    pub state: String,
    pub reasons: Vec<String>,
}

#[derive(Debug, Deserialize, Serialize)]
pub(crate) struct Relation {
    #[serde(flatten, skip_serializing)]
    pub _additional: Additional,
    #[serde(deserialize_with = "nullable")]
    pub from_ref: Option<usize>,
    #[serde(deserialize_with = "nullable")]
    pub to_ref: Option<usize>,
    pub path: String,
    pub kind: String,
    pub basis: String,
    pub disposition: String,
    #[serde(
        default,
        deserialize_with = "known_context",
        skip_serializing_if = "Option::is_none"
    )]
    pub context: Option<RelationContext>,
    pub requests: Vec<Request>,
}

/// Retained context membership for joining source-local relationship endpoints.
#[derive(Debug, Deserialize, Serialize)]
pub(crate) struct RelationContext {
    #[serde(flatten, skip_serializing)]
    _additional: Additional,
    /// Opaque identities for compatible Python arrivals.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub python_contexts: Vec<String>,
}

#[derive(Debug, Deserialize, Serialize)]
pub(crate) struct Request {
    #[serde(flatten, skip_serializing)]
    pub _additional: Additional,
    pub owner: Owner,
    pub owner_role: String,
    pub path: String,
    pub kind: String,
    #[serde(deserialize_with = "nullable")]
    pub requested_requirement: Option<String>,
    pub requirement_status: String,
    pub basis: String,
    #[serde(
        default,
        deserialize_with = "known_context",
        skip_serializing_if = "Option::is_none"
    )]
    pub context: Option<RequestContext>,
}

/// Screened request details needed to distinguish constraints from dependencies.
#[derive(Debug, Deserialize, Serialize)]
pub(crate) struct RequestContext {
    #[serde(flatten, skip_serializing)]
    _additional: Additional,
    /// Details of the authored requirement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request: Option<RequestQualification>,
}

/// Native declaration placement supplied by the service.
#[derive(Debug, Deserialize, Serialize)]
pub(crate) struct RequestQualification {
    #[serde(flatten, skip_serializing)]
    _additional: Additional,
    /// Recorded native declaration section.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub section: Option<String>,
}

// Older Scan readers ignored these open sections. Unfamiliar layouts also supply
// no usable context to this projection.
fn known_context<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Field<T> {
        Known(T),
        Extra(serde::de::IgnoredAny),
    }
    Ok(match Field::deserialize(d)? {
        Field::Known(value) => Some(value),
        Field::Extra(_) => None,
    })
}

impl Request {
    /// A pip constraint restricts a request already made by a dependency declaration.
    pub(crate) fn is_pip_constraint(&self) -> bool {
        self.context
            .as_ref()
            .and_then(|context| context.request.as_ref())
            .and_then(|request| request.section.as_deref())
            == Some("pip.constraints")
    }
}

/// Check that supplied endpoints address occurrences in the relation's own source.
pub(crate) fn relation_issue(trace: &Trace, relation: &Relation) -> Option<&'static str> {
    for index in [relation.from_ref, relation.to_ref].into_iter().flatten() {
        let Some(node) = trace.occurrences.get(index) else {
            return Some("relation_refs_unverified");
        };
        if node.path != relation.path {
            return Some("relation_source_unverified");
        }
    }
    None
}
