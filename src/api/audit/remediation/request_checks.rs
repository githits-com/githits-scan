//! Source-local request checks shared by recommendation and search evidence.

use serde::{Deserialize, Deserializer, Serialize, de};

use super::{Owner, reasons::Request};
use crate::api::audit::wire::{Additional, Coordinate, nullable, optional};

/// Decode supplied checks within either scope, retaining absent and empty separately.
pub(crate) fn decode<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Vec<RequestCheck>>, D::Error> {
    let checks = Vec::<RequestCheck>::deserialize(deserializer)?;
    if checks
        .iter()
        .flat_map(|check| &check.clauses)
        .any(|clause| {
            let membership = &clause.effective_membership;
            membership.reason.is_none() && membership.strength.is_none()
        })
    {
        return Err(de::Error::custom("invalid effective request membership"));
    }
    Ok(Some(checks))
}

/// A requirement check for one recorded package request.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct RequestCheck {
    /// Fields outside Scan's consumed subset.
    #[serde(flatten, skip_serializing)]
    pub(crate) _additional: Additional,
    /// The package that owns the request.
    pub(crate) owner: Owner,
    /// The path containing the request.
    pub(crate) path: String,
    /// The authored dependency name, which may be explicitly unavailable.
    #[serde(deserialize_with = "nullable")]
    pub(crate) dependency_name: Option<String>,
    /// The package coordinate checked for the request.
    pub(crate) target: Coordinate,
    /// The check result.
    pub(crate) result: String,
    /// The request clauses checked for this target.
    pub(crate) clauses: Vec<Clause>,
}

/// A recorded condition on a dependency request.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct Condition {
    /// Fields outside Scan's consumed subset.
    #[serde(flatten, skip_serializing)]
    pub(crate) _additional: Additional,
    /// The kind of condition.
    pub(crate) kind: String,
    /// The condition capture status.
    pub(crate) status: String,
    /// The condition expression, which may be explicitly unavailable.
    #[serde(deserialize_with = "nullable")]
    pub(crate) expression: Option<String>,
}

/// A clause and its membership and participation results.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct Clause {
    /// Fields outside Scan's consumed subset.
    #[serde(flatten, skip_serializing)]
    pub(crate) _additional: Additional,
    /// The request represented by this clause.
    pub(crate) request: Request,
    /// Binding evidence. Older archives did not retain this field.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub(crate) binding: Option<String>,
    /// Declaration capture. Older archives did not retain this field.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub(crate) declaration_capture: Option<String>,
    /// Recorded conditions. Older analyses do not establish whether there were any.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub(crate) conditions: Option<Vec<Condition>>,
    /// Membership result for the request.
    pub(crate) effective_membership: EffectiveMembership,
    /// Participation result for the request.
    pub(crate) participation: Participation,
}

/// Membership evidence for a request.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct EffectiveMembership {
    /// Fields outside Scan's consumed subset.
    #[serde(flatten, skip_serializing)]
    pub(crate) _additional: Additional,
    /// The membership result.
    pub(crate) status: String,
    /// The membership strength, when supplied.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub(crate) strength: Option<String>,
    /// The reason for the membership result, when supplied.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub(crate) reason: Option<String>,
}

/// Participation evidence for a request.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct Participation {
    /// Fields outside Scan's consumed subset.
    #[serde(flatten, skip_serializing)]
    pub(crate) _additional: Additional,
    /// The participation result.
    pub(crate) status: String,
}
