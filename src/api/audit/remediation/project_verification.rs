//! Service verdicts for the exact changes in one Audit action.
use crate::api::audit::wire::{Additional, Coordinate, optional};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Project replay outcome under the inputs represented by the report.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Outcome {
    /// Replay found a solution for the proposed changes.
    Resolved,
    /// Replay proved a conflict.
    Conflict,
    /// Replay lacked a prerequisite or did not finish covering the action.
    Incomplete,
    /// Whole-project replay was not reached.
    NotChecked,
    /// An unfamiliar service verdict, retained for machine consumers.
    #[serde(untagged)]
    Unrecognized(String),
}

/// Shared verdict and scope evidence for a recommendation or rejected action.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct Verification {
    #[serde(flatten, skip_serializing)]
    _additional: Additional,
    /// Service verdict for the action as a whole.
    pub outcome: Outcome,
    /// Results for the affected project inputs.
    pub scopes: Vec<Scope>,
}

impl Verification {
    /// Check the inline structure against the containing action's change list.
    pub(super) fn valid(&self, changes: usize) -> bool {
        !self.scopes.is_empty() && self.scopes.iter().all(|scope| scope.valid(changes))
    }

    /// Whether this action has a proved project conflict.
    pub(crate) const fn conflicts(&self) -> bool {
        matches!(self.outcome, Outcome::Conflict)
    }
}

/// Project inputs and observed replay facts for some changes in an action.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct Scope {
    #[serde(flatten, skip_serializing)]
    _additional: Additional,
    /// Screened source paths, empty when the source was unidentified.
    pub paths: Vec<String>,
    /// Zero-based positions in the containing action's ordered changes.
    pub change_refs: Vec<usize>,
    /// Service verdict for this scope.
    pub outcome: Outcome,
    /// Authored edits as exercised by the replay, when available.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub edits: Option<Vec<Edit>>,
    /// Checked regions, dependency groups, or other project contexts.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub contexts: Option<Vec<String>>,
    /// Facts qualifying what the replay covered.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub conditions: Option<Vec<Condition>>,
    /// Cause and recovery evidence for an unresolved scope.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub reason: Option<Reason>,
}

impl Scope {
    fn valid(&self, changes: usize) -> bool {
        !self.change_refs.is_empty()
            && self.change_refs.iter().all(|&index| index < changes)
            && self.change_refs.iter().collect::<BTreeSet<_>>().len() == self.change_refs.len()
            && self.paths.iter().collect::<BTreeSet<_>>().len() == self.paths.len()
            && self.edits.as_ref().is_none_or(|edits| !edits.is_empty())
            && self
                .contexts
                .as_ref()
                .is_none_or(|contexts| !contexts.is_empty())
            && self
                .conditions
                .as_ref()
                .is_none_or(|conditions| !conditions.is_empty())
    }
}

/// The exact value change made to a project requirement or setting.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct Edit {
    #[serde(flatten, skip_serializing)]
    _additional: Additional,
    /// The edited field's category.
    pub kind: String,
    /// Source file containing the declaration.
    pub path: String,
    /// Authored requirement name or project setting.
    pub selector: String,
    /// Original literal.
    pub previous: String,
    /// Replacement literal.
    pub proposed: String,
    /// Source-local declaration position, independent of the report trace.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub declaration_index: Option<usize>,
}

/// A producer-authored qualification of what the replay covered.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct Condition {
    #[serde(flatten, skip_serializing)]
    _additional: Additional,
    /// Diagnostic code for machine consumers.
    pub code: String,
    /// Human explanation supplied by the service.
    pub message: String,
}

/// Observed reason for an unresolved scope.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct Reason {
    #[serde(flatten, skip_serializing)]
    _additional: Additional,
    /// Diagnostic code for machine consumers.
    pub code: String,
    /// Human explanation supplied by the service.
    pub message: String,
    /// Service-supplied recovery action, if any.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub next_action: Option<String>,
}

/// A change considered in a rejected action, with its own source paths.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct PathChange {
    #[serde(flatten, skip_serializing)]
    _additional: Additional,
    /// Registry coordinate before the change.
    pub coordinate: Coordinate,
    /// Exact release considered by replay.
    pub target_version: String,
    /// Sources containing the occurrence being changed.
    pub paths: Vec<String>,
}
