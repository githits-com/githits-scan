//! Bounded Composer platform evidence for the selected install view of a lockfile.

use serde::{Deserialize, Serialize};

use super::{report::Requester, wire::Additional};

#[derive(Debug, Deserialize, Serialize)]
pub(crate) struct Platform {
    #[serde(flatten, skip_serializing)]
    _additional: Additional,
    pub path: String,
    pub view: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inventory_complete: Option<bool>,
    pub counts: Counts,
    pub truncated: bool,
    pub examples: Vec<Example>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct Counts {
    #[serde(flatten, skip_serializing)]
    _additional: Additional,
    pub satisfied: u64,
    pub incompatible: u64,
    pub unverified: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct Example {
    #[serde(flatten, skip_serializing)]
    _additional: Additional,
    pub capability: String,
    pub requester: Requester,
    pub declaration_path: String,
    #[serde(deserialize_with = "super::wire::nullable")]
    pub requirement: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requirement_status: Option<String>,
    pub relation: String,
    pub basis: String,
    pub target: Target,
    pub direct_comparison: String,
    pub status: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub witness: Option<Supplier>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guidance: Option<Guidance>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct Target {
    #[serde(flatten, skip_serializing)]
    _additional: Additional,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inherited_from: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct Supplier {
    #[serde(flatten, skip_serializing)]
    _additional: Additional,
    pub kind: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct Guidance {
    #[serde(flatten, skip_serializing)]
    _additional: Additional,
    pub host_check: String,
    pub intentional_target_setting: String,
    pub refresh_lock: String,
    pub target_source: String,
}
