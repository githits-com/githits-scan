//! Composer advisory selection evidence retained by native Audit reports.

use serde::{Deserialize, Deserializer, Serialize, de::Error};
use serde_json::Value;

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum Context {
    ComposerAdvisoryBlock(Block),
    ComposerAdvisoryPolicy(Policy),
}

pub(super) fn contexts<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<Context>, D::Error> {
    // The declaration context object is open. Other context kinds can use
    // different field types or omit a kind entirely.
    Vec::<serde_json::Map<String, Value>>::deserialize(d)?
        .into_iter()
        .filter(|context| {
            matches!(
                context.get("kind").and_then(Value::as_str),
                Some("composer_advisory_block" | "composer_advisory_policy")
            )
        })
        .map(|context| serde_json::from_value(Value::Object(context)).map_err(D::Error::custom))
        .collect()
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Block {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub basis: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advisory_count: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub advisories: Vec<Advisory>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Advisory {
    pub advisory_id: String,
    pub affected_package: String,
}

#[derive(Debug, Default, Deserialize, Serialize)]
pub(crate) struct Policy {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removed_count: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub examples_truncated: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unchecked_categories: Vec<String>,
}
