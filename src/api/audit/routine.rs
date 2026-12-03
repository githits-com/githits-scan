//! Routine update advice attached to an outdated coordinate and verified paths.
use std::collections::BTreeSet;

use serde::{Deserialize, Deserializer, Serialize, de::Error as _};
use serde_json::{Map, Value};

use super::wire::{Additional, optional};

#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct RoutineUpdate {
    pub paths: BTreeSet<String>,
    #[serde(flatten)]
    pub advice: Advice,
}

#[derive(Debug, Clone, Serialize)]
#[serde(untagged)]
pub(crate) enum Advice {
    Known(KnownAdvice),
    Unrecognized(Map<String, Value>),
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub(crate) enum KnownAdvice {
    Recommended {
        target_version: String,
        #[serde(flatten)]
        age: ReleaseAge,
        #[serde(
            default,
            deserialize_with = "optional",
            skip_serializing_if = "Option::is_none"
        )]
        held_release: Option<HeldRelease>,
    },
    Held {
        held_release: HeldRelease,
    },
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(tag = "age_status", rename_all = "snake_case")]
pub(crate) enum ReleaseAge {
    Eligible { published_at: String },
    PublicationTimeUnavailable,
    Disabled,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct HeldRelease {
    #[serde(flatten, skip_serializing)]
    _additional: Additional,
    pub version: String,
    pub published_at: String,
    pub eligible_at: String,
}

impl<'de> Deserialize<'de> for Advice {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let fields = Map::<String, Value>::deserialize(deserializer)?;
        let status = required_string(&fields, "status").map_err(D::Error::custom)?;
        let age = (status == "recommended")
            .then(|| required_string(&fields, "age_status"))
            .transpose()
            .map_err(D::Error::custom)?;
        let forbidden: &[_] = match (status, age) {
            ("held", _) => &["target_version", "published_at", "age_status"],
            ("recommended", Some("eligible")) => &[],
            ("recommended", Some("publication_time_unavailable" | "disabled")) => &["published_at"],
            _ => return Ok(Self::Unrecognized(fields)),
        };
        if forbidden.iter().any(|key| fields.contains_key(*key)) {
            return Err(D::Error::custom(
                "unexpected fields for routine update status",
            ));
        }
        serde_json::from_value(Value::Object(fields))
            .map(Self::Known)
            .map_err(D::Error::custom)
    }
}

fn required_string<'a>(fields: &'a Map<String, Value>, key: &str) -> Result<&'a str, &'static str> {
    fields
        .get(key)
        .and_then(Value::as_str)
        .ok_or("missing or malformed routine update discriminator")
}

impl Advice {
    pub(super) fn matches_window(&self, days: Option<u16>) -> bool {
        match self {
            Self::Known(KnownAdvice::Recommended {
                age: ReleaseAge::Disabled,
                held_release,
                ..
            }) => days == Some(0) && held_release.is_none(),
            Self::Known(_) => days.is_some_and(|days| days > 0),
            Self::Unrecognized(_) => true,
        }
    }
}
