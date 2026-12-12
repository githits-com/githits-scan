//! Qualified terms supplied on the final component by the SBOM producer.

use std::collections::BTreeSet;

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

use super::{Policy, property_values};

// Matches the producer limit on the encoded property value.
const MAX_PROPERTY_BYTES: usize = 64 * 1024;
const MAX_TEXT_BYTES: usize = 4096;
const MAX_BASIS_BYTES: usize = 64;
const MAX_REFERENCES: usize = 64;
const MAX_LABEL_BYTES: usize = 2048;

/// Reported SPDX terms and their source locations.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct PolicyEvidence {
    /// Descriptive provenance code supplied by the producer.
    pub basis: String,
    /// Distinct SPDX IDs in document order.
    pub terms: Vec<String>,
    /// Locations that support the whole evaluated term set.
    pub references: Vec<EvidenceReference>,
}

/// A producer-supplied location for reported license terms.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(from = "ReferenceObject")]
pub struct EvidenceReference {
    /// Display label identifying the source.
    pub label: String,
    /// Safe HTTP(S) permalink, when available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

// An untagged struct variant deserializes a map only, excluding positional arrays.
#[derive(Deserialize)]
#[serde(untagged)]
enum ReferenceObject {
    Location {
        label: String,
        #[serde(default, deserialize_with = "present_url")]
        url: Option<String>,
    },
}

impl From<ReferenceObject> for EvidenceReference {
    fn from(ReferenceObject::Location { label, url }: ReferenceObject) -> Self {
        Self { label, url }
    }
}

fn present_url<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<String>, D::Error> {
    // Omission is valid. A supplied value must be a string.
    String::deserialize(deserializer).map(Some)
}

/// A policy rejection based on reported terms.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicyEvidenceDenial {
    /// The reported terms and their source locations.
    #[serde(flatten)]
    pub evidence: PolicyEvidence,
    /// The subset of reported IDs that the allowlist did not accept.
    pub rejected_ids: Vec<String>,
    /// The producer's explanation of how the reported terms apply, when supplied.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub explanation: Option<String>,
}

// Err means there is no usable extension. Ok(None) means every term was allowed.
pub(super) fn evaluate(
    component: &Value,
    policy: &Policy,
) -> Result<Option<PolicyEvidenceDenial>, ()> {
    let evidence = read(component).ok_or(())?;
    let mut seen = BTreeSet::new();
    let mut rejected_ids = Vec::new();
    for term in &evidence.terms {
        // The SPDX lookup also recognizes postfix-plus spellings. Only exact,
        // current IDs are terms in this property.
        let id = spdx::license_id(term)
            .filter(|id| id.name == term && !id.is_deprecated())
            .ok_or(())?;
        if !seen.insert(term) {
            return Err(());
        }
        if !policy.allows(&id.into()) {
            rejected_ids.push(term.clone());
        }
    }
    Ok((!rejected_ids.is_empty()).then(|| PolicyEvidenceDenial {
        evidence,
        rejected_ids,
        explanation: explanation(component),
    }))
}

fn read(component: &Value) -> Option<PolicyEvidence> {
    let evidence: PolicyEvidence = object_property(component, "githits:license_policy_evidence")?;
    (evidence.terms.len() >= 2
        && valid_basis(&evidence.basis)
        && (1..=MAX_REFERENCES).contains(&evidence.references.len())
        && evidence.references.iter().all(EvidenceReference::is_valid))
    .then_some(evidence)
}

fn explanation(component: &Value) -> Option<String> {
    #[derive(Deserialize)]
    struct Information {
        explanation: String,
    }

    let info: Information = object_property(component, "githits:license_information")?;
    (info.explanation.len() <= MAX_TEXT_BYTES && !info.explanation.trim().is_empty())
        .then_some(info.explanation)
}

fn object_property<T: serde::de::DeserializeOwned>(component: &Value, name: &str) -> Option<T> {
    let mut properties = property_values(component, name);
    let text = properties.next().flatten()?;
    // Serde also accepts positional arrays for structs; this property requires an object.
    if properties.next().is_some()
        || text.len() > MAX_PROPERTY_BYTES
        || !text.trim_start().starts_with('{')
    {
        return None;
    }
    serde_json::from_str(text).ok()
}

impl EvidenceReference {
    fn is_valid(&self) -> bool {
        self.label.len() <= MAX_LABEL_BYTES
            && !self.label.trim().is_empty()
            && !self.label.chars().any(char::is_control)
            && self.url.as_deref().is_none_or(valid_reference_url)
    }
}

fn valid_basis(value: &str) -> bool {
    let mut bytes = value.bytes();
    value.len() <= MAX_BASIS_BYTES
        && bytes.next().is_some_and(|byte| byte.is_ascii_lowercase())
        && bytes.all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

fn valid_reference_url(value: &str) -> bool {
    // Validate the literal before the URL parser can strip controls, repair a
    // missing authority, or discard an empty userinfo marker.
    let Some((scheme, rest)) = value.split_once("://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if !matches!(scheme, "http" | "https")
        || authority.is_empty()
        || authority.contains(['@', '%'])
        || value.contains('\\')
        || value
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace())
        || !valid_url_escapes(value)
    {
        return false;
    }
    let Ok(url) = url::Url::parse(value) else {
        return false;
    };
    url.host_str().is_some() && url.fragment().is_none() && url.query().is_none_or(valid_pin_query)
}

fn valid_url_escapes(value: &str) -> bool {
    value.split('%').skip(1).all(|rest| {
        let Some(hex) = rest
            .get(..2)
            .filter(|value| value.bytes().all(|byte| byte.is_ascii_hexdigit()))
        else {
            return false;
        };
        u8::from_str_radix(hex, 16).is_ok_and(|byte| !byte.is_ascii_control())
    })
}

fn valid_pin_query(query: &str) -> bool {
    query.strip_prefix("id=").is_some_and(|value| {
        value.len() == 40
            && value
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    })
}
