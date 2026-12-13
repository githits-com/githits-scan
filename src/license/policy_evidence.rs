//! Qualified terms supplied on the final component by the SBOM producer.

use std::collections::BTreeSet;

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

use super::{LicenseLimitation, Policy, evidence, source};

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
    /// The supplied overview exceeded the accepted text length.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub explanation_too_long: bool,
    /// Additional constraints on the reported evidence.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub limitations: Vec<LicenseLimitation>,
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
    if rejected_ids.is_empty() {
        return Ok(None);
    }
    let evidence::Information {
        explanation,
        mut limitations,
        explanation_too_long,
    } = evidence::information(component);
    // Keep the relationship explanation in its established field on denials.
    if let Some(text) = &explanation {
        limitations.retain(|limit| limit.message.trim() != text.trim());
    }
    Ok(Some(PolicyEvidenceDenial {
        evidence,
        rejected_ids,
        explanation,
        explanation_too_long,
        limitations,
    }))
}

fn read(component: &Value) -> Option<PolicyEvidence> {
    let evidence: PolicyEvidence =
        evidence::object_property(component, "githits:license_policy_evidence")?;
    (evidence.terms.len() >= 2
        && valid_basis(&evidence.basis)
        && (1..=MAX_REFERENCES).contains(&evidence.references.len())
        && evidence.references.iter().all(EvidenceReference::is_valid))
    .then_some(evidence)
}

impl EvidenceReference {
    fn is_valid(&self) -> bool {
        self.label.len() <= MAX_LABEL_BYTES
            && !self.label.trim().is_empty()
            && !self.label.chars().any(char::is_control)
            && self
                .url
                .as_deref()
                .is_none_or(|url| source::valid_reference_url(url, false))
    }
}

fn valid_basis(value: &str) -> bool {
    let mut bytes = value.bytes();
    value.len() <= MAX_BASIS_BYTES
        && bytes.next().is_some_and(|byte| byte.is_ascii_lowercase())
        && bytes.all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}
