//! Qualified terms supplied on the final component by the SBOM producer.

use std::collections::BTreeSet;

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

use super::{Policy, property_values, source};

// The producer bounds each input record to 16 KiB. Leave room for both inputs
// and the encoded file URL without decoding a document-sized property.
const MAX_PROPERTY_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Basis {
    ProviderDetection,
}

/// Observed SPDX terms and the pinned repository file supplied with them.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct ProviderDetection {
    basis: Basis,
    /// Distinct SPDX IDs reported by the provider, in document order.
    pub terms: Vec<String>,
    /// Repository-relative path to the license file.
    pub path: String,
    /// Full commit SHA of the capture.
    pub commit_sha: String,
    /// SHA-256 digest of the captured file.
    pub sha256: String,
    /// Safe pinned file URL, when the producer can supply one.
    #[serde(
        default,
        deserialize_with = "present_url",
        skip_serializing_if = "Option::is_none"
    )]
    pub source_url: Option<String>,
}

fn present_url<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<String>, D::Error> {
    // Omission is valid. A supplied value must be a string.
    String::deserialize(deserializer).map(Some)
}

/// A policy rejection based on the provider's observed terms.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DetectionDenial {
    /// The observed terms and their source.
    #[serde(flatten)]
    pub detection: ProviderDetection,
    /// The subset of observed IDs that the allowlist did not accept.
    pub rejected_ids: Vec<String>,
}

// Err means there is no usable extension. Ok(None) means every term was allowed.
pub(super) fn evaluate(component: &Value, policy: &Policy) -> Result<Option<DetectionDenial>, ()> {
    let detection = read(component).ok_or(())?;
    let mut seen = BTreeSet::new();
    let mut rejected_ids = Vec::new();
    for term in &detection.terms {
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
    Ok((!rejected_ids.is_empty()).then_some(DetectionDenial {
        detection,
        rejected_ids,
    }))
}

fn read(component: &Value) -> Option<ProviderDetection> {
    let mut properties = property_values(component, "githits:license_policy_evidence");
    let text = properties.next().flatten()?;
    // Serde also accepts positional arrays for structs; this property requires an object.
    if properties.next().is_some()
        || text.len() > MAX_PROPERTY_BYTES
        || !text.trim_start().starts_with('{')
    {
        return None;
    }
    let detection: ProviderDetection = serde_json::from_str(text).ok()?;
    (detection.terms.len() >= 2 && detection.valid_source()).then_some(detection)
}

impl ProviderDetection {
    fn valid_source(&self) -> bool {
        self.path.len() <= 1024
            && !self.path.contains(['\\', '\0'])
            && self
                .path
                .split('/')
                .all(|segment| !matches!(segment, "" | "." | ".."))
            && is_hex_digest(&self.commit_sha, 40)
            && is_hex_digest(&self.sha256, 64)
            && self
                .source_url
                .as_deref()
                .is_none_or(|url| valid_file_url(url, &self.commit_sha))
    }
}

fn is_hex_digest(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn valid_file_url(url: &str, commit_sha: &str) -> bool {
    // A producer can pin the file with a commit query. Allow that exact
    // parameter and run the shared URL check on the remaining link.
    let base = url
        .strip_suffix(commit_sha)
        .and_then(|prefix| prefix.strip_suffix("?id="))
        .unwrap_or(url);
    (base.starts_with("https://") || base.starts_with("http://"))
        && !base.chars().any(char::is_control)
        && source::valid_url(base)
}
