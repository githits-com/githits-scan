//! Display evidence attached to an unresolved policy finding.

use serde::Serialize;
use serde_json::Value;

use super::{license_choice, property_values, source, string};

// Optional detail is bounded independently of the complete SBOM.
const MAX_PROPERTY_BYTES: usize = 64 * 1024;
const MAX_ROWS: usize = 64;
const MAX_TEXT_BYTES: usize = 4096;

/// Supplied observations and explanations for a finding whose license policy is unresolved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UnresolvedLicenseEvidence {
    /// Original observed terms in CycloneDX `evidence.licenses`.
    pub observed_licenses: Vec<String>,
    /// The service's explanation for this occurrence, when present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub explanation: Option<String>,
    /// Supplied limitations, retaining their attribution.
    pub limitations: Vec<LicenseLimitation>,
    /// Readable or recorded source locations.
    pub locations: Vec<LicenseEvidenceLocation>,
}

/// A limitation described by the service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LicenseLimitation {
    /// The service's reason code.
    pub code: String,
    /// The evidence channel that supplied the limitation.
    pub source: String,
    /// The reason supplied for this occurrence.
    pub message: String,
}

/// The supplied role of a source location.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LicenseLocationKind {
    /// A file observed in a repository capture.
    RepositoryFile,
    /// A repository file carrying a declaration or inspected for one.
    RepositoryDeclaration,
    /// A source attribution attached to a repository license.
    RepositoryAttribution,
    /// The revision selected for source inspection.
    RepositoryInspection,
    /// An unread pointer supplied by the publisher.
    PublisherReference,
    /// A CycloneDX license link without typed source attribution.
    LicenseReference,
}

/// A location that helps investigate an unresolved verdict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LicenseEvidenceLocation {
    /// How the document identifies the location.
    pub kind: LicenseLocationKind,
    /// The recorded path within the source, when available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// The recorded Git commit, when available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub commit_sha: Option<String>,
    /// A safe link to the supplied location, when available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Term recognized in this file, when the source reports one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detected_license: Option<String>,
}

pub(super) fn read(component: &Value) -> Option<UnresolvedLicenseEvidence> {
    let mut observed_licenses = Vec::new();
    for (term, _) in items(&component["evidence"]["licenses"])
        .iter()
        .filter_map(license_choice)
        .filter(|(term, _)| valid_text(term))
    {
        if !observed_licenses.iter().any(|seen| seen == term) {
            observed_licenses.push(term.to_owned());
        }
    }

    let information = object_property(component, "githits:license_information");
    let explanation = detail(&information, "explanation");
    let limitations = items(&information["limitations"])
        .iter()
        .filter_map(LicenseLimitation::read)
        .collect::<Vec<_>>();
    let locations = locations(component);
    (explanation.is_some()
        || !observed_licenses.is_empty()
        || !limitations.is_empty()
        || !locations.is_empty())
    .then_some(UnresolvedLicenseEvidence {
        observed_licenses,
        explanation,
        limitations,
        locations,
    })
}

impl LicenseLimitation {
    fn read(value: &Value) -> Option<Self> {
        Some(Self {
            code: detail(value, "code")?,
            source: detail(value, "source")?,
            message: detail(value, "message")?,
        })
    }
}

fn locations(component: &Value) -> Vec<LicenseEvidenceLocation> {
    let mut locations = items(&component["externalReferences"])
        .iter()
        .filter_map(LicenseEvidenceLocation::external)
        .collect::<Vec<_>>();
    let repository = object_property(component, "githits:repository_source_license_evidence");
    let Some(files) = bounded_items(&repository["files"]) else {
        return locations;
    };
    let commit = pin(&repository);
    if files.is_empty() {
        if let Some(commit_sha) = commit {
            locations.push(LicenseEvidenceLocation {
                kind: LicenseLocationKind::RepositoryInspection,
                path: detail(&repository, "root"),
                commit_sha: Some(commit_sha),
                url: link(&repository, "repository_url", false),
                detected_license: None,
            });
        }
        return locations;
    }
    for file in files
        .iter()
        .filter_map(|file| LicenseEvidenceLocation::repository(file, commit.as_deref()))
    {
        if !locations
            .iter()
            .any(|prior| prior.same_repository_file(&file))
        {
            locations.push(file);
        }
    }
    locations
}

impl LicenseEvidenceLocation {
    fn external(value: &Value) -> Option<Self> {
        if string(value, "type") != Some("license") {
            return None;
        }
        let attributes = string(value, "comment")
            .and_then(detail_object)
            .unwrap_or_default();
        let kind = match (string(&attributes, "basis"), string(&attributes, "scope")) {
            (Some("source_package_declaration" | "repository_declaration"), _)
            | (Some("repository_file_observed"), Some("declaration")) => {
                LicenseLocationKind::RepositoryDeclaration
            }
            (Some("repository_file_observed"), _) => LicenseLocationKind::RepositoryFile,
            (Some("repository_source_attribution"), _) => {
                LicenseLocationKind::RepositoryAttribution
            }
            (Some("publisher_reference_unread" | "npm_reference_unread"), _) => {
                LicenseLocationKind::PublisherReference
            }
            _ => LicenseLocationKind::LicenseReference,
        };
        let url = link(
            value,
            "url",
            kind == LicenseLocationKind::RepositoryAttribution,
        );
        let attributes = match kind {
            LicenseLocationKind::LicenseReference | LicenseLocationKind::PublisherReference => {
                &Value::Null
            }
            _ => &attributes,
        };
        let path = detail(attributes, "path");
        if path.is_none() && url.is_none() {
            return None;
        }
        Some(Self {
            kind,
            path,
            commit_sha: pin(attributes),
            url,
            detected_license: detail(attributes, "detected_license"),
        })
    }

    fn repository(value: &Value, commit: Option<&str>) -> Option<Self> {
        Some(Self {
            kind: LicenseLocationKind::RepositoryFile,
            path: Some(detail(value, "path")?),
            commit_sha: commit.map(str::to_owned),
            url: link(value, "source_url", false),
            detected_license: detail(value, "license"),
        })
    }

    fn same_repository_file(&self, file: &Self) -> bool {
        // Two carriers describe the same file only when they supply the same
        // structured path and commit. A line attribution can be more specific.
        matches!(
            self.kind,
            LicenseLocationKind::RepositoryFile | LicenseLocationKind::RepositoryDeclaration
        ) && self.commit_sha.is_some()
            && self.commit_sha == file.commit_sha
            && self.path == file.path
    }
}

fn pin(value: &Value) -> Option<String> {
    string(value, "commit_sha")
        .filter(|value| source::valid_commit_sha(value))
        .map(str::to_owned)
}

fn link(value: &Value, field: &str, allow_line_anchor: bool) -> Option<String> {
    detail(value, field).filter(|url| source::valid_reference_url(url, allow_line_anchor))
}

fn valid_text(value: &str) -> bool {
    value.len() <= MAX_TEXT_BYTES && !value.trim().is_empty()
}

fn detail(value: &Value, field: &str) -> Option<String> {
    string(value, field)
        .filter(|value| valid_text(value))
        .map(str::to_owned)
}

fn object_property(component: &Value, name: &str) -> Value {
    let mut properties = property_values(component, name);
    let Some(Some(text)) = properties.next() else {
        return Value::Null;
    };
    if properties.next().is_some() {
        return Value::Null;
    }
    detail_object(text).unwrap_or_default()
}

fn detail_object(value: &str) -> Option<Value> {
    if value.len() > MAX_PROPERTY_BYTES || !value.trim_start().starts_with('{') {
        return None;
    }
    serde_json::from_str(value).ok()
}

fn bounded_items(value: &Value) -> Option<&[Value]> {
    value
        .as_array()
        .filter(|items| items.len() <= MAX_ROWS)
        .map(Vec::as_slice)
}

fn items(value: &Value) -> &[Value] {
    bounded_items(value).unwrap_or_default()
}
