//! Bounded, versioned persistence of consumed facts, without a stored verdict.
use std::collections::BTreeSet;
use std::io::{self, Write};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::api::MAX_RESPONSE_BYTES;
use crate::api::audit::{
    COMBINED_SCHEMA_VERSION, COMPACT_SCHEMA_VERSION, Report, SCHEMA_VERSION as LIVE_SCHEMA_VERSION,
    report::Data,
    wire::{Additional, optional},
};

use super::{inventory::Skipped, locations::Locations};

const FORMAT: &str = "githits-scan-analysis";
const SCHEMA_VERSION: u8 = 2;
const COMPONENT_SCHEMA_VERSION: u8 = 3;

#[derive(Debug, Error)]
pub(crate) enum Error {
    #[error("analysis exceeds the {MAX_RESPONSE_BYTES}-byte limit")]
    TooLarge,
    #[error(
        "not a valid saved audit analysis; use analysis format 2 or 3, or a saved audit report version 4, 5 or 6"
    )]
    Invalid,
    #[error(
        "unsupported saved analysis version {version} (written by Scan {writer}); this Scan requires analysis format 2 or 3. Use the recorded writer for compatible offline replay"
    )]
    Version { version: u64, writer: String },
    #[error(
        "saved analysis contains audit report version {version}; this Scan requires version 3, 4, 5 or 6. Use its recorded writer for compatible offline replay"
    )]
    ProducerVersion { version: u64 },
    #[error("cannot encode saved audit analysis")]
    Encoding,
}

pub(crate) struct Analysis {
    pub locations: Locations,
    pub report: Report,
    pub skipped_components: Option<Vec<Skipped>>,
    pub selected_manifests: BTreeSet<String>,
    pub provenance: Provenance,
    pub audit_policy: crate::config::Audit,
}

#[derive(Debug, Serialize)]
pub(crate) struct Provenance {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub archive_schema_version: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub writer_version: Option<String>,
    pub producer_schema_version: u64,
    pub generated_at: String,
}

#[derive(Serialize)]
struct Envelope<'a> {
    format: &'static str,
    schema_version: u8,
    writer_version: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    skipped_components: Option<&'a [Skipped]>,
    #[serde(skip_serializing_if = "Locations::is_empty")]
    locations: &'a Locations,
    producer_report: Producer<'a>,
    selected_manifests: &'a BTreeSet<String>,
    #[serde(skip_serializing_if = "crate::config::Audit::is_empty")]
    audit_policy: &'a crate::config::Audit,
}

#[derive(Serialize)]
struct Producer<'a> {
    schema_version: u64,
    #[serde(flatten)]
    report: &'a Data,
}

#[derive(Deserialize)]
struct Header {
    #[serde(flatten)]
    _additional: Additional,
    #[serde(default, deserialize_with = "optional")]
    format: Option<String>,
    schema_version: u64,
    #[serde(default)]
    writer_version: Option<serde_json::Value>,
}

#[derive(Deserialize)]
struct Input {
    #[serde(flatten)]
    _additional: Additional,
    writer_version: String,
    #[serde(default, deserialize_with = "optional")]
    skipped_components: Option<Vec<Skipped>>,
    #[serde(default)]
    locations: Locations,
    producer_report: serde_json::Value,
    selected_manifests: BTreeSet<String>,
    #[serde(default)]
    audit_policy: crate::config::Audit,
}

pub(crate) fn encode(
    report: &Report,
    manifests: &BTreeSet<String>,
    policy: &crate::config::Audit,
    skipped: Option<&[Skipped]>,
    locations: &Locations,
) -> Result<Vec<u8>, Error> {
    let body = &report.data;
    let envelope = Envelope {
        format: FORMAT,
        schema_version: if body.components.is_some() {
            COMPONENT_SCHEMA_VERSION
        } else {
            SCHEMA_VERSION
        },
        skipped_components: skipped,
        locations,
        writer_version: env!("CARGO_PKG_VERSION"),
        producer_report: Producer {
            schema_version: report.schema_version,
            report: body,
        },
        selected_manifests: manifests,
        audit_policy: policy,
    };
    bounded(&envelope)
}

pub(crate) fn skips_fit(skipped: &[Skipped]) -> bool {
    bounded(skipped).is_ok()
}

fn bounded(value: &(impl Serialize + ?Sized)) -> Result<Vec<u8>, Error> {
    let mut output = Limited {
        bytes: Vec::new(),
        oversized: false,
    };
    if serde_json::to_writer(&mut output, value).is_err() {
        return Err(if output.oversized {
            Error::TooLarge
        } else {
            Error::Encoding
        });
    }
    Ok(output.bytes)
}

pub(crate) fn decode(bytes: &[u8]) -> Result<Analysis, Error> {
    if bytes.len() > MAX_RESPONSE_BYTES {
        return Err(Error::TooLarge);
    }
    let header: Header = serde_json::from_slice(bytes).map_err(|_| Error::Invalid)?;
    if header.format.is_none()
        && matches!(
            header.schema_version,
            COMPACT_SCHEMA_VERSION | COMBINED_SCHEMA_VERSION | LIVE_SCHEMA_VERSION
        )
    {
        return Report::from_bytes(bytes)
            .map(|report| {
                Analysis::new(
                    report,
                    BTreeSet::new(),
                    crate::config::Audit::default(),
                    None,
                )
            })
            .map_err(|_| Error::Invalid);
    }
    if header.format.as_deref() != Some(FORMAT) {
        return Err(Error::Invalid);
    }
    let archive_version = u8::try_from(header.schema_version)
        .ok()
        .filter(|version| matches!(*version, SCHEMA_VERSION | COMPONENT_SCHEMA_VERSION));
    let Some(archive_version) = archive_version else {
        let writer = header
            .writer_version
            .as_ref()
            .and_then(serde_json::Value::as_str)
            .unwrap_or("writer not recorded");
        return Err(Error::Version {
            version: header.schema_version,
            writer: writer.escape_default().to_string(),
        });
    };
    let input: Input = serde_json::from_slice(bytes).map_err(|_| Error::Invalid)?;
    input.audit_policy.validate().map_err(|_| Error::Invalid)?;
    let producer = serde_json::to_vec(&input.producer_report).map_err(|_| Error::Invalid)?;
    drop(input.producer_report);
    let report = Report::from_bytes(&producer).map_err(|error| match error {
        crate::api::ApiError::UnsupportedAuditVersion { version, .. } => {
            Error::ProducerVersion { version }
        }
        _ => Error::Invalid,
    })?;
    if (archive_version == COMPONENT_SCHEMA_VERSION && report.data.components.is_none())
        || (archive_version != COMPONENT_SCHEMA_VERSION && input.skipped_components.is_some())
    {
        return Err(Error::Invalid);
    }
    let mut analysis = Analysis::new(
        report,
        input.selected_manifests,
        input.audit_policy,
        Some((archive_version, input.writer_version)),
    );
    analysis.locations = input.locations;
    analysis.skipped_components = input.skipped_components;
    Ok(analysis)
}

impl Analysis {
    fn new(
        report: Report,
        selected_manifests: BTreeSet<String>,
        audit_policy: crate::config::Audit,
        archive: Option<(u8, String)>,
    ) -> Self {
        Self {
            provenance: Provenance {
                archive_schema_version: archive.as_ref().map(|(version, _)| *version),
                writer_version: archive.map(|(_, writer)| writer),
                producer_schema_version: report.schema_version,
                generated_at: report.data.generated_at.clone(),
            },
            report,
            locations: Locations::new(),
            skipped_components: None,
            selected_manifests,
            audit_policy,
        }
    }
}

struct Limited {
    bytes: Vec<u8>,
    oversized: bool,
}
impl Write for Limited {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > MAX_RESPONSE_BYTES - self.bytes.len() {
            self.oversized = true;
            return Err(io::Error::other("saved analysis limit"));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests;
