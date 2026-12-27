//! Native audit decoding; only consumed typed evidence is retained.
use super::{ApiError, MAX_RESPONSE_BYTES};
use serde::Deserialize;

#[expect(
    clippy::redundant_pub_crate,
    reason = "crate-only consumed bundled evidence"
)]
pub(crate) mod bundled;
#[expect(
    clippy::redundant_pub_crate,
    reason = "crate-only consumed component evidence"
)]
pub(crate) mod components;
#[expect(
    clippy::redundant_pub_crate,
    reason = "crate-only consumed Composer advisory selection evidence"
)]
pub(crate) mod composer_advisory;
#[expect(
    clippy::redundant_pub_crate,
    reason = "crate-only consumed Composer platform evidence"
)]
pub(crate) mod composer_platform;
#[expect(
    clippy::redundant_pub_crate,
    reason = "crate-only native lifecycle DTOs"
)]
pub(crate) mod lifecycle;
#[expect(
    clippy::redundant_pub_crate,
    reason = "crate-only consumed remediation facts"
)]
pub(crate) mod remediation;
#[expect(clippy::redundant_pub_crate, reason = "crate-only native report DTOs")]
pub(crate) mod report;
#[expect(clippy::redundant_pub_crate, reason = "crate-only routine advice DTOs")]
pub(crate) mod routine;
#[expect(
    clippy::redundant_pub_crate,
    reason = "crate-only recorded dependency DTOs"
)]
pub(crate) mod trace;
#[expect(
    clippy::redundant_pub_crate,
    reason = "crate-only consumed wire helpers"
)]
pub(crate) mod wire;

#[expect(clippy::redundant_pub_crate, reason = "crate-only support evidence")]
pub(crate) mod support;

/// Live jobs include upstream security support alongside native events.
pub(crate) const SCHEMA_VERSION: u64 = 6;
pub(crate) const COMBINED_SCHEMA_VERSION: u64 = 5;
const LIFECYCLE_SCHEMA_VERSION: u64 = 3;
pub(crate) const COMPACT_SCHEMA_VERSION: u64 = 4;

/// A single upload and the evidence required to validate its result.
pub struct Submission<'a> {
    /// Validated files for this job.
    pub upload: super::UploadSet,
    /// Grace period for routine repository updates.
    pub minimum_release_age_days: u16,
    pub(super) observations: &'a [crate::audit::inventory::Observation],
}

impl<'a> Submission<'a> {
    /// Audit repository files with the selected routine update policy.
    #[must_use]
    pub const fn repository(upload: super::UploadSet, minimum_release_age_days: u16) -> Self {
        Self {
            upload,
            minimum_release_age_days,
            observations: &[],
        }
    }

    pub(crate) fn inventory(
        entries: &'a [crate::audit::inventory::Observation],
    ) -> Result<Self, super::UploadError> {
        // Standalone observations have no repository update policy or routine updates.
        Ok(Self {
            upload: components::upload(entries)?,
            minimum_release_age_days: 0,
            observations: entries,
        })
    }
}

/// A decoded native audit response.
#[derive(Debug)]
pub struct Report {
    /// Producer schema used to decode this result.
    pub(crate) schema_version: u64,
    pub(crate) data: report::Data,
}

#[derive(Deserialize)]
struct Envelope<'a> {
    schema_version: u64,
    #[serde(borrow, default, deserialize_with = "wire::optional")]
    fix_explanations: Option<&'a serde_json::value::RawValue>,
    #[serde(flatten)]
    _additional: wire::Additional,
}

impl Report {
    pub(super) fn from_job(bytes: &[u8], minimum_release_age_days: u16) -> Result<Self, ApiError> {
        let report = Self::decode(bytes, true)?;
        if report.data.minimum_release_age_days.unwrap_or(0) == minimum_release_age_days {
            return Ok(report);
        }
        let reason = if minimum_release_age_days == 0 {
            "the audit service applied a release grace period despite Scan disabling it. Contact support with the request ID."
        } else {
            concat!(
                "the audit service did not confirm the requested release grace period. ",
                "Use a service that supports the setting or set minimum_release_age_days ",
                "to 0 in [audit] to disable the check."
            )
        };
        Err(ApiError::protocol(reason))
    }

    /// Decode native evidence without interpreting unsupported producer versions.
    ///
    /// # Errors
    /// Returns an API error for oversized bodies, invalid JSON, unsupported versions
    /// or malformed consumed fields. Semantic accounting belongs to pure assessment.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ApiError> {
        Self::decode(bytes, false)
    }

    fn decode(bytes: &[u8], live: bool) -> Result<Self, ApiError> {
        if bytes.len() > MAX_RESPONSE_BYTES {
            return Err(ApiError::ResponseTooLarge);
        }
        let envelope: Envelope<'_> = serde_json::from_slice(bytes)
            .map_err(|_| ApiError::protocol("invalid audit report version"))?;
        let (native, compact) = match envelope.schema_version {
            SCHEMA_VERSION => (true, true),
            COMBINED_SCHEMA_VERSION if !live => (true, true),
            LIFECYCLE_SCHEMA_VERSION if !live => (true, false),
            COMPACT_SCHEMA_VERSION if !live => (false, true),
            version => {
                return Err(ApiError::UnsupportedAuditVersion {
                    version,
                    request_id: None,
                });
            }
        };
        let mut data: report::Data = serde_json::from_slice(bytes)
            .map_err(|_| ApiError::protocol("invalid audit report"))?;
        if envelope.schema_version == SCHEMA_VERSION
            && let Some(raw) = envelope.fix_explanations
        {
            use report::FixExplanationSection::{Malformed, Rows};
            data.fix_explanations = Some(serde_json::from_str(raw.get()).map_or(Malformed, Rows));
        }
        if data
            .findings
            .outdated
            .iter()
            .any(|outdated| !outdated.routine_update_valid(data.minimum_release_age_days))
        {
            return Err(ApiError::protocol(
                "invalid routine update guidance in audit report",
            ));
        }
        if native {
            data.coverage.deprecation = None;
        }
        if !data.valid_layout(native, compact)
            || data
                .lifecycle
                .as_ref()
                .is_some_and(|l| !l.support_layout(envelope.schema_version))
        {
            return Err(ApiError::protocol(
                "invalid audit report version layout or remediation evidence",
            ));
        }
        if data.remediation.as_ref().is_some_and(|r| {
            r.recommendations
                .iter()
                .any(|r| !r.project_verification_valid())
        }) {
            return Err(ApiError::protocol(
                "invalid project verification in audit recommendation",
            ));
        }
        Ok(Self {
            schema_version: envelope.schema_version,
            data,
        })
    }
}

#[cfg(test)]
mod tests;
