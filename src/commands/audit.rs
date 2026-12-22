//! One combined audit submission, truthful outcomes and injected-stream rendering.

use std::io::Write;
use std::path::Path;

use super::{Error, Outcome, sbom, upload};
use crate::api::AuditApi;
use crate::api::audit::Submission;
use crate::audit::inventory::{Inventory, Skipped};
use crate::style::Palette;

mod explain;
mod presentation;
mod render;
mod sarif;
mod saved;
mod view;

/// Selected audit report representation; facts and presentation are separate contracts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// Native human report.
    Text,
    /// Compact whole-report fact JSON.
    Json,
    /// Versioned facts and shared remediation explanations.
    PresentationJson,
    /// SARIF 2.1.0 for GitHub code scanning.
    Sarif,
}

impl Format {
    const fn includes_fact_json(self) -> bool {
        matches!(self, Self::Json | Self::PresentationJson)
    }
}

/// Offline selection; focused explanations keep their established text/JSON contract.
#[derive(Debug, Clone, Copy)]
pub enum ReplayMode<'a> {
    /// Re-display the whole audit in the selected representation.
    Report(Format),
    /// Inspect one exact vulnerable coordinate.
    Explain {
        /// Exact registry:name@version to select.
        package: &'a str,
        /// Emit the existing focused fact JSON instead of human text.
        json: bool,
    },
}

/// Inputs for an audit of the selected repository evidence.
#[derive(Debug)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent command-line switches"
)]
pub struct Request<'a> {
    /// Existing inventory instead of repository selection.
    pub sbom: Option<&'a Path>,
    /// Repository root.
    pub root: &'a Path,
    /// Optional inventory configuration override.
    pub config: Option<&'a Path>,
    /// Continue with configured selections despite drift.
    pub no_check: bool,
    /// Include manifest-only resolution.
    pub include_manifests: bool,
    /// Invocation exclusion globs.
    pub exclude: &'a [String],
    /// Selected report representation.
    pub format: Format,
    /// Expand maintenance lists in human output; structured facts stay complete.
    pub details: bool,
    /// Suppress routine progress and success messages; retain actionable diagnostics.
    pub quiet: bool,
    /// Destination, written only after a structurally valid complete result.
    pub output: sbom::Output,
    /// Explicit new analysis file; report output stays separate.
    pub save_analysis: Option<&'a Path>,
}

/// Inputs for offline re-display or investigation of a saved analysis.
#[derive(Debug)]
pub struct ReplayRequest<'a> {
    /// Saved analysis file; never interpreted as a repository path.
    pub file: &'a Path,
    /// Whole-report representation or focused explanation selection.
    pub mode: ReplayMode<'a>,
    /// Expand maintenance lists in human output; structured facts stay complete.
    pub details: bool,
    /// Destination of the replayed report or explanation.
    pub output: sbom::Output,
}

/// Re-display or explain saved evidence without credentials, discovery or network.
///
/// # Errors
/// Returns typed input, selection, file I/O or output errors.
pub fn replay(
    request: &ReplayRequest<'_>,
    out: &mut dyn Write,
    palette: Palette,
) -> Result<Outcome, Error> {
    saved::replay(request, out, palette)
}

/// Submit once and render all finding categories and evidence gaps.
///
/// # Errors
///
/// Returns discovery/configuration/admission/transport/decoding or output errors.
/// Output I/O errors may leave partial writes; preceding failures leave it untouched.
pub fn run(
    request: &Request<'_>,
    api: &dyn AuditApi,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    palette: Palette,
    stderr_palette: Palette,
) -> Result<Outcome, Error> {
    if let Some(path) = request.save_analysis {
        saved::preflight(path)?;
    }
    let mut inventory = Inventory::default();
    let (submission, manifests, policy, component) = if let Some(path) = request.sbom {
        inventory = prepare_inventory(path, request)?;
        (
            Submission::inventory(&inventory.entries).map_err(|error| match error {
                crate::api::UploadError::FileTooLarge { .. } => Error::InvalidInventory {
                    path: path.to_owned(),
                    reason: "the package inventory exceeds the 5 MiB upload limit. Split the SBOM into smaller documents and audit each separately".into(),
                },
                other => Error::Upload(other),
            })?,
            Vec::new(),
            crate::config::Audit::default(),
            None,
        )
    } else {
        let options = upload::Options {
            scope: crate::discover::Scope::Audit,
            root: request.root,
            config: request.config,
            no_check: request.no_check,
            include_manifests: request.include_manifests,
            exclude: request.exclude,
            progress: request.format == Format::Text && !request.quiet,
        };
        let Some(prepared) = upload::prepare(&options, stderr, stderr_palette)? else {
            return Ok(Outcome::Findings);
        };
        (
            Submission::repository(prepared.upload, prepared.minimum_release_age_days),
            prepared.manifests,
            prepared.audit_policy,
            prepared.component,
        )
    };
    // The API consumes the upload. Keep its bounded snapshot only when we need
    // local source evidence after receiving the affected coordinates.
    let snapshot = (request.sbom.is_none()
        && (request.format == Format::Sarif || request.save_analysis.is_some()))
    .then(|| submission.upload.clone());
    let report = api
        .audit(submission, &mut |event| {
            if super::progress::visible(event, request.format == Format::Text && !request.quiet) {
                super::progress::write_audit(event, stderr)
            } else {
                Ok(())
            }
        })
        .map_err(|error| component_admission(error, component.as_ref(), request.sbom))?;
    if component.is_some() && report.data.components.is_none() {
        return Err(crate::api::ApiError::Protocol {
            reason: "the service omitted the assessment for the submitted component manifest",
            request_id: None,
        }
        .into());
    }
    let locations = snapshot
        .map(|files| {
            crate::audit::locations::collect(
                &files,
                component
                    .as_ref()
                    .map(|c| (c.wire_path.as_str(), c.path.as_str())),
                &report,
            )
        })
        .unwrap_or_default();
    let skipped = request.sbom.map(|_| inventory.skipped);
    if let Some(path) = request.save_analysis {
        saved::save(
            path,
            &report,
            &manifests,
            &policy,
            skipped.as_deref(),
            &locations,
        )?;
    }
    let (mut view, outcome) = project(&report, manifests, &policy, skipped, request.format);
    view.locations = locations;
    write_result(
        view,
        &report,
        request.format,
        request.details,
        &request.output,
        stdout,
        palette,
    )?;
    if let Some(path) = request.save_analysis
        && !request.quiet
    {
        writeln!(stderr, "saved {}", super::safe_path(path)).map_err(Error::Output)?;
    }
    super::saved_report(&request.output, request.quiet, stderr)?;
    Ok(outcome)
}

fn prepare_inventory(path: &Path, request: &Request<'_>) -> Result<Inventory, Error> {
    let invalid = |reason| Error::InvalidInventory {
        path: path.to_owned(),
        reason,
    };
    let bytes = super::read_selected(path)?;
    if bytes.len() > crate::api::MAX_RESPONSE_BYTES {
        return Err(Error::DocumentTooLarge {
            path: path.to_owned(),
            limit: crate::api::MAX_RESPONSE_BYTES,
        });
    }
    if let sbom::Output::File(output) = &request.output
        && super::destination::aliases(path, output)?
    {
        return Err(invalid(
            "choose a different file for the report so it cannot overwrite the SBOM".into(),
        ));
    }
    let inventory = Inventory::parse(&bytes).map_err(invalid)?;
    if inventory.entries.is_empty() {
        return Err(invalid(empty_inventory(&inventory.skipped)));
    }
    if request.save_analysis.is_some() && !crate::audit::saved::skips_fit(&inventory.skipped) {
        return Err(invalid(
            "the skipped entries alone exceed the saved analysis size limit. Omit --save-analysis to print the report".into(),
        ));
    }
    Ok(inventory)
}

fn empty_inventory(skipped: &[Skipped]) -> String {
    let Some(entry) = skipped.iter().find(|item| item.position.is_some()) else {
        return "no auditable packages. Supply a supported package URL and installed version for at least one entry".into();
    };
    let name = if entry.name.is_empty() {
        String::new()
    } else {
        format!(" ({})", super::safe(&entry.name))
    };
    format!(
        "no auditable packages. First skipped entry{name} — {}",
        entry.reason.message()
    )
}

fn component_admission(
    mut error: crate::api::ApiError,
    component: Option<&upload::ComponentManifest>,
    sbom: Option<&Path>,
) -> Error {
    let crate::api::ApiError::Problem { problem, .. } = &mut error else {
        return error.into();
    };
    if let Some(path) = sbom
        && problem.code == crate::api::Code::InvalidComponentManifest
    {
        return Error::InventoryRejected {
            path: path.to_owned(),
            request_id: super::safe(&problem.instance),
        };
    }
    let Some(component) = component else {
        return error.into();
    };
    if problem.code == crate::api::Code::InvalidComponentManifest {
        return Error::InvalidComponentManifest {
            path: super::safe(&component.path),
            wire_path: super::safe(&component.wire_path),
            source: error,
        };
    }
    for failure in problem
        .files
        .iter_mut()
        .filter(|failure| failure.path == component.wire_path)
    {
        failure.path.clone_from(&component.path);
    }
    error.into()
}

fn project(
    report: &crate::api::audit::Report,
    manifests: Vec<String>,
    policy: &crate::config::Audit,
    skipped: Option<Vec<Skipped>>,
    format: Format,
) -> (view::View, Outcome) {
    let mut assessment = crate::audit::assess(report, policy);
    assessment.incomplete |= skipped.as_ref().is_some_and(|entries| !entries.is_empty());
    // A composition describes the scope of the SBOM, independently of checks on its entries.
    let actionable = skipped
        .iter()
        .flatten()
        .any(|entry| entry.reason.actionable());
    assessment.actionable_incomplete |= actionable;
    let attention = assessment.attention || actionable;
    let mut view = view::View::new(report, &assessment, manifests, policy, format);
    view.skipped_components = skipped;
    (
        view,
        if attention {
            Outcome::Findings
        } else {
            Outcome::Success
        },
    )
}

fn write_result(
    mut result: view::View,
    report: &crate::api::audit::Report,
    format: Format,
    details: bool,
    output: &sbom::Output,
    stdout: &mut dyn Write,
    palette: Palette,
) -> Result<(), Error> {
    if format.includes_fact_json() {
        result.attach_dependency_context(&report.data);
    }
    if format == Format::Sarif || (format == Format::Text && !details) {
        presentation::remediation::group_actions(&mut result.remediation);
    }
    let write = |out: &mut dyn Write, palette| -> std::io::Result<()> {
        match format {
            Format::Text => render::write(&result, details, out, palette)?,
            Format::Sarif => sarif::write(&result, out)?,
            Format::Json => {
                serde_json::to_writer(&mut *out, &result.compact())
                    .map_err(std::io::Error::other)?;
                writeln!(out)?;
            }
            Format::PresentationJson => {
                serde_json::to_writer_pretty(&mut *out, &presentation::Document::new(&result))
                    .map_err(std::io::Error::other)?;
                writeln!(out)?;
            }
        }
        out.flush()
    };
    super::write_report(output, stdout, palette, |out, palette| {
        write(out, palette).map_err(Error::Output)
    })
}

#[cfg(test)]
mod tests;
