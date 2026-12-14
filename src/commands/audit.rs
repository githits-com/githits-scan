//! One combined audit submission, truthful outcomes and injected-stream rendering.

use std::io::Write;
use std::path::Path;

use super::{Error, Outcome, sbom, upload};
use crate::api::AuditApi;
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
    /// Existing curated fact JSON.
    Json,
    /// Versioned facts and shared remediation explanations.
    PresentationJson,
    /// SARIF 2.1.0 for GitHub code scanning.
    Sarif,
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
    let report = api
        .audit(
            prepared.upload,
            prepared.minimum_release_age_days,
            &mut |event| {
                if super::progress::visible(event, request.format == Format::Text && !request.quiet)
                {
                    super::progress::write_audit(event, stderr)
                } else {
                    Ok(())
                }
            },
        )
        .map_err(|error| component_admission(error, prepared.component.as_ref()))?;
    if prepared.component.is_some() && report.data.components.is_none() {
        return Err(crate::api::ApiError::Protocol {
            reason: "the service omitted the assessment for the submitted component manifest",
            request_id: None,
        }
        .into());
    }
    if let Some(path) = request.save_analysis {
        saved::save(path, &report, &prepared.manifests, &prepared.audit_policy)?;
    }
    let (view, outcome) = project(&report, prepared.manifests, &prepared.audit_policy);
    write_result(
        &view,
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

fn component_admission(
    mut error: crate::api::ApiError,
    component: Option<&upload::ComponentManifest>,
) -> Error {
    let Some(component) = component else {
        return error.into();
    };
    let crate::api::ApiError::Problem { problem, .. } = &mut error else {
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
) -> (view::View, Outcome) {
    let assessment = crate::audit::assess(report, policy);
    let attention = assessment.attention;
    (
        view::View::new(report, &assessment, manifests, policy),
        if attention {
            Outcome::Findings
        } else {
            Outcome::Success
        },
    )
}

fn write_result(
    view: &view::View,
    format: Format,
    details: bool,
    output: &sbom::Output,
    stdout: &mut dyn Write,
    palette: Palette,
) -> Result<(), Error> {
    let write = |out: &mut dyn Write, palette| -> std::io::Result<()> {
        match format {
            Format::Text => render::write(view, details, out, palette)?,
            Format::Sarif => sarif::write(view, out)?,
            Format::Json => {
                serde_json::to_writer_pretty(&mut *out, view).map_err(std::io::Error::other)?;
                writeln!(out)?;
            }
            Format::PresentationJson => {
                serde_json::to_writer_pretty(&mut *out, &presentation::Document::new(view))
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
