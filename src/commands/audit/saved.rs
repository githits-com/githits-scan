//! Explicit analysis files; replay never reaches discovery or credential setup.
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::Path;

use super::{Error, Format, Outcome, ReplayMode, ReplayRequest, view};
use crate::api::audit::Report;
use crate::audit::{explain, saved};
use crate::style::Palette;

pub(super) fn preflight(path: &Path) -> Result<(), Error> {
    match fs::symlink_metadata(path) {
        Ok(_) => Err(Error::AnalysisExists {
            path: path.to_path_buf(),
        }),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            super::super::destination::destination(path).map(|_| ())
        }
        Err(source) => Err(Error::OutputFile {
            path: path.to_path_buf(),
            source,
        }),
    }
}

pub(super) fn save(
    path: &Path,
    report: &Report,
    manifests: &[String],
    policy: &crate::config::Audit,
    skipped: Option<&[crate::audit::inventory::Skipped]>,
    locations: &crate::audit::locations::Locations,
) -> Result<(), Error> {
    let bytes = saved::encode(
        report,
        &manifests.iter().cloned().collect(),
        policy,
        skipped,
        locations,
    )
    .map_err(|error| Error::SaveAnalysis {
        path: path.to_path_buf(),
        reason: error.to_string(),
    })?;
    let write = || {
        let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
        file.write_all(&bytes)?;
        file.flush()
    };
    write().map_err(|source| Error::OutputFile {
        path: path.to_path_buf(),
        source,
    })
}

fn load(path: &Path) -> Result<saved::Analysis, Error> {
    let bytes = super::super::read_selected(path)?;
    saved::decode(&bytes).map_err(|error| Error::InvalidAnalysis {
        path: path.to_path_buf(),
        reason: error.to_string(),
    })
}

pub(super) fn replay(
    request: &ReplayRequest<'_>,
    out: &mut dyn std::io::Write,
    palette: Palette,
) -> Result<Outcome, Error> {
    let analysis = load(request.file)?;
    if let super::sbom::Output::File(output) = &request.output
        && super::super::destination::aliases(request.file, output)?
    {
        return Err(Error::InvalidAnalysis {
            path: request.file.to_owned(),
            reason: "choose a different file for the report so it cannot overwrite the analysis"
                .into(),
        });
    }
    let format = match request.mode {
        ReplayMode::Report(format) => format,
        ReplayMode::Explain { json: true, .. } => Format::Json,
        ReplayMode::Explain { json: false, .. } => Format::Text,
    };
    let (mut result, outcome) = super::project(
        &analysis.report,
        analysis.selected_manifests.into_iter().collect(),
        &analysis.audit_policy,
        analysis.skipped_components,
        format,
    );
    match request.mode {
        ReplayMode::Explain { package, json } => {
            let mut selected = explain::select(&analysis.report, package).ok_or_else(|| {
                Error::NoAuditPackage {
                    candidates: super::explain::candidates(&result, package),
                }
            })?;
            select_recommendations(&mut result, &mut selected);
            super::super::write_report(&request.output, out, palette, |out, _| {
                super::explain::write(
                    &result,
                    &analysis.provenance,
                    &selected,
                    json,
                    request.details,
                    out,
                )
                .map_err(Error::Output)
            })?;
        }
        ReplayMode::Report(format) => {
            result.locations = analysis.locations;
            result.analysis = Some(analysis.provenance);
            super::write_result(
                result,
                &analysis.report,
                format,
                request.details,
                &request.output,
                out,
                palette,
            )?;
        }
    }
    Ok(outcome)
}

fn select_recommendations(result: &mut view::View, selected: &mut explain::Explanation<'_>) {
    let view::remediation::State::Present(data) = &mut result.remediation else {
        return;
    };
    data.select_decisions(&selected.finding_indices);
    data.recommendations = std::mem::take(&mut data.recommendations)
        .into_iter()
        .enumerate()
        .filter_map(|(i, mut r)| {
            if !selected.recommendation_indices.contains(&i) {
                return None;
            }
            r.occurrence_scope = selected.recommendation_scopes.remove(&i);
            Some(r)
        })
        .collect();
}
