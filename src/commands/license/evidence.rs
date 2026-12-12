//! Supporting evidence beneath each license policy finding.

use std::io::Write;

use super::display;
use crate::license;

pub(super) fn write_unresolved(
    evidence: &license::UnresolvedLicenseEvidence,
    out: &mut dyn Write,
    details: bool,
) -> std::io::Result<bool> {
    let mut shortened = display::field(
        out,
        "    Observed license terms: ",
        &evidence.observed_licenses.join(", "),
        false,
    )?;
    if !details {
        return Ok(shortened | write_unresolved_license_summary(evidence, out)?);
    }
    if let Some(explanation) = distinct_explanation(evidence) {
        shortened |= display::field(out, "    License evidence: ", explanation, true)?;
    }
    for limitation in &evidence.limitations {
        shortened |= write_license_limitation(limitation, out)?;
    }
    for location in &evidence.locations {
        shortened |= write_license_location(location, out, false)?;
    }
    Ok(shortened)
}

fn write_unresolved_license_summary(
    evidence: &license::UnresolvedLicenseEvidence,
    out: &mut dyn Write,
) -> std::io::Result<bool> {
    use license::LicenseLocationKind;

    let limitation =
        evidence
            .limitations
            .iter()
            .min_by_key(|limitation| match limitation.source.as_str() {
                "repository" => 0,
                "publisher" => 1,
                "provider" => 2,
                _ => 3,
            });
    let source = limitation.map(|limitation| limitation.source.as_str());
    let location = evidence
        .locations
        .iter()
        .min_by_key(|location| match (source, location.kind) {
            (Some("repository"), LicenseLocationKind::RepositoryDeclaration)
            | (Some("publisher"), LicenseLocationKind::PublisherReference) => 0,
            (
                Some("repository"),
                LicenseLocationKind::RepositoryFile
                | LicenseLocationKind::RepositorySourceHeader
                | LicenseLocationKind::RepositoryAttribution
                | LicenseLocationKind::RepositoryInspection,
            ) => 1,
            _ => 2,
        });
    let mut shortened = if let Some(limitation) = limitation {
        write_license_limitation(limitation, out)?
    } else {
        display::field(
            out,
            "    License evidence: ",
            evidence.explanation.as_deref().unwrap_or_default(),
            true,
        )?
    };
    if let Some(provider) = no_file_provider_response(evidence) {
        shortened |= write_license_limitation(provider, out)?;
    }
    if let Some(location) = location {
        shortened |= write_license_location(location, out, true)?;
    }
    Ok(shortened)
}

// The same producer message can be both the overview and an attributed limitation.
fn distinct_explanation(evidence: &license::UnresolvedLicenseEvidence) -> Option<&str> {
    evidence.explanation.as_deref().filter(|text| {
        !evidence
            .limitations
            .iter()
            .any(|limit| limit.message.trim() == text.trim())
    })
}

pub(super) fn has_more(evidence: &license::UnresolvedLicenseEvidence) -> bool {
    evidence.locations.len() > 1
        || (distinct_explanation(evidence).is_some() && !evidence.limitations.is_empty())
        || evidence.limitations.len()
            > 1 + usize::from(no_file_provider_response(evidence).is_some())
}

fn no_file_provider_response(
    evidence: &license::UnresolvedLicenseEvidence,
) -> Option<&license::LicenseLimitation> {
    // A completed file selection and the provider response are separate observations.
    if evidence
        .locations
        .iter()
        .any(|location| location.kind == license::LicenseLocationKind::RepositoryInspection)
        && evidence
            .limitations
            .iter()
            .any(|limitation| limitation.source == "repository")
    {
        return evidence
            .limitations
            .iter()
            .find(|limitation| limitation.source == "provider");
    }
    None
}

fn write_license_limitation(
    limitation: &license::LicenseLimitation,
    out: &mut dyn Write,
) -> std::io::Result<bool> {
    let label = match limitation.source.as_str() {
        "publisher" => "    Publisher: ",
        "repository" => "    Repository: ",
        "provider" => "    Provider: ",
        "context" => "    License context: ",
        "stored_label" => "    Stored license label: ",
        _ => "    Limitation: ",
    };
    display::field(out, label, &limitation.message, true)
}

fn write_license_location(
    location: &license::LicenseEvidenceLocation,
    out: &mut dyn Write,
    compact: bool,
) -> std::io::Result<bool> {
    use license::LicenseLocationKind;

    let label = match location.kind {
        LicenseLocationKind::RepositoryFile => "    Repository file: ",
        LicenseLocationKind::RepositoryDeclaration => "    Repository declaration evidence: ",
        LicenseLocationKind::RepositorySourceHeader => "    Source header: ",
        LicenseLocationKind::RepositoryAttribution => "    Repository license attribution: ",
        LicenseLocationKind::RepositoryInspection => "    Repository inspection: ",
        LicenseLocationKind::PublisherReference => "    Publisher license reference (unread): ",
        LicenseLocationKind::LicenseReference => "    License reference: ",
    };
    let prefer_link = compact && location.kind != LicenseLocationKind::RepositoryInspection;
    let text = match (location.path.as_deref(), location.commit_sha.as_deref()) {
        (Some(path), Some(commit)) => Some(format!("{path} at commit {commit}")),
        (Some(path), None) => Some(path.to_owned()),
        (None, Some(commit)) => Some(format!("commit {commit}")),
        (None, None) => None,
    };
    let url = location.url.as_deref();
    let use_inline_link = (prefer_link || text.is_none()) && url.is_some();
    let value = if use_inline_link {
        url
    } else {
        text.as_deref()
    }
    .unwrap_or_default();
    let mut shortened = display::field(out, label, value, false)?;
    if let Some(expression) = &location.declared_expression {
        shortened |= display::field(out, "      Declared in this file: ", expression, false)?;
    }
    if let Some(term) = location
        .detected_license
        .as_deref()
        .filter(|term| Some(*term) != location.declared_expression.as_deref())
    {
        shortened |= display::field(out, "      Reported file term: ", term, false)?;
    }
    if let Some(url) = url.filter(|_| !use_inline_link) {
        shortened |= display::field(out, "      Source URL: ", url, false)?;
    }
    Ok(shortened)
}

pub(super) fn write_denial(
    denial: &license::PolicyEvidenceDenial,
    terms_shortened: bool,
    out: &mut dyn Write,
) -> std::io::Result<bool> {
    let evidence = &denial.evidence;
    let mut shortened = false;
    if terms_shortened {
        shortened |= display::field(
            out,
            "    Reported SPDX IDs: ",
            &evidence.terms.join(", "),
            false,
        )?;
    }
    shortened |= display::field(
        out,
        "    Rejected SPDX IDs: ",
        &denial.rejected_ids.join(", "),
        false,
    )?;
    if let Some(explanation) = &denial.explanation {
        shortened |= display::field(out, "    License evidence: ", explanation, true)?;
    }
    for reference in &evidence.references {
        shortened |= display::field(out, "    Evidence location: ", &reference.label, false)?;
        if let Some(url) = &reference.url {
            shortened |= display::field(out, "      Source URL: ", url, false)?;
        }
    }
    Ok(shortened)
}
