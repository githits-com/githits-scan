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
    if evidence.explanation_too_long {
        writeln!(
            out,
            "    The supplied explanation exceeds Scan's length limit. See the original SBOM."
        )?;
    }
    if !details {
        return Ok(shortened | write_unresolved_license_summary(evidence, out)?);
    }
    if let Some(explanation) = &evidence.explanation {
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
    let location = evidence.locations.iter().min_by_key(|location| {
        let priority = match (source, location.kind) {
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
        };
        (priority, location.commit_sha.is_none())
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

pub(super) fn has_more(violation: &license::Violation) -> bool {
    if let Some(denial) = &violation.license_policy_evidence {
        let references = &denial.evidence.references;
        return !denial.limitations.is_empty()
            || references.len() > 2
            || (references.len() == 2 && references.iter().any(|r| r.url.is_some()));
    }
    let Some(evidence) = &violation.unresolved_license_evidence else {
        return false;
    };
    evidence.locations.len() > 1
        || (evidence.explanation.is_some() && !evidence.limitations.is_empty())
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
    let message = if limitation.source == "repository"
        && limitation.code == "inspection_unavailable"
        && limitation
            .message
            .starts_with("A release checkout outcome was first recorded at ")
        && limitation
            .message
            .contains(": version_not_resolved: ref_not_found.")
    {
        "A previous checkout could not find the requested revision. Its current availability is unverified."
    } else {
        &limitation.message
    };
    display::field(out, label, message, true)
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
    details: bool,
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
    if let Some(explanation) = &denial.explanation {
        shortened |= display::field(out, "    License evidence: ", explanation, true)?;
    }
    if details {
        for limitation in &denial.limitations {
            shortened |= write_license_limitation(limitation, out)?;
        }
    }
    // References support the whole set. Their order does not map them to rejected IDs.
    if !details && let [first, second, rest @ ..] = evidence.references.as_slice() {
        let prefix = if rest.is_empty() {
            "    Review sources: ".to_owned()
        } else {
            format!("    Review sources (2 of {}): ", evidence.references.len())
        };
        let first = display::Text::new(&first.label, display::DETAIL);
        let second = display::Text::new(&second.label, display::DETAIL);
        let width = prefix.len() + first.value.chars().count() + 2 + second.value.chars().count();
        let separator = if width <= display::WRAP_WIDTH {
            ", "
        } else {
            "\n      "
        };
        writeln!(out, "{prefix}{}{separator}{}", first.value, second.value)?;
        return Ok(shortened || first.shortened || second.shortened);
    }
    let label = if details {
        "    Evidence location: "
    } else {
        "    Review source: "
    };
    for reference in &evidence.references {
        shortened |= display::field(out, label, &reference.label, false)?;
        if let Some(url) = &reference.url {
            shortened |= display::field(out, "      Source URL: ", url, false)?;
        }
    }
    Ok(shortened)
}

/// Rejected IDs are validated SPDX identifiers. Wrap between IDs so a long
/// verdict never drops a rejected term or splits its spelling.
pub(super) fn write_rejected(ids: &[String], out: &mut dyn Write) -> std::io::Result<()> {
    let prefix = "    Rejected SPDX IDs: ";
    write!(out, "{prefix}")?;
    let mut width = prefix.len();
    for (index, id) in ids.iter().enumerate() {
        if index > 0 && width + id.len() + 2 > display::WRAP_WIDTH {
            write!(out, ",\n      ")?;
            width = 6;
        } else if index > 0 {
            write!(out, ", ")?;
            width += 2;
        }
        write!(out, "{id}")?;
        width += id.len();
    }
    writeln!(out)
}
