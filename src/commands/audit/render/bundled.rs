//! Conditional archive matches and check limits in the full audit report.
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::io::{self, Write};

use crate::api::audit::bundled::Gap;
use crate::style::Palette;

use super::super::view::{ArchiveCheck, Bundled, BundledMatch};
use super::{list, noun, remediation::line, safe};

pub(in crate::commands::audit) fn write(
    bundled: &Bundled,
    sbom: bool,
    details: bool,
    out: &mut dyn Write,
    palette: Palette,
) -> io::Result<()> {
    if !bundled.groups.is_empty() {
        writeln!(
            out,
            "\n{}",
            palette.bold("Potentially applicable advisories for bundled components")
        )?;
        writeln!(
            out,
            "  Check which archive your deployment installs. Only matches for that archive apply."
        )?;
        for group in &bundled.groups {
            match_line(group, sbom, details, out)?;
        }
        if details {
            writeln!(out, "  Look up an advisory with `githits vulns <ID>`.")?;
        }
    }
    coverage(bundled, details, details, out, palette)
}

pub(in crate::commands::audit) fn match_line(
    group: &BundledMatch,
    sbom: bool,
    details: bool,
    out: &mut dyn Write,
) -> io::Result<()> {
    let g = &group.facts;
    let count = (group.unignored + group.ignored_advisories.len()) as u64;
    let mut row = format!(
        "{} ships {} {} ({}) — {count} {} [{}]",
        safe(&g.coordinate.to_string()),
        safe(&g.component),
        safe(&g.component_version),
        platform(&g.platform),
        noun(count, "advisory", "advisories"),
        archive_name(&g.artifact_path)
    );
    if !group.ignored_advisories.is_empty() {
        let _ = write!(row, " ({} ignored)", group.ignored_advisories.len());
    }
    if group.attribution_unverified {
        row.push_str(" (Scan could not verify the archive source or advisory count)");
    }
    line(&row, "  ", out)?;
    if details {
        match_details(group, sbom, out)?;
    }
    Ok(())
}

fn match_details(group: &BundledMatch, sbom: bool, out: &mut dyn Write) -> io::Result<()> {
    let g = &group.facts;
    writeln!(out, "    Archive: {}", safe(&g.artifact_path))?;
    writeln!(out, "    Archive digest: {}", safe(&g.artifact_digest))?;
    for path in &g.member_paths {
        writeln!(out, "    Archive member: {}", safe(path))?;
    }
    for input in g.inputs.iter().flatten() {
        write!(out, "    Lockfile: {}", safe(&input.path))?;
        if !input.libc.is_empty() {
            write!(out, " (libc: {})", list(&input.libc))?;
        }
        writeln!(out)?;
    }
    if sbom {
        let entries = g
            .component_observation_ids
            .iter()
            .flatten()
            .filter_map(|id| crate::audit::inventory::Observation::position(id));
        for position in entries {
            writeln!(out, "    SBOM entry {position}")?;
        }
    } else if !group.attribution_unverified && g.scope == "selected_component" {
        writeln!(out, "    The submitted component identifies this archive.")?;
    }
    for id in &g.advisory_ids {
        write!(out, "    Advisory: {}", safe(id))?;
        if let Ok(index) = group
            .ignored_advisories
            .binary_search_by(|ignore| ignore.id.cmp(id))
        {
            let ignore = &group.ignored_advisories[index];
            write!(out, " (ignored: {})", safe(&ignore.reason))?;
        }
        writeln!(out)?;
    }
    Ok(())
}

pub(in crate::commands::audit) fn coverage(
    bundle: &Bundled,
    details: bool,
    archive_identity: bool,
    out: &mut dyn Write,
    palette: Palette,
) -> io::Result<()> {
    let coverage = &bundle.coverage;
    let no_matches = bundle.groups.is_empty();
    if !(bundle.coverage_incomplete || details && no_matches) {
        return Ok(());
    }
    writeln!(out, "\n{}", palette.bold("Bundled component checks"))?;
    if details && no_matches {
        let statement = if coverage
            .checked_artifacts
            .iter()
            .any(|a| a.facts.status == "checked")
        {
            "No bundled advisory matches were reported for the checked archives."
        } else {
            "The service reported no completed archive checks."
        };
        writeln!(out, "  {statement}")?;
    }
    if !details {
        let unsupported = coverage
            .checked_artifacts
            .iter()
            .filter(|a| a.facts.status == "unsupported")
            .count() as u64;
        if unsupported != 0 {
            writeln!(
                out,
                "  The service does not support checking {unsupported} {} in this report.",
                noun(unsupported, "archive", "archives")
            )?;
        }
    }
    if !coverage.unchecked_formats.is_empty() {
        let formats = format_names(&coverage.unchecked_formats);
        line(
            &format!("The service could not verify which archives were selected for {formats}."),
            "  ",
            out,
        )?;
    }
    let described: BTreeSet<_> = coverage
        .gaps
        .iter()
        .map(|gap| &gap.facts)
        .filter_map(|gap| {
            Some((
                &gap.coordinate,
                gap.platform.as_deref()?,
                gap.artifact_path.as_deref()?,
                gap.artifact_digest.as_deref()?,
            ))
        })
        .collect();
    for artifact in coverage.checked_artifacts.iter().map(|check| &check.facts) {
        let archive = (
            &artifact.coordinate,
            artifact.platform.as_str(),
            artifact.artifact_path.as_str(),
            artifact.artifact_digest.as_str(),
        );
        let explanation = match artifact.status.as_str() {
            "checked" if details && no_matches => "The archive was inspected.",
            "partial" if described.contains(&archive) => continue,
            "partial" => {
                "The service reported an unfinished archive check without explaining what remained unchecked."
            }
            "unsupported" if details => "The service does not support checking this archive.",
            "checked" | "unsupported" => continue,
            _ => "Scan could not confirm what the service checked for this archive.",
        };
        let row = format!(
            "{} ({}, {}): {explanation}",
            safe(&artifact.coordinate.to_string()),
            platform(&artifact.platform),
            archive_name(&artifact.artifact_path)
        );
        line(&row, "  ", out)?;
        if archive_identity {
            writeln!(out, "    Archive: {}", safe(&artifact.artifact_path))?;
            writeln!(
                out,
                "    Archive digest: {}",
                safe(&artifact.artifact_digest)
            )?;
        }
    }
    for gaps in coverage.gaps.chunk_by(|a, b| same_gap(&a.facts, &b.facts)) {
        gap_line(gaps, archive_identity, out)?;
    }
    Ok(())
}

fn format_names(values: &[String]) -> String {
    values
        .iter()
        .map(|value| match value.as_str() {
            "LOCKFILE_FORMAT_BUN_TEXT" => "Bun",
            "LOCKFILE_FORMAT_DENO" => "Deno",
            "LOCKFILE_FORMAT_YARN_CLASSIC" => "Yarn Classic",
            "LOCKFILE_FORMAT_YARN_BERRY" => "Yarn Berry",
            "gradle" => "Gradle",
            _ => "an unrecognized lockfile format",
        })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>()
        .join(", ")
}

fn same_gap(a: &Gap, b: &Gap) -> bool {
    a.reason == b.reason
        && a.message == b.message
        && a.next_step == b.next_step
        && a.check == b.check
        && a.retry_at == b.retry_at
        && a.platform == b.platform
        && a.artifact_path == b.artifact_path
        && a.artifact_digest == b.artifact_digest
}

fn gap_line(gaps: &[ArchiveCheck<Gap>], details: bool, out: &mut dyn Write) -> io::Result<()> {
    let gap = &gaps[0].facts;
    let mut row = gaps
        .iter()
        .map(|g| safe(&g.facts.coordinate.to_string()))
        .collect::<Vec<_>>()
        .join(", ");
    if let Some(value) = &gap.platform {
        let _ = write!(row, " ({})", platform(value));
    }
    if let Some(path) = &gap.artifact_path {
        let _ = write!(row, " [{}]", archive_name(path));
    }
    let message = if gap.message.trim().is_empty() {
        "The service could not complete a bundled component check and supplied no explanation."
            .into()
    } else {
        safe(&gap.message)
    };
    line(&format!("{row} — {message}"), "  ", out)?;
    if details {
        if let Some(path) = &gap.artifact_path {
            writeln!(out, "    Archive: {}", safe(path))?;
        }
        if let Some(digest) = &gap.artifact_digest {
            writeln!(out, "    Archive digest: {}", safe(digest))?;
        }
    }
    if !gap.next_step.trim().is_empty() {
        if gap.reason == "gradle_jar_checksum_unrecorded" {
            line(
                "Scan does not upload Gradle verification metadata. Use the Audit API with the lockfile.",
                "    ",
                out,
            )?;
        }
        line(&safe(&gap.next_step), "    ", out)?;
    }
    if let Some(retry) = &gap.retry_at {
        writeln!(
            out,
            "    The service supplied a retry time of {}.",
            safe(retry)
        )?;
    }
    Ok(())
}

fn archive_name(path: &str) -> String {
    safe(path.rsplit('/').next().unwrap_or(path))
}

fn platform(value: &str) -> String {
    match value {
        "linux-x64" => "Linux x64".into(),
        "any" => "universal".into(),
        _ => safe(value),
    }
}
