//! Human output for declared component usages and their scoped findings.

use std::collections::BTreeSet;
use std::io::{self, Write};

use super::{FixHints, list, safe};
use crate::audit::inventory::{Reason, Skipped};
use crate::commands::audit::view::{
    components::{Components, Finding, Gap, Row},
    human_severity,
};
use crate::style::Palette;

pub(super) fn write(
    results: &Components,
    skipped: Option<&[Skipped]>,
    details: bool,
    out: &mut dyn Write,
    palette: Palette,
) -> io::Result<()> {
    super::heading("Components audited", results.rows.len(), out, palette)?;
    for row in &results.rows {
        if details || !row.findings.is_empty() || !row.incomplete_checks.is_empty() {
            write_usage(row, skipped.is_some(), details, out)?;
        }
    }
    if let Some(entries) = skipped {
        write_skipped(entries, details, out)?;
    }
    Ok(())
}
pub(in crate::commands::audit) fn write_skipped(
    entries: &[Skipped],
    details: bool,
    out: &mut dyn Write,
) -> io::Result<()> {
    if details && let Some(note) = entries.iter().find(|e| !e.reason.actionable()) {
        writeln!(out, "\nInventory scope — {}.", note.reason.message())?;
    }
    let entries = entries.iter().filter(|e| e.reason.actionable());
    if entries.clone().next().is_none() {
        return Ok(());
    }
    writeln!(out, "\nIncomplete SBOM coverage")?;
    let mut groups = std::collections::BTreeMap::<_, Vec<_>>::new();
    for entry in entries {
        if !details
            && matches!(entry.reason, Reason::Unsupported)
            && let Some(kind) = &entry.package_type
        {
            groups.entry(kind).or_default().push(entry.name.as_str());
            continue;
        }
        let name = if entry.name.is_empty() {
            String::new()
        } else {
            format!(" ({})", safe(&entry.name))
        };
        let Some(position) = entry.position else {
            writeln!(out, "  Inventory{name} — {}.", entry.reason.message())?;
            resolution_reasons(&entry.reasons, out)?;
            continue;
        };
        writeln!(
            out,
            "  Entry {}{name} — {}.",
            position,
            entry.reason.message()
        )?;
    }
    for (kind, names) in groups {
        let examples = names
            .iter()
            .copied()
            .filter(|name| !name.trim().is_empty())
            .take(3)
            .collect::<Vec<_>>()
            .join(", ");
        write!(
            out,
            "  Scan could not map {} with {} package URLs to a supported source.",
            crate::commands::plural(names.len(), "package"),
            safe(kind)
        )?;
        if !examples.is_empty() {
            write!(out, " Examples: {}", safe(&examples))?;
        }
        writeln!(out)?;
    }
    Ok(())
}

fn resolution_reasons(reasons: &[String], out: &mut dyn Write) -> io::Result<()> {
    for reason in reasons {
        let text=crate::commands::evidence::reason(reason)
            .unwrap_or("Scan cannot interpret the recorded resolution reason. See JSON for the original value.");
        writeln!(out, "    {text}")?;
    }
    Ok(())
}

pub(in crate::commands::audit) fn write_usage(
    row: &Row,
    sbom: bool,
    details: bool,
    out: &mut dyn Write,
) -> io::Result<()> {
    usage_label(row, sbom, out)?;
    let mut shown = BTreeSet::new();
    for finding in &row.findings {
        let notes = finding.support.iter().filter(|note| shown.insert(*note));
        write_finding(finding, &hints(row, finding), notes, details, out)?;
    }
    for gap in &row.incomplete_checks {
        write_gap(gap, out)?;
    }
    Ok(())
}

pub(in crate::commands::audit) fn usage_label(
    row: &Row,
    sbom: bool,
    out: &mut dyn Write,
) -> io::Result<()> {
    let usage = &row.observation;
    if sbom {
        write!(out, "  {}", safe(&usage.coordinate()))?;
    } else {
        write!(out, "  {} ({})", safe(&usage.id), safe(&usage.target))?;
        if let Some(version) = &usage.version
            && !usage.target.ends_with(&format!("@{version}"))
        {
            write!(out, " at {}", safe(version))?;
        }
    }
    if let Some(note) = &row.support {
        write!(out, " — {note}")?;
    }
    if let Some(path) = &usage.path {
        write!(out, " [{}]", safe(path))?;
    }
    writeln!(out)?;
    Ok(())
}

pub(in crate::commands::audit) fn hints(row: &Row, finding: &Finding) -> FixHints {
    FixHints::new(
        row.observation.version.as_deref(),
        finding
            .facts
            .fixed_in_versions
            .as_deref()
            .unwrap_or_default(),
        &finding.facts.verified_remedies,
    )
}

pub(in crate::commands::audit) fn write_finding<'a>(
    finding: &Finding,
    hints: &FixHints,
    notes: impl IntoIterator<Item = &'a String>,
    details: bool,
    out: &mut dyn Write,
) -> io::Result<()> {
    let facts = &finding.facts;
    write!(out, "    {}", safe(&facts.advisory_id))?;
    if let Some(severity) = human_severity(facts.severity_score, facts.severity_type.as_deref()) {
        write!(out, " ({})", safe(&severity))?;
    }
    if let Some(summary) = &facts.summary {
        write!(out, " — {}", safe(summary))?;
    }
    if let Some(ignore) = &finding.ignore {
        write!(out, " (ignored: {})", safe(&ignore.reason))?;
    }
    writeln!(out)?;
    if facts.scope == "repository_commit" {
        writeln!(
            out,
            "      The advisory applies to the observed source commit."
        )?;
    }
    if let Some(conflict) = &hints.conflict {
        writeln!(out, "      {conflict}")?;
    }
    if !hints.verified.is_empty() {
        writeln!(
            out,
            "      Versions verified against this advisory: {}",
            hints.verified
        )?;
    }
    if !hints.reported.is_empty() {
        writeln!(out, "      Publisher-reported fixes: {}", hints.reported)?;
    }
    for note in notes {
        writeln!(out, "      {note}")?;
    }
    if !details {
        return Ok(());
    }
    for evidence in &facts.evidence {
        if let Some(url) = &evidence.advisory_url {
            writeln!(out, "      Advisory source: {}", safe(url))?;
        }
        if let Some(commits) = evidence
            .fixed_commits
            .as_ref()
            .filter(|commits| !commits.is_empty())
        {
            writeln!(
                out,
                "      Publisher-reported fix commits: {}",
                list(commits)
            )?;
        }
    }
    Ok(())
}

pub(in crate::commands::audit) fn write_gap(gap: &Gap, out: &mut dyn Write) -> io::Result<()> {
    let facts = &gap.facts;
    // Only rephrase generic service text. The same reason can carry a more
    // specific explanation or next step that must reach the reader intact.
    let explanation = match facts.message.trim() {
        "" => "The service could not complete a component check and gave no explanation.",
        "This audit has retained OSV Git ranges but no GitHub repository advisory read." => {
            "Scan could not check this repository's GitHub advisories."
        }
        "The local OSV corpus has no Git range claims for this repository." => {
            "The available OSV data contains no affected commit ranges for this repository."
        }
        "Repository Git findings describe source commits. Applicability to the selected action or workflow remains unproved." => {
            "Scan could not tell whether advisories for the repository affect this action or workflow."
        }
        "The OSV Git range check is incomplete for this commit." => {
            "Scan could not tell whether this commit falls within the affected range listed by OSV."
        }
        _ => &facts.message,
    };
    if let Some(id) = &facts.advisory_id {
        writeln!(out, "    {} — {}", safe(id), safe(explanation))?;
    } else {
        writeln!(out, "    {}", safe(explanation))?;
    }
    match facts.next_step.trim() {
        "" => {}
        "Compare the selected artifact path with the affected paths in the publisher's advisory." =>
        {
            writeln!(
                out,
                "      Compare the action or workflow path with the affected paths in the publisher's advisory."
            )?;
        }
        _ => writeln!(out, "      {}", safe(&facts.next_step))?,
    }
    if let Some(retry) = &facts.retry_at {
        writeln!(
            out,
            "      The service supplied a retry time of {}.",
            safe(retry)
        )?;
    }
    Ok(())
}
