//! Human output for declared component usages and their scoped findings.

use std::io::{self, Write};

use super::{list, safe};
use crate::commands::audit::view::{
    components::{Components, Finding, Gap, Row},
    human_severity,
};
use crate::style::Palette;

pub(super) fn write(
    results: &Components,
    details: bool,
    out: &mut dyn Write,
    palette: Palette,
) -> io::Result<()> {
    super::heading("Components audited", results.rows.len(), out, palette)?;
    for row in &results.rows {
        if details || !row.findings.is_empty() || !row.incomplete_checks.is_empty() {
            write_usage(row, details, out)?;
        }
    }
    Ok(())
}

fn write_usage(row: &Row, details: bool, out: &mut dyn Write) -> io::Result<()> {
    usage_label(row, out)?;
    for finding in &row.findings {
        write_finding(finding, details, out)?;
    }
    for gap in &row.incomplete_checks {
        write_gap(gap, out)?;
    }
    Ok(())
}

pub(in crate::commands::audit) fn usage_label(row: &Row, out: &mut dyn Write) -> io::Result<()> {
    let usage = &row.observation;
    write!(out, "  {} ({})", safe(&usage.id), safe(&usage.target))?;
    if let Some(version) = &usage.version
        && !usage.target.ends_with(&format!("@{version}"))
    {
        write!(out, " at {}", safe(version))?;
    }
    if let Some(path) = &usage.path {
        write!(out, " [{}]", safe(path))?;
    }
    writeln!(out)?;
    Ok(())
}

pub(in crate::commands::audit) fn write_finding(
    finding: &Finding,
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
    if !facts.verified_remedies.is_empty() {
        writeln!(
            out,
            "      Versions verified against this advisory: {}",
            list(&facts.verified_remedies)
        )?;
    }
    if let Some(fixes) = facts
        .fixed_in_versions
        .as_ref()
        .filter(|fixes| !fixes.is_empty())
    {
        writeln!(out, "      Publisher-reported fixes: {}", list(fixes))?;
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
    let explanation = if facts.message.trim().is_empty() {
        "The service could not complete a component check and gave no explanation."
    } else {
        &facts.message
    };
    writeln!(out, "    {}", safe(explanation))?;
    if !facts.next_step.trim().is_empty() {
        writeln!(out, "      {}", safe(&facts.next_step))?;
    }
    Ok(())
}
