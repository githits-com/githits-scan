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
) -> io::Result<bool> {
    let sbom = skipped.is_some();
    let has_findings_or_gaps =
        |row: &Row| !row.findings.is_empty() || !row.incomplete_checks.is_empty();
    let mut attention = results
        .rows
        .iter()
        .filter(|row| has_findings_or_gaps(row))
        .peekable();
    let mut after_section = attention.peek().is_some() || results.rows.is_empty();
    if after_section {
        writeln!(
            out,
            "{} ({})",
            palette.bold("Components audited"),
            results.rows.len()
        )?;
    }
    let mut has_details = false;
    for row in attention {
        write_findings(row, sbom, details, out)?;
        has_details |= write_checks(row, details, out)?;
    }
    let remaining = results.rows.iter().filter(|row| !has_findings_or_gaps(row));
    for (identified, heading) in [
        (false, "Supplied component identities"),
        (true, "No findings or gaps reported in direct checks"),
    ] {
        let rows = remaining
            .clone()
            .filter(|row| has_assessment(row) == identified);
        let count = rows.clone().count();
        if count == 0 {
            continue;
        }
        let limit = if details { count } else { PREVIEW };
        if after_section {
            writeln!(out)?;
        }
        after_section = true;
        preview_heading(heading, count, limit, out, palette)?;
        has_details |= count > limit;
        if !identified {
            writeln!(out, "  The report does not identify what was assessed.")?;
        }
        for row in rows.take(limit) {
            write_observation(row, sbom, out)?;
        }
    }
    if let Some(entries) = skipped {
        write_skipped(entries, details, out)?;
        has_details |= entries
            .iter()
            .any(|entry| !entry.reason.actionable() || grouped_package_type(entry).is_some());
    }
    Ok(has_details
        || results.findings().any(|finding| {
            finding.facts.evidence.iter().any(|evidence| {
                evidence.advisory_url.is_some()
                    || evidence
                        .fixed_commits
                        .as_ref()
                        .is_some_and(|commits| !commits.is_empty())
            })
        }))
}

const PREVIEW: usize = 5;

fn preview_heading(
    heading: &str,
    count: usize,
    limit: usize,
    out: &mut dyn Write,
    palette: Palette,
) -> io::Result<()> {
    let heading = palette.bold(heading);
    if count > limit {
        writeln!(out, "{heading} ({count}, showing first {limit})")
    } else {
        writeln!(out, "{heading} ({count})")
    }
}

fn grouped_package_type(entry: &Skipped) -> Option<&str> {
    if matches!(entry.reason, Reason::Unsupported) {
        return entry.package_type.as_deref();
    }
    None
}

fn nonblank(value: Option<&str>) -> Option<&str> {
    value.filter(|text| !text.trim().is_empty())
}

fn has_assessment(row: &Row) -> bool {
    let usage = &row.observation;
    [
        &usage.assessed_version,
        &usage.commit_sha,
        &usage.version_commit_sha,
    ]
    .into_iter()
    .any(|value| nonblank(value.as_deref()).is_some())
}

fn write_observation(row: &Row, sbom: bool, out: &mut dyn Write) -> io::Result<()> {
    // The lifecycle section reports support once per subject and release line.
    label(row, sbom, None, out)?;
    let usage = &row.observation;
    if let Some(version) = nonblank(usage.assessed_version.as_deref())
        && Some(version) != usage.version.as_deref()
    {
        write!(out, ", assessed as {}", safe(version))?;
    }
    let observed = nonblank(usage.commit_sha.as_deref());
    let release = nonblank(usage.version_commit_sha.as_deref());
    if let Some(commit) = observed {
        let role = if observed == release {
            "ref and release commit"
        } else {
            "commit"
        };
        write!(out, ", {role} {:.12}", safe(commit))?;
    }
    if let Some(commit) = release
        && release != observed
    {
        write!(out, ", release commit {:.12}", safe(commit))?;
    }
    writeln!(out)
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
        if !details && let Some(kind) = grouped_package_type(entry) {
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
    // Focused explanations and SARIF notices keep individual checks.
    write_findings(row, sbom, details, out)?;
    write_checks(row, true, out)?;
    Ok(())
}

fn write_findings(row: &Row, sbom: bool, details: bool, out: &mut dyn Write) -> io::Result<()> {
    usage_label(row, sbom, out)?;
    let mut shown = BTreeSet::new();
    for finding in &row.findings {
        let notes = finding.support.iter().filter(|note| shown.insert(*note));
        write_finding(finding, &hints(row, finding), notes, details, out)?;
    }
    Ok(())
}

fn write_checks(row: &Row, details: bool, out: &mut dyn Write) -> io::Result<bool> {
    if row.incomplete_checks.is_empty() {
        return Ok(false);
    }
    if row.findings.is_empty() {
        writeln!(out, "    Incomplete checks")?;
    } else {
        writeln!(
            out,
            "    Incomplete checks — one check can be inconclusive even when another found a match"
        )?;
    }
    let compact = !details && row.incomplete_checks.len() > PREVIEW;
    let mut summaries = BTreeSet::new();
    let mut missing_fixes = BTreeSet::new();
    for gap in &row.incomplete_checks {
        let facts = &gap.facts.evidence;
        if !compact || facts.retry_at.is_some() {
            write_gap(gap, out)?;
            continue;
        }
        if facts.check == "publisher_fix"
            && facts.reason == "publisher_product_fix_boundary_unproved"
            && let Some(id) = &facts.advisory_id
        {
            missing_fixes.insert(id);
            continue;
        }
        if let Some(summary) = check_summary(gap) {
            summaries.insert(summary);
            continue;
        }
        write_gap(gap, out)?;
    }
    for summary in &summaries {
        super::remediation::line(summary, "      ", out)?;
    }
    let shortened = !summaries.is_empty() || !missing_fixes.is_empty();
    if !missing_fixes.is_empty() {
        let ids = list(missing_fixes);
        super::remediation::line(
            &format!(
                "Scan could not verify a fixed version for {ids}. Check the release notes before upgrading."
            ),
            "      ",
            out,
        )?;
    }
    Ok(shortened)
}

// A single advisory can have several independent checks. Summarize the
// limitation once per usage without adding overlapping advisory counts.
fn check_summary(gap: &Gap) -> Option<&'static str> {
    let facts = &gap.facts.evidence;
    Some(match (facts.check.as_str(), facts.reason.as_str()) {
        ("repository_ancestry", "diverged_git_fix_boundary" | "release_range_unresolved") => {
            "The commit history is inconclusive. Check release notes for backported fixes."
        }
        ("repository_ancestry", "release_tag_unproved") => {
            "Some release tags could not be verified. Compare the upstream tags with their commits."
        }
        (
            "repository_ancestry",
            "ambiguous_last_affected"
            | "incomparable_git_boundaries"
            | "point_git_unknown"
            | "invalid_events",
        ) => {
            "Some commit ranges are unclear. Check which releases the publisher lists as affected."
        }
        (
            "repository_release",
            "invalid_range" | "product_range_unsupported" | "unqualified_package",
        ) => {
            "Some version ranges are unclear. Compare this release with the publisher’s affected versions."
        }
        ("repository_release", "go_module_tags_not_checked") => {
            "Go module checks are incomplete. Compare module tags with the publisher’s advisory."
        }
        _ => return None,
    })
}

pub(in crate::commands::audit) fn usage_label(
    row: &Row,
    sbom: bool,
    out: &mut dyn Write,
) -> io::Result<()> {
    label(row, sbom, row.support.as_deref(), out)?;
    writeln!(out)
}

fn label(row: &Row, sbom: bool, support: Option<&str>, out: &mut dyn Write) -> io::Result<()> {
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
    if let Some(note) = support {
        write!(out, " — {note}")?;
    }
    if let Some(path) = &usage.path {
        write!(out, " [{}]", safe(path))?;
    }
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
        if ignore.id == facts.advisory_id {
            write!(out, " (ignored: {})", safe(&ignore.reason))?;
        } else {
            write!(
                out,
                " (ignored through {}: {})",
                safe(&ignore.id),
                safe(&ignore.reason)
            )?;
        }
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
    let mut sources = BTreeSet::new();
    for evidence in &facts.evidence {
        if let Some(url) = &evidence.advisory_url
            && sources.insert(url)
        {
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
    let facts = &gap.facts.evidence;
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
        let explanation = explanation
            .strip_prefix(id)
            .and_then(|rest| rest.strip_prefix(" — "))
            .unwrap_or(explanation);
        writeln!(out, "      {} — {}", safe(id), safe(explanation))?;
    } else {
        writeln!(out, "      {}", safe(explanation))?;
    }
    match facts.next_step.trim() {
        "" => {}
        "Compare the selected artifact path with the affected paths in the publisher's advisory." =>
        {
            writeln!(
                out,
                "        Compare the action or workflow path with the affected paths in the publisher's advisory."
            )?;
        }
        _ => writeln!(out, "        {}", safe(&facts.next_step))?,
    }
    if let Some(retry) = &facts.retry_at {
        writeln!(
            out,
            "        The service supplied a retry time of {}.",
            safe(retry)
        )?;
    }
    Ok(())
}
