//! Reader-facing groups of service-authored fix explanations.
use std::collections::BTreeSet;
use std::io::{self, Write};

use super::super::{View, list, safe};
use crate::api::audit::report::FixExplanation;
use crate::commands::audit::view::{Finding, UNBOUND_FIX_EXPLANATIONS};
use crate::commands::plural;
use crate::style::Palette;

const PREVIEW_GROUPS: usize = 8;
const PREVIEW_PACKAGES: usize = 4;

struct Group<'a> {
    row: &'a FixExplanation<Vec<usize>>,
    findings: Vec<&'a Finding>,
}

fn groups(view: &View, include_ignored: bool) -> impl Iterator<Item = Group<'_>> {
    view.fix_explanations
        .iter()
        .flatten()
        .filter_map(move |row| {
            let findings: Vec<_> = row
                .finding_refs
                .iter()
                .map(|&index| &view.vulnerabilities[index])
                .filter(|finding| include_ignored || !finding.ignored)
                .collect();
            (!findings.is_empty()).then_some(Group { row, findings })
        })
}

fn packages(group: &Group<'_>, limit: usize) -> String {
    if let [finding] = group.findings.as_slice()
        && let Some(id) = &finding.advisory
    {
        return format!("{} ({})", safe(&finding.package), safe(id));
    }
    let packages: BTreeSet<_> = group
        .findings
        .iter()
        .map(|finding| &finding.package)
        .collect();
    let omitted = packages.len().saturating_sub(limit);
    let result = list(packages.into_iter().take(limit));
    if omitted == 0 {
        return result;
    }
    format!(
        "{result} and {} (see --details)",
        plural(omitted, "more package")
    )
}

pub(super) fn covered(view: &View) -> BTreeSet<usize> {
    groups(view, false)
        .take(PREVIEW_GROUPS)
        .flat_map(|group| group.row.finding_refs.iter().copied())
        .filter(|&index| !view.vulnerabilities[index].ignored)
        .collect()
}

pub(super) fn write(
    view: &View,
    details: bool,
    out: &mut dyn Write,
    palette: Palette,
) -> io::Result<()> {
    let unbound = view
        .limitations
        .iter()
        .any(|note| note == UNBOUND_FIX_EXPLANATIONS);
    if !details && unbound {
        writeln!(out, "\n{UNBOUND_FIX_EXPLANATIONS}")?;
    }
    let total = view.fix_explanations.as_ref().map_or(0, Vec::len);
    let limit = if details { total } else { PREVIEW_GROUPS };
    let mut groups = groups(view, details).take(limit).peekable();
    if groups.peek().is_none() {
        return Ok(());
    }
    writeln!(out, "\n{}", palette.bold("Why fixes could not be verified"))?;
    let mut shown = 0;
    for group in groups {
        shown += 1;
        let count = plural(group.findings.len(), "finding");
        if details {
            writeln!(out, "  {count}")?;
        } else {
            let label = format!("{count} on {}", packages(&group, PREVIEW_PACKAGES));
            super::line(&label, "  ", out)?;
        }
        super::line(&safe(&group.row.message), "    ", out)?;
        if let Some(step) = &group.row.next_step {
            super::line(&safe(step), "    ", out)?;
        }
        if details {
            write_finding_labels(&group.findings, out)?;
        }
    }
    if total > shown {
        let omitted = plural(total - shown, "more explanation");
        writeln!(out, "  Use --details to see {omitted}.")?;
    }
    Ok(())
}

fn write_finding_labels(findings: &[&Finding], out: &mut dyn Write) -> io::Result<()> {
    for finding in findings {
        let package = safe(&finding.package);
        let id = safe(finding.advisory.as_deref().unwrap_or_default());
        let status = if finding.ignored { " (ignored)" } else { "" };
        super::line(&format!("{package} — {id}{status}"), "    ", out)?;
    }
    Ok(())
}

/// Keep grouped guidance available in SARIF without creating an alert or location.
pub(in crate::commands::audit) fn sarif_notes(view: &View) -> impl Iterator<Item = String> {
    groups(view, false).map(|group| {
        let mut text = format!(
            "{}: {}",
            packages(&group, usize::MAX),
            safe(&group.row.message)
        );
        if let Some(step) = &group.row.next_step {
            text.push(' ');
            text.push_str(&safe(step));
        }
        text
    })
}
