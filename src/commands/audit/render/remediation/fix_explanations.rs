//! Reader-facing groups of service-authored fix explanations.
use std::io::{self, Write};
use std::{cmp::Reverse, collections::BTreeSet};

use super::super::{View, list, safe};
use crate::api::audit::report::FixExplanation;
use crate::commands::audit::view::{Finding, INVALID_FIX_EXPLANATIONS};
use crate::commands::plural;
use crate::style::Palette;

const PREVIEW_GROUPS: usize = 8;
const PREVIEW_PACKAGES: usize = 4;

struct Group<'a> {
    row: &'a FixExplanation,
    findings: Vec<&'a Finding>,
}

impl Group<'_> {
    fn action(&self) -> Option<&str> {
        let step = self.row.next_step.as_deref()?;
        (!step.trim().is_empty()).then_some(step)
    }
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

// Share only a complete ending common to all actions being displayed.
fn action_note<'a>(groups: &'a [Group<'_>]) -> Option<&'a str> {
    let mut actions = groups.iter().filter_map(Group::action).peekable();
    let note = last_sentence(actions.next()?)?;
    actions.peek()?;
    actions
        .all(|step| last_sentence(step) == Some(note))
        .then_some(note)
}

fn last_sentence(step: &str) -> Option<&str> {
    let (_, sentence) = step.rsplit_once(". ")?;
    (sentence.starts_with(char::is_uppercase) && sentence.ends_with('.')).then_some(sentence)
}

pub(super) fn write(
    view: &View,
    details: bool,
    out: &mut dyn Write,
    palette: Palette,
) -> io::Result<BTreeSet<usize>> {
    let invalid = view
        .limitations
        .iter()
        .any(|note| note == INVALID_FIX_EXPLANATIONS);
    if !details && invalid {
        writeln!(out, "\n{INVALID_FIX_EXPLANATIONS}")?;
    }
    let mut groups: Vec<_> = groups(view, details).collect();
    if groups.is_empty() {
        return Ok(BTreeSet::new());
    }
    let shown = if details {
        groups.len()
    } else {
        groups.sort_by_key(|group| (group.action().is_none(), Reverse(group.findings.len())));
        let actions = groups
            .iter()
            .take_while(|group| group.action().is_some())
            .count();
        groups.len().min(PREVIEW_GROUPS.max(actions))
    };
    writeln!(out, "\n{}", palette.bold("Why fixes could not be verified"))?;
    let displayed = &groups[..shown];
    let action_note = action_note(displayed);
    if let Some(note) = action_note {
        super::line(
            &format!("Applies to every action below: {}", safe(note)),
            "  ",
            out,
        )?;
    }
    for group in displayed {
        let count = plural(group.findings.len(), "finding");
        let label = if details {
            count
        } else {
            format!("{count} on {}", packages(group, PREVIEW_PACKAGES))
        };
        super::line(&label, "  ", out)?;
        super::line(&safe(&group.row.message), "    ", out)?;
        if let Some(step) = group.action() {
            let step = action_note
                .and_then(|note| step.strip_suffix(note))
                .map_or(step, str::trim_end);
            super::line(&format!("action: {}", safe(step)), "    ", out)?;
        }
        if details {
            write_finding_labels(&group.findings, out)?;
        }
    }
    if groups.len() > shown {
        let omitted = plural(groups.len() - shown, "more explanation");
        writeln!(out, "  Use --details to see {omitted}.")?;
    }
    Ok(displayed
        .iter()
        .filter(|_| !details)
        .flat_map(|group| group.row.finding_refs.iter().copied())
        .filter(|&index| !view.vulnerabilities[index].ignored)
        .collect())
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
        let packages = packages(&group, usize::MAX);
        let message = safe(&group.row.message);
        let mut text = format!("{packages}: {message}");
        if let Some(step) = group.action() {
            text.push_str(" action: ");
            text.push_str(&safe(step));
        }
        text
    })
}
