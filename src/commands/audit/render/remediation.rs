//! Native layout of the shared remediation presentation model.
use super::file_list;
use crate::commands::audit::{
    presentation::{
        self, Plan,
        remediation::terminal::{SHARED_UV_CANDIDATE, SHARED_UV_CHECK, SharedVerification},
    },
    view::remediation::{Record, Remediation, State},
};
use crate::commands::plural;
use crate::style::Palette;
use std::{
    collections::BTreeSet,
    io::{self, Write},
};
pub(in crate::commands::audit) mod fix_explanations;
mod problems;
pub(in crate::commands::audit) use presentation::{
    ReasonDetail, context::Context as ProblemContext,
};

pub(super) fn write(
    notes: &mut super::FindingNotes<'_>,
    details: bool,
    out: &mut dyn Write,
    palette: Palette,
) -> io::Result<()> {
    let view = notes.view;
    let covered = fix_explanations::write(view, details, out, palette)?;
    let data = match &view.remediation {
        State::Unavailable if !view.vulnerabilities.is_empty() => {
            for message in presentation::messages(view) {
                writeln!(out, "\n{message}")?;
            }
            return Ok(());
        }
        State::Present(data) => data,
        State::Unavailable | State::Unverified => return Ok(()),
    };
    if data.quiet() && view.vulnerabilities.is_empty() {
        return Ok(());
    }
    let shared = SharedVerification::new(data, details);
    let guidance = details || data.recommendations.is_empty();
    if guidance {
        writeln!(out, "\n{}", palette.bold("Fix guidance"))?;
        for message in presentation::messages(view) {
            writeln!(out, "  {message}")?;
        }
    }
    problems::write(notes, data, details, &covered, &shared, out, palette)?;
    write_decisions(data, (!details).then_some(&covered), &shared, out)?;
    if guidance {
        return shared_limits(data, out);
    }
    if !matches!(data.status.as_str(), "completed" | "limited") {
        for message in presentation::messages(view) {
            writeln!(out, "\n{message}")?;
        }
    }
    if let Some(limit) =
        presentation::remediation::terminal::report_limit(data, &BTreeSet::new(), false)
    {
        writeln!(out)?;
        line(&limit, "", out)?;
    }
    Ok(())
}

pub(super) fn compact<'a>(
    notes: &mut super::FindingNotes<'a>,
    data: &'a Remediation,
    out: &mut dyn Write,
    palette: Palette,
) -> io::Result<()> {
    let view = notes.view;
    let preview = fix_explanations::Preview::new(view);
    preview.write(out, palette)?;
    problems::write_compact(notes, data, &preview, out, palette)?;
    preview.omitted(out)?;
    let active = view
        .vulnerabilities
        .iter()
        .enumerate()
        .filter_map(|(i, f)| (!f.ignored).then_some(i))
        .collect();
    let (reasons, mut counted) = presentation::search_reasons(data, &active);
    let source_shown = data
        .recommendations
        .iter()
        .filter(|record| record.finding_indices.iter().any(|i| active.contains(i)))
        .flat_map(|record| record.causes.iter().flatten())
        .any(|cause| cause.reason == "source_incomplete");
    counted.extend(source_shown.then_some("source_incomplete"));
    if !reasons.is_empty() {
        writeln!(out, "\nWhat limited the upgrade search")?;
        lines(&reasons, "  ", out)?;
        writeln!(out, "  See --details for individual attempts.")?;
    }
    if data.recommendations.is_empty() || !matches!(data.status.as_str(), "completed" | "limited") {
        for message in presentation::messages(view) {
            writeln!(out, "\n{message}")?;
        }
    }
    if let Some(limit) = presentation::remediation::terminal::report_limit(data, &counted, true) {
        line(&limit, "", out)?;
    }
    Ok(())
}

pub(in crate::commands::audit) fn guidance(
    r: &Record,
    status: &str,
    context: &ProblemContext<'_>,
    detail: ReasonDetail,
    out: &mut dyn Write,
) -> io::Result<()> {
    let plan = Plan::new(r, status, context, detail);
    detailed_plan(&plan, &SharedVerification::default(), out)
}

fn detailed_plan(plan: &Plan, shared: &SharedVerification, out: &mut dyn Write) -> io::Result<()> {
    if let Some(outcome) = &plan.outcome {
        writeln!(out)?;
        line(outcome, "    ", out)?;
    }
    if let Some(heading) = &plan.heading {
        writeln!(out, "\n    {heading}:")?;
    }
    if plan.heading.is_none() && !plan.changes.is_empty() {
        writeln!(out)?;
    }
    let (change_indent, detail_indent, evidence_indent) = if plan.heading.is_some() {
        ("      ", "        ", "          ")
    } else {
        ("    ", "      ", "        ")
    };
    let mut shared_check = false;
    for change in &plan.changes {
        line(&change.summary, change_indent, out)?;
        file_list("files", &change.files, detail_indent, out)?;
        visible_lines(
            &change.details,
            detail_indent,
            shared,
            SHARED_UV_CHECK,
            &mut shared_check,
            out,
        )?;
        for reason in &change.reasons {
            line(&reason.summary, detail_indent, out)?;
            lines(&reason.evidence, evidence_indent, out)?;
        }
    }
    file_list("Change in", &plan.files, "    ", out)?;
    lines(&plan.checked_together, "    ", out)?;
    if let Some(verification) = &plan.project_verification {
        line(verification.summary, "    ", out)?;
        visible_lines(
            &verification.details,
            "      ",
            shared,
            SHARED_UV_CHECK,
            &mut shared_check,
            out,
        )?;
    }
    lines(&plan.context, "    ", out)?;
    lines(&plan.impact, "    ", out)?;
    for constraint in &plan.constraints {
        line(&constraint.summary, "    ", out)?;
        lines(&constraint.details, "      ", out)?;
    }
    lines(&plan.checks, "    ", out)?;
    lines(&plan.limitations, "    ", out)?;
    if !plan.search_explanations.is_empty() || !plan.decision_causes.is_empty() {
        writeln!(out, "\n    Upgrade search:")?;
    }
    for cause in &plan.decision_causes {
        line(&cause.summary, "      ", out)?;
        visible_lines(
            &cause.details,
            "        ",
            shared,
            SHARED_UV_CHECK,
            &mut shared_check,
            out,
        )?;
    }
    for search in &plan.search_explanations {
        line(&search.summary, "      ", out)?;
        visible_lines(
            &search.details,
            "        ",
            shared,
            SHARED_UV_CANDIDATE,
            &mut false,
            out,
        )?;
    }
    Ok(())
}

pub(in crate::commands::audit) fn decisions(
    data: &Remediation,
    out: &mut dyn Write,
) -> io::Result<()> {
    write_decisions(data, None, &SharedVerification::default(), out)
}

fn write_decisions(
    data: &Remediation,
    preview: Option<&BTreeSet<usize>>,
    shared: &SharedVerification,
    out: &mut dyn Write,
) -> io::Result<()> {
    let (sections, omitted) = preview.map_or_else(
        || (presentation::decision_sections(data), 0),
        |covered| presentation::compact_sections(data, covered),
    );
    if preview.is_some() && !data.path_explanations.is_empty() && !sections.is_empty() {
        writeln!(
            out,
            "\nWhat limited the upgrade search (see --details for individual attempts)"
        )?;
    }
    for section in sections {
        write_decision(section, shared, out)?;
    }
    if omitted != 0 {
        let attempts = plural(omitted, "more candidate attempt");
        writeln!(out, "\nUse --details to see {attempts}.")?;
    }
    Ok(())
}

pub(in crate::commands::audit) fn decision(
    section: presentation::Section,
    out: &mut dyn Write,
) -> io::Result<()> {
    write_decision(section, &SharedVerification::default(), out)
}

fn write_decision(
    section: presentation::Section,
    shared: &SharedVerification,
    out: &mut dyn Write,
) -> io::Result<()> {
    writeln!(out)?;
    line(&section.summary, "  ", out)?;
    lines(&section.changes, "    ", out)?;
    let mut shared_check = false;
    if let Some(verification) = section.project_verification {
        line(verification.summary, "    ", out)?;
        visible_lines(
            &verification.details,
            "      ",
            shared,
            SHARED_UV_CANDIDATE,
            &mut shared_check,
            out,
        )?;
    }
    for check in section.checks {
        line(&check.summary, "    ", out)?;
        visible_lines(
            &check.details,
            "      ",
            shared,
            SHARED_UV_CANDIDATE,
            &mut shared_check,
            out,
        )?;
    }
    Ok(())
}

pub(in crate::commands::audit) fn shared_limits(
    data: &Remediation,
    out: &mut dyn Write,
) -> io::Result<()> {
    lines(&presentation::remediation::limits(data), "  ", out)
}
fn lines(lines: &[String], indent: &str, out: &mut dyn Write) -> io::Result<()> {
    for text in lines {
        line(text, indent, out)?;
    }
    Ok(())
}

fn visible_lines(
    texts: &[String],
    indent: &str,
    shared: &SharedVerification,
    reference: &str,
    shown: &mut bool,
    out: &mut dyn Write,
) -> io::Result<()> {
    for text in shared.details(texts, reference, shown) {
        line(text, indent, out)?;
    }
    Ok(())
}

// Match audit file-list width, preserving indivisible coordinates and identifiers.
// Four-space continuations stay distinct from the immediate child indentation.
pub(in crate::commands::audit) fn line(
    text: &str,
    indent: &str,
    out: &mut dyn Write,
) -> io::Result<()> {
    write!(out, "{indent}")?;
    let mut width = indent.chars().count();
    for (index, word) in text.split(' ').enumerate() {
        let length = word.chars().count();
        if index > 0 && width + 1 + length > 100 {
            write!(out, "\n{indent}    ")?;
            width = indent.chars().count() + 4;
        } else if index > 0 {
            write!(out, " ")?;
            width += 1;
        }
        write!(out, "{word}")?;
        width += length;
    }
    writeln!(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guidance_wraps_with_hanging_indent_without_losing_unicode_or_ids() {
        let text = format!(
            "would address: café — {}",
            (0..12)
                .map(|i| format!("GHSA-example-{i},"))
                .collect::<Vec<_>>()
                .join(" ")
        );
        let mut output = Vec::new();
        line(&text, "    ", &mut output).expect("write");
        let output = String::from_utf8(output).expect("utf8");
        assert!(output.lines().count() > 1);
        assert!(output.lines().all(|l| l.chars().count() <= 100));
        assert!(output.lines().skip(1).all(|l| l.starts_with("        ")));
        assert_eq!(
            output.split_whitespace().collect::<Vec<_>>(),
            text.split_whitespace().collect::<Vec<_>>()
        );
    }

    #[test]
    fn guidance_keeps_long_indivisible_tokens_whole() {
        let token = "é".repeat(120);
        let text = format!("candidate: {token}");
        let mut output = Vec::new();
        line(&text, "    ", &mut output).expect("write");
        assert_eq!(
            String::from_utf8(output).expect("utf8"),
            format!("    candidate:\n        {token}\n")
        );
    }
}
