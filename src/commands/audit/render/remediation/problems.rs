//! Borrowed human problem context and stable grouping of independent alternatives.
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::{self, Write};

use super::super::{FindingNotes, FixHints, file_list, fix_hints, list, paths, safe};
use crate::commands::audit::{
    presentation::{
        self, Plan,
        context::{Context, facts},
        remediation::{
            Qualification, go_choices,
            terminal::{CompactChecks, SharedVerification},
        },
    },
    view::remediation::{Finding, Record, Remediation},
};
use crate::style::Palette;

type Groups<'a> = BTreeMap<&'a str, Group<'a>>;
type Problems<'a> = BTreeMap<&'a str, BTreeSet<&'a Finding>>;
const PREVIEW_FIX_VERSIONS: usize = 4;

#[derive(Default)]
struct Group<'a> {
    suggested: bool,
    alternatives: Vec<Alternative<'a>>,
    findings: Vec<usize>,
    explanations: Vec<usize>,
}

struct Alternative<'a> {
    record: &'a Record,
    qualification: Qualification,
}

impl Alternative<'_> {
    fn plan(&self, status: &str, context: &Context<'_>) -> Plan {
        Plan::with_qualification(
            self.record,
            status,
            context,
            super::ReasonDetail::Summary,
            self.qualification,
        )
    }
}

pub(super) fn write(
    notes: &mut FindingNotes<'_>,
    data: &Remediation,
    details: bool,
    covered: &BTreeSet<usize>,
    shared: &SharedVerification,
    out: &mut dyn Write,
    palette: Palette,
) -> io::Result<()> {
    let (mut groups, mut order) = groups(data, |_| true);
    let mut problems = problems(data);
    if !details {
        order.sort_by_key(|subject| !groups.get(subject).is_some_and(|group| group.suggested));
    }
    if shared.routine {
        writeln!(
            out,
            "\nGitHits did not check any proposed updates against the rest of your project."
        )?;
    }
    for (note, count) in &shared.uv_notes {
        writeln!(out)?;
        let total = data.recommendations.len();
        super::line(
            &format!("{note} This affects {count} of {total} recommendations."),
            if details { "  " } else { "" },
            out,
        )?;
    }
    let mut previous = None;
    for subject in order {
        let Some(mut group) = groups.remove(subject) else {
            continue;
        };
        let displayed = take_context(subject, &group.alternatives, &groups, &mut problems);

        let support = data.support_by_subject.get(subject);
        if details {
            let context = Context::new(displayed.iter().copied());
            write_problem(notes, subject, &displayed, out)?;
            write_support(support, out)?;
            super::lines(
                &go_choices(group.alternatives.iter().map(|a| a.record)),
                "    ",
                out,
            )?;
            detailed_alternatives(&group.alternatives, &data.status, &context, shared, out)?;
            continue;
        }
        if previous != Some(group.suggested) {
            let heading = compact_heading(group.suggested);
            writeln!(out, "\n{}", palette.bold(heading))?;
            previous = Some(group.suggested);
        }
        group
            .alternatives
            .sort_by_key(|a| !a.qualification.suggested());
        compact_group(
            notes,
            (subject, &group),
            data,
            shared,
            &displayed,
            covered,
            out,
        )?;
        write_support(support, out)?;
    }
    Ok(())
}

const fn compact_heading(suggested: bool) -> &'static str {
    if suggested {
        "Suggested updates"
    } else {
        "Needs a decision"
    }
}

fn groups(data: &Remediation, show: impl Fn(&Record) -> bool) -> (Groups<'_>, Vec<&str>) {
    let mut groups = Groups::new();
    let mut order = Vec::new();
    for record in data.recommendations.iter().filter(|record| show(record)) {
        let group = groups.entry(record.guidance_subject()).or_insert_with(|| {
            order.push(record.guidance_subject());
            Group::default()
        });
        let qualification = Qualification::new(record, &data.status);
        group.suggested |= qualification.suggested();
        group.alternatives.push(Alternative {
            record,
            qualification,
        });
    }
    (groups, order)
}

fn problems(data: &Remediation) -> Problems<'_> {
    let mut problems = Problems::new();
    for finding in data.recommendations.iter().flat_map(facts) {
        problems
            .entry(&finding.package)
            .or_default()
            .insert(finding);
    }
    problems
}

fn take_context<'a>(
    subject: &str,
    alternatives: &[Alternative<'a>],
    remaining: &Groups<'_>,
    problems: &mut Problems<'a>,
) -> Vec<&'a Finding> {
    let mut displayed: Vec<_> = problems.remove(subject).into_iter().flatten().collect();
    let related: BTreeSet<_> = alternatives
        .iter()
        .flat_map(|a| facts(a.record))
        .map(|f| f.package.as_str())
        .collect();
    // A component with its own group gets its full problem there. Otherwise,
    // give the context to the first displayed group that refers to it.
    for package in related {
        if !remaining.contains_key(package) {
            displayed.extend(problems.remove(package).into_iter().flatten());
        }
    }
    displayed
}

fn detailed_alternatives(
    alternatives: &[Alternative<'_>],
    status: &str,
    context: &Context<'_>,
    shared: &SharedVerification,
    out: &mut dyn Write,
) -> io::Result<()> {
    for (index, alternative) in alternatives.iter().enumerate() {
        if alternatives.len() > 1 {
            writeln!(out, "\n    Alternative {}", index + 1)?;
        }
        super::detailed_plan(&alternative.plan(status, context), shared, out)?;
    }
    Ok(())
}

fn compact_group(
    notes: &mut FindingNotes<'_>,
    (subject, group): (&str, &Group<'_>),
    data: &Remediation,
    shared: &SharedVerification,
    findings: &[&Finding],
    covered: &BTreeSet<usize>,
    out: &mut dyn Write,
) -> io::Result<()> {
    writeln!(out, "  {}", safe(subject))?;
    super::lines(
        &go_choices(group.alternatives.iter().map(|a| a.record)),
        "    ",
        out,
    )?;
    let leading_advisory = findings.first().copied().filter(|finding| {
        findings.len() == 1
            && finding.title.is_some()
            && !notes
                .view
                .tentative_composer_finding(&finding.files, finding.malicious)
            && group
                .alternatives
                .iter()
                .any(|a| a.record.remaining_findings.contains(finding))
            && !group.alternatives.iter().any(|a| {
                a.qualification.suggested() && a.record.addressed_findings.contains(finding)
            })
    });
    if leading_advisory.is_some() {
        compact_advisories(notes, subject, findings, true, out)?;
    }
    let context = Context::new(findings.iter().copied());
    let mut search_limits = Vec::new();
    let mut suggested = group.suggested;
    for a in &group.alternatives {
        if suggested && !a.qualification.suggested() {
            writeln!(out, "\n    Blocked or unverified alternatives")?;
            suggested = false;
        }
        let covered =
            !a.record.finding_indices.is_empty() && a.record.finding_indices.is_subset(covered);
        let (lines, limits) = a.plan(&data.status, &context).terminal(
            a.record,
            shared,
            &data.limits.reasons,
            leading_advisory,
            covered,
        );
        super::lines(&lines, "    ", out)?;
        search_limits.extend(limits);
    }
    let mut seen = BTreeSet::new();
    for limit in search_limits.iter().filter(|line| seen.insert(*line)) {
        super::line(limit, "    ", out)?;
    }
    if leading_advisory.is_none() {
        compact_advisories(notes, subject, findings, false, out)?;
    }
    Ok(())
}

fn compact_advisories(
    notes: &mut FindingNotes<'_>,
    subject: &str,
    findings: &[&Finding],
    include_title: bool,
    out: &mut dyn Write,
) -> io::Result<()> {
    let mut evidence: BTreeMap<_, Vec<_>> = BTreeMap::new();
    for finding in findings {
        evidence
            .entry((&finding.package, &finding.files))
            .or_default()
            .push(*finding);
    }
    for ((package, files), advisories) in evidence {
        let label = if package == subject {
            String::new()
        } else {
            format!(" {}", safe(package))
        };
        let source = paths(files);
        if notes
            .view
            .tentative_composer_finding(files, advisories.iter().any(|f| f.malicious))
        {
            writeln!(
                out,
                "    {} on a candidate{label} retained after Composer selection failed{source}.",
                crate::commands::plural(advisories.len(), "finding")
            )?;
            continue;
        }
        let labels = advisories
            .iter()
            .map(|finding| compact_advisory(finding, include_title))
            .collect::<Vec<_>>()
            .join(", ");
        super::line(&format!("Advisories{label}{source}: {labels}"), "    ", out)?;
        notes.write(package, "      ", out)?;
        for message in advisories.into_iter().filter_map(conflict_note) {
            super::line(&message, "      ", out)?;
        }
    }
    Ok(())
}

fn conflict_note(finding: &Finding) -> Option<String> {
    let message = hints(finding).conflict?;
    Some(format!("{}: {message}", safe(&finding.advisory)))
}

fn compact_advisory(finding: &Finding, include_title: bool) -> String {
    let advisory = safe(&finding.advisory);
    let mut label = match &finding.severity {
        Some(severity) => format!("{advisory} ({})", safe(severity)),
        None => advisory,
    };
    if finding.malicious {
        label.push_str(" MALICIOUS");
    }
    if include_title && let Some(title) = &finding.title {
        label.push_str(" — ");
        label.push_str(&safe(title));
    }
    label
}

fn write_problem(
    notes: &mut FindingNotes<'_>,
    subject: &str,
    findings: &[&Finding],
    out: &mut dyn Write,
) -> io::Result<()> {
    let mut groups: BTreeMap<&str, BTreeSet<&Finding>> = BTreeMap::new();
    for finding in findings {
        groups.entry(&finding.package).or_default().insert(finding);
    }
    if let Some(findings) = groups.remove(subject) {
        component(notes, subject, &findings, out)?;
    } else {
        writeln!(out, "  {}", safe(subject))?;
    }
    for (package, findings) in groups {
        component(notes, package, &findings, out)?;
    }
    Ok(())
}

fn component(
    notes: &mut FindingNotes<'_>,
    package: &str,
    findings: &BTreeSet<&Finding>,
    out: &mut dyn Write,
) -> io::Result<()> {
    writeln!(out, "  {} — vulnerable", safe(package))?;
    let mut files = BTreeSet::new();
    for finding in findings {
        advisory_line(finding, out)?;
        files.extend(finding.files.iter().cloned());
    }
    notes.write(package, "    ", out)?;
    file_list("Found in", &files, "    ", out)
}

fn advisory_line(finding: &Finding, out: &mut dyn Write) -> io::Result<()> {
    write!(out, "    {}", safe(&finding.advisory))?;
    for alias in &finding.aliases {
        write!(out, " / {}", safe(alias))?;
    }
    if let Some(severity) = &finding.severity {
        write!(out, " ({})", safe(severity))?;
    }
    if finding.malicious {
        write!(out, " MALICIOUS")?;
    }
    if let Some(title) = &finding.title {
        write!(out, ": {}", safe(title))?;
    }
    writeln!(out)?;
    fix_hints(&hints(finding), "      ", true, out)
}

fn hints(finding: &Finding) -> FixHints {
    FixHints::new(
        Some(&finding.version),
        &finding.proposed_fixes,
        &finding.verified_advisory_fixes,
    )
}

fn write_support(notes: Option<&BTreeSet<String>>, out: &mut dyn Write) -> io::Result<()> {
    for note in notes.into_iter().flatten() {
        super::line(note, "    ", out)?;
    }
    Ok(())
}

pub(super) fn write_compact<'a>(
    notes: &mut FindingNotes<'a>,
    data: &'a Remediation,
    preview: &super::fix_explanations::Preview<'a>,
    out: &mut dyn Write,
    palette: Palette,
) -> io::Result<()> {
    let (mut groups, mut order) = groups(data, |record| {
        record.finding_indices.is_empty()
            || record
                .finding_indices
                .iter()
                .any(|&i| !notes.view.vulnerabilities[i].ignored)
    });
    for (index, finding) in notes
        .view
        .vulnerabilities
        .iter()
        .enumerate()
        .filter(|(_, f)| !f.ignored)
    {
        let group = groups.entry(&finding.package).or_insert_with(|| {
            order.push(&finding.package);
            Group::default()
        });
        group.findings.push(index);
    }
    for (index, group) in preview.groups.iter().enumerate() {
        if let Some(subject) = group.subject() {
            groups.entry(subject).or_default().explanations.push(index);
        }
    }
    if order.is_empty() {
        return Ok(());
    }
    order.sort_by_key(|subject| {
        let group = &groups[subject];
        (
            !group.suggested,
            group.explanations.first().copied().unwrap_or(usize::MAX),
        )
    });
    let shared = SharedVerification::new(data, false);
    let scope = CompactChecks::new(data, &shared);
    let unchecked = [false, true].map(|suggested| {
        groups.values().any(|g| {
            g.suggested == suggested
                && g.alternatives
                    .iter()
                    .any(|a| CompactChecks::unchecked(a.record))
        })
    });
    write_common_scope(&scope, preview, data.recommendations.len(), out, palette)?;
    let shared_input = groups.values().any(|group| {
        !group.suggested
            && group
                .alternatives
                .iter()
                .any(|a| scope.needs_project_file(a.record))
    });
    let covered = preview.covered();
    let mut previous = None;
    for subject in order {
        let Some(mut group) = groups.remove(subject) else {
            continue;
        };
        if previous != Some(group.suggested) {
            writeln!(out, "\n{}", palette.bold(compact_heading(group.suggested)))?;
            let missing = (!group.suggested && shared_input).then_some("Candidates marked “project file needed” could not be checked against pyproject.toml.");
            let unchecked = unchecked[usize::from(group.suggested)].then_some("GitHits did not check these proposals against the rest of your project unless a candidate shows a project check result.");
            missing
                .into_iter()
                .chain(unchecked)
                .try_for_each(|note| super::line(note, "  ", out))?;
            previous = Some(group.suggested);
        }
        group
            .alternatives
            .sort_by_key(|a| !a.qualification.suggested());
        write_entry(
            notes,
            (subject, &group),
            data,
            &scope,
            (preview, &covered),
            out,
        )?;
    }
    writeln!(
        out,
        "  See --details for advisory scopes and individual checks."
    )
}

fn write_common_scope(
    scope: &CompactChecks<'_>,
    preview: &super::fix_explanations::Preview<'_>,
    total: usize,
    out: &mut dyn Write,
    palette: Palette,
) -> io::Result<()> {
    for (note, count) in &scope.shared.uv_notes {
        if preview.mentions_uv_upload() && note.contains("match uv.lock to pyproject.toml") {
            continue;
        }
        writeln!(out, "\n{}", palette.bold("Project requirements"))?;
        super::line(
            &format!("{note} This affects {count} of {total} recommendations."),
            "  ",
            out,
        )?;
    }
    let scope_lines: Vec<_> = scope.scope_lines().collect();
    if !scope_lines.is_empty() {
        writeln!(out, "\n{}", palette.bold("Project and lockfile"))?;
        super::lines(&scope_lines, "  ", out)?;
    }
    Ok(())
}

fn write_entry(
    notes: &mut FindingNotes<'_>,
    (subject, group): (&str, &Group<'_>),
    data: &Remediation,
    scope: &CompactChecks<'_>,
    (preview, covered): (&super::fix_explanations::Preview<'_>, &BTreeSet<usize>),
    out: &mut dyn Write,
) -> io::Result<()> {
    writeln!(out, "  {}", safe(subject))?;
    for &index in &group.explanations {
        preview.write_group(&preview.groups[index], out)?;
    }
    if group.explanations.is_empty()
        && let Some(anchor) = preview
            .groups
            .iter()
            .find(|row| row.subject().is_some() && row.applies_to(subject))
            .and_then(super::fix_explanations::Group::subject)
    {
        super::line(
            &format!("See the fix explanation for {}.", safe(anchor)),
            "    ",
            out,
        )?;
    }
    super::lines(
        &go_choices(group.alternatives.iter().map(|a| a.record)),
        "    ",
        out,
    )?;
    let view = notes.view;
    let mut advisories = AdvisoryRows::new();
    for &index in &group.findings {
        let id = view.vulnerabilities[index].advisory.as_deref();
        advisories.entry(id).or_default().push(index);
    }
    let shown = group
        .explanations
        .iter()
        .filter_map(|&i| preview.groups[i].requirement())
        .collect();
    write_alternatives(view, group, data, scope, &advisories, &shown, out)?;
    let mut has_candidate = group
        .alternatives
        .iter()
        .any(|a| !a.record.changes.is_empty());
    for candidate in presentation::actionable_candidates(data, view, &group.findings) {
        has_candidate |= !candidate.changes.is_empty();
        super::decision(candidate, out)?;
    }
    if group
        .alternatives
        .iter()
        .all(|a| a.record.changes.is_empty())
        && group.findings.iter().any(|index| !covered.contains(index))
        && let Some(reason) = presentation::unresolved_reason(data, &group.findings)
    {
        super::line(&scope.without_common_file(reason), "    ", out)?;
    }
    let fixes: Vec<_> = data
        .recommendations
        .iter()
        .filter(|r| {
            r.addressed_indices
                .iter()
                .any(|i| group.findings.contains(i))
                && Qualification::new(r, &data.status).suggested()
        })
        .collect();
    for record in fixes.iter().filter(|r| r.guidance_subject() != subject) {
        let label = format!(
            "Fixes with the update for {}",
            safe(record.guidance_subject())
        );
        super::lines(
            &advisory_lines(view, &advisories, &label, scope, |i| {
                record.addressed_indices.contains(&i)
            }),
            "    ",
            out,
        )?;
    }
    advisories.retain(|_, rows| {
        rows.retain(|i| !fixes.iter().any(|r| r.addressed_indices.contains(i)));
        !rows.is_empty()
    });
    let records = group.alternatives.iter().map(|a| a.record);
    let paths = presentation::scoped_paths(data, &group.findings).flat_map(|path| &path.causes);
    super::lines(
        &presentation::candidate_advisories(
            &records,
            paths,
            &advisories.keys().flatten().copied().collect(),
        ),
        "    ",
        out,
    )?;
    super::lines(
        &advisory_lines(view, &advisories, "Still open", scope, |_| true),
        "    ",
        out,
    )?;
    write_finding_context(view, subject, group, data, has_candidate, out)?;
    notes.write(subject, "    ", out)
}

fn write_finding_context(
    view: &super::super::View,
    subject: &str,
    group: &Group<'_>,
    data: &Remediation,
    has_candidate: bool,
    out: &mut dyn Write,
) -> io::Result<()> {
    let findings = group
        .findings
        .iter()
        .map(|&index| &view.vulnerabilities[index]);
    let mut seen = BTreeSet::new();
    let versions: Vec<_> = findings
        .clone()
        .filter(|_| !has_candidate)
        .flat_map(|f| {
            f.proposed_fixes
                .iter()
                .filter(|version| **version != f.version)
        })
        .filter(|version| seen.insert(*version))
        .collect();
    if !versions.is_empty() {
        let omitted = versions.len().saturating_sub(PREVIEW_FIX_VERSIONS);
        let versions = list(versions.into_iter().take(PREVIEW_FIX_VERSIONS));
        let mut note = format!("Advisories name these fixed versions: {versions}");
        if omitted > 0 {
            let more = crate::commands::plural(omitted, "more version");
            let _ = write!(note, " and {more} (see --details)");
        }
        note.push('.');
        super::line(&note, "    ", out)?;
    }
    let support: BTreeSet<_> = findings
        .filter(|_| group.alternatives.is_empty())
        .flat_map(|f| &f.support)
        .chain(data.support_by_subject.get(subject).into_iter().flatten())
        .collect();
    for note in support {
        super::line(note, "    ", out)?;
    }
    Ok(())
}

type AdvisoryRows<'a> = BTreeMap<Option<&'a str>, Vec<usize>>;

fn write_alternatives(
    view: &super::super::View,
    group: &Group<'_>,
    data: &Remediation,
    scope: &CompactChecks<'_>,
    advisories: &AdvisoryRows<'_>,
    shown: &BTreeSet<presentation::Requirement>,
    out: &mut dyn Write,
) -> io::Result<()> {
    let context = Context::new(group.alternatives.iter().flat_map(|a| facts(a.record)));
    let mut seen: Vec<(Vec<String>, &Record)> = Vec::new();
    let mut suggested = group.suggested;
    let distinct_fixes = group
        .alternatives
        .iter()
        .filter(|a| a.qualification.suggested())
        .nth(1)
        .is_some();
    for a in &group.alternatives {
        if suggested && !a.qualification.suggested() {
            writeln!(out, "\n    Blocked or unverified alternatives")?;
            suggested = false;
        }
        let record = a.record;
        let (mut block, limits, edits) = a.plan(&data.status, &context).compact_terminal(
            record,
            scope,
            &data.limits.reasons,
            &mut shown.clone(),
        );
        if a.qualification.suggested() {
            block.splice(
                edits..edits,
                update_advisories(view, advisories, scope, record, distinct_fixes),
            );
        }
        block.extend(limits);
        if seen.iter().any(|(lines, previous)| {
            *lines == block
                && previous
                    .changes
                    .iter()
                    .map(|c| &c.data)
                    .eq(record.changes.iter().map(|c| &c.data))
        }) {
            continue;
        }
        super::lines(&block, "    ", out)?;
        seen.push((block, record));
    }
    Ok(())
}

fn update_advisories(
    view: &super::super::View,
    advisories: &AdvisoryRows<'_>,
    scope: &CompactChecks<'_>,
    record: &Record,
    distinct_fixes: bool,
) -> Vec<String> {
    let mut lines = advisory_lines(view, advisories, "Fixes", scope, |i| {
        record.addressed_indices.contains(&i)
    });
    if distinct_fixes {
        lines.extend(advisory_lines(
            view,
            advisories,
            "Still open with this update",
            scope,
            |i| record.finding_indices.contains(&i) && !record.addressed_indices.contains(&i),
        ));
    }
    lines
}

fn advisory_lines(
    view: &super::super::View,
    by_id: &AdvisoryRows<'_>,
    label: &str,
    scope: &CompactChecks<'_>,
    include: impl Fn(usize) -> bool,
) -> Vec<String> {
    let mut findings = Vec::new();
    let mut files = BTreeSet::new();
    let mut tentative = 0;
    for indices in by_id.values() {
        let rows = indices
            .iter()
            .copied()
            .filter(|&i| include(i))
            .map(|i| &view.vulnerabilities[i]);
        for finding in rows.clone() {
            files.extend(finding.files.iter().cloned());
        }
        let severity = |f: &super::super::Finding| f.severity_score.unwrap_or(-1.0);
        let Some(finding) = rows
            .clone()
            .max_by(|a, b| severity(a).total_cmp(&severity(b)))
        else {
            continue;
        };
        if view.tentative_composer_finding(&finding.files, finding.malicious) {
            tentative += rows.count();
        } else {
            findings.push(finding);
        }
    }
    let source = if scope.covers(&files) {
        String::new()
    } else {
        paths(&files)
    };
    let mut lines: Vec<_> = (tentative != 0)
        .then(|| {
            format!(
                "{} on a candidate retained after Composer selection failed{source}.",
                crate::commands::plural(tentative, "finding")
            )
        })
        .into_iter()
        .collect();
    if findings.is_empty() {
        return lines;
    }
    findings.sort_by(|a, b| {
        b.severity_score
            .unwrap_or(-1.0)
            .total_cmp(&a.severity_score.unwrap_or(-1.0))
    });
    let labels: Vec<_> = findings
        .iter()
        .map(|finding| {
            let mut text = safe(
                finding
                    .advisory
                    .as_deref()
                    .unwrap_or("Advisory ID unavailable"),
            );
            if let Some(severity) = finding.human_severity() {
                let _ = write!(text, " ({})", safe(&severity));
            }
            if finding.malicious {
                text.push_str(" MALICIOUS");
            }
            if findings.len() == 1
                && let Some(title) = &finding.title
            {
                let _ = write!(text, " — {}", safe(title));
            }
            text
        })
        .collect();
    lines.push(format!("{label}{source}: {}", labels.join(", ")));
    for finding in findings {
        let hints = FixHints::new(
            Some(&finding.version),
            &finding.proposed_fixes,
            &finding.verified_advisory_fixes,
        );
        lines.extend(hints.conflict.map(|message| {
            let advisory = finding
                .advisory
                .as_deref()
                .unwrap_or("Advisory ID unavailable");
            format!("{}: {message}", safe(advisory))
        }));
    }
    lines
}
