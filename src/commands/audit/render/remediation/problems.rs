//! Borrowed human problem context and stable grouping of independent alternatives.
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::{self, Write};

use super::super::{FindingNotes, FixHints, View, file_list, fix_hints, list, noun, paths, safe};
use crate::api::audit::{remediation::Change as ProposedChange, wire::Coordinate};
use crate::commands::audit::{
    presentation::{
        self, Plan,
        context::{Context, facts},
        remediation::{
            Qualification, go_choices,
            terminal::{CHECKED_DEPENDENCY_CHANGED, CompactChecks, SharedVerification},
        },
        unresolved_transitive,
    },
    view::remediation::{Change, Finding, Record, Remediation},
};
use crate::style::Palette;

type Groups<'a> = BTreeMap<&'a str, Group<'a>>;
type Problems<'a> = BTreeMap<&'a str, BTreeSet<&'a Finding>>;
const PREVIEW_FIX_VERSIONS: usize = 4;
const PREVIEW_ADVISORIES: usize = 3;
const STILL_OPEN: &str = "Still open with this update";

#[derive(Default)]
struct Group<'a> {
    suggested: bool,
    alternatives: Vec<Alternative<'a>>,
    findings: Vec<usize>,
    explanations: Vec<usize>,
    explanation_links: BTreeSet<&'a str>,
    failed_checks: BTreeSet<presentation::Decision>,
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
    let (mut groups, mut order) = groups(data, data.recommendations.iter());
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
            detailed_alternatives(&group.alternatives, data, notes.view, &context, shared, out)?;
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

fn groups<'a>(
    data: &Remediation,
    records: impl Iterator<Item = &'a Record>,
) -> (Groups<'a>, Vec<&'a str>) {
    let mut groups = Groups::new();
    let mut order = Vec::new();
    for record in records {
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
    data: &Remediation,
    view: &View,
    context: &Context<'_>,
    shared: &SharedVerification,
    out: &mut dyn Write,
) -> io::Result<()> {
    let has_explanations = view
        .fix_explanations
        .as_ref()
        .is_some_and(|rows| !rows.is_empty());
    for (index, alternative) in alternatives.iter().enumerate() {
        if alternatives.len() > 1 {
            writeln!(out, "\n    Alternative {}", index + 1)?;
        }
        let record = alternative.record;
        let mut plan = alternative.plan(&data.status, context);
        if has_explanations && let Some(failure) = presentation::failed_joint_check(record) {
            super::line(&failure.summary, "    ", out)?;
            plan.heading = Some("Versions checked together".into());
        }
        super::detailed_plan(&plan, shared, out)?;
        super::lines(
            &presentation::candidate_advisories(alternative.record),
            "    ",
            out,
        )?;
        let unresolved = unresolved_transitive(alternative.record);
        if unresolved != 0 {
            writeln!(
                out,
                "    The check left {} unresolved.",
                crate::commands::plural(unresolved, "transitive requirement")
            )?;
        }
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

fn compact_groups<'a>(
    view: &'a View,
    data: &'a Remediation,
) -> (Groups<'a>, Vec<&'a str>, Vec<&'a Record>) {
    let mut shown = compact_candidates(view, data);
    let mut failed = Vec::new();
    shown.retain(|record| {
        let Some(failure) = presentation::failed_joint_check(record) else {
            return true;
        };
        failed.push((record.subject.as_str(), failure));
        false
    });
    let without_edits = data.recommendations.iter().filter(|r| {
        r.changes.is_empty()
            && r.finding_indices
                .iter()
                .any(|&i| !view.vulnerabilities[i].ignored)
    });
    let (mut groups, mut order) = groups(data, shown.iter().copied().chain(without_edits));
    for (subject, failure) in failed {
        groups
            .entry(subject)
            .or_insert_with(|| {
                order.push(subject);
                Group::default()
            })
            .failed_checks
            .insert(failure);
    }
    for (index, finding) in view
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
    (groups, order, shown)
}

fn place_explanations<'a>(
    groups: &mut Groups<'a>,
    shown: &[&'a Record],
    preview: &super::fix_explanations::Preview<'a>,
) {
    for (index, group) in preview.groups.iter().enumerate() {
        let Some(subject) = group.candidate_subject(shown).or_else(|| group.subject()) else {
            continue;
        };
        groups.entry(subject).or_default().explanations.push(index);
        for package in group.packages().filter(|&package| package != subject) {
            groups
                .entry(package)
                .or_default()
                .explanation_links
                .insert(subject);
        }
    }
}

pub(super) fn write_compact<'a>(
    notes: &mut FindingNotes<'a>,
    data: &'a Remediation,
    out: &mut dyn Write,
    palette: Palette,
) -> io::Result<bool> {
    let (mut groups, mut order, shown) = compact_groups(notes.view, data);
    let preview = super::fix_explanations::Preview::new(notes.view, data, |subject| {
        let group = &groups[subject];
        group.failed_checks.is_empty()
            && !group
                .alternatives
                .iter()
                .any(|a| !a.record.changes.is_empty())
            && !shown.iter().any(|r| {
                r.addressed_indices
                    .iter()
                    .any(|i| group.findings.contains(i))
            })
    });
    preview.write(out, palette)?;
    if order.is_empty() {
        return Ok(false);
    }
    place_explanations(&mut groups, &shown, &preview);
    order.sort_by_key(|subject| {
        let group = &groups[subject];
        let score = group
            .findings
            .iter()
            .filter_map(|&i| notes.view.vulnerabilities[i].severity_score)
            .max_by(f64::total_cmp);
        (
            !group.suggested,
            std::cmp::Reverse(score.map(f64::to_bits)),
            group.explanations.first().copied().unwrap_or(usize::MAX),
        )
    });
    let shared = SharedVerification::new(data, false);
    let scope = CompactChecks::new(data, &shared, &shown);
    let notices = [false, true].map(|suggested| {
        let alternatives = groups
            .values()
            .filter(|g| g.suggested == suggested)
            .flat_map(|g| &g.alternatives)
            .map(|a| a.record);
        (
            alternatives.clone().any(CompactChecks::unchecked),
            alternatives.clone().any(|r| unresolved_transitive(r) != 0),
        )
    });
    write_common_scope(&scope, &preview, data.recommendations.len(), out, palette)?;
    let shared_input = groups.values().any(|group| {
        !group.suggested
            && group
                .alternatives
                .iter()
                .any(|a| scope.needs_project_file(a.record))
    });
    let mut previous = None;
    for subject in order {
        let Some(mut group) = groups.remove(subject) else {
            continue;
        };
        if previous != Some(group.suggested) {
            writeln!(out, "\n{}", palette.bold(compact_heading(group.suggested)))?;
            let missing = (!group.suggested && shared_input).then_some("Candidates marked “project file needed” could not be checked against pyproject.toml.");
            let (unchecked, transitive) = notices[usize::from(group.suggested)];
            let unchecked = unchecked.then_some("GitHits did not check these proposals against the rest of your project unless a candidate shows a project check result.");
            missing
                .into_iter()
                .chain(unchecked)
                .chain(transitive.then_some("Some proposed updates have unresolved transitive requirements. See --details for the updates and requirements."))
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
            &shown,
            &scope,
            &preview,
            out,
        )?;
    }
    writeln!(
        out,
        "  See --details for advisory scopes and individual checks."
    )?;
    preview.omitted(out)?;
    Ok(shown
        .iter()
        .flat_map(|r| r.causes.iter().flatten())
        .any(|cause| cause.reason == "source_incomplete"))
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
    shown_candidates: &[&Record],
    scope: &CompactChecks<'_>,
    preview: &super::fix_explanations::Preview<'_>,
    out: &mut dyn Write,
) -> io::Result<()> {
    writeln!(out, "  {}", safe(subject))?;
    super::lines(
        &go_choices(group.alternatives.iter().map(|a| a.record)),
        "    ",
        out,
    )?;
    let view = notes.view;
    let (written, joint_links) =
        write_alternatives(view, group, data, shown_candidates, scope, preview, out)?;
    for &index in group
        .explanations
        .iter()
        .filter(|index| !written.contains(index))
    {
        preview.write_group(&preview.groups[index], out)?;
    }
    let mut has_candidate = group
        .alternatives
        .iter()
        .any(|a| !a.record.changes.is_empty());
    for candidate in presentation::actionable_candidates(data, view, &group.findings) {
        has_candidate |= !candidate.changes.is_empty();
        super::decision(candidate, out)?;
    }
    for failure in &group.failed_checks {
        super::line(&format!("{} See --details.", failure.summary), "    ", out)?;
        super::lines(&failure.details, "    ", out)?;
    }
    if !has_candidate
        && let Some(reason) = group
            .explanations
            .iter()
            .find_map(|&i| preview.groups[i].unfinished_checks(data))
    {
        super::line(&reason, "    ", out)?;
    }
    let mut covered = BTreeSet::<usize>::new();
    let mut related = BTreeMap::<_, bool>::new();
    for candidate in shown_candidates {
        let destination = candidate.guidance_subject();
        let applies = |i: &&usize| group.findings.contains(i);
        let addressed = candidate.addressed_indices.iter().filter(applies);
        let remaining = candidate.remaining_indices.iter().filter(applies);
        let local = destination == subject;
        let addresses_finding = addressed.clone().next().is_some();
        if !local && (addresses_finding || remaining.clone().next().is_some()) {
            *related.entry(destination).or_default() |= addresses_finding;
        }
        covered.extend(addressed.chain(remaining.filter(|_| local)));
    }
    let open: Vec<_> = group
        .findings
        .iter()
        .copied()
        .filter(|i| !covered.contains(i))
        .collect();
    if !has_candidate
        && !open.is_empty()
        && related.is_empty()
        && group.explanations.is_empty()
        && group.explanation_links.is_empty()
        && group.failed_checks.is_empty()
    {
        if let Some(reason) = presentation::finding_fix_reason(view, data, &open) {
            super::line(&reason, "    ", out)?;
        } else if !view.coverage_notes.contains_key(subject)
            && !preview
                .groups
                .iter()
                .any(|explanation| explanation.applies_to(subject))
        {
            super::line("No checked update fixes these findings.", "    ", out)?;
        }
    }
    let fix_hints = if has_candidate { &[][..] } else { &open };
    write_finding_context(view, subject, group, data, fix_hints, out)?;
    super::lines(
        &scoped_advisory_lines(view, &open, "Still open", subject, scope),
        "    ",
        out,
    )?;
    related.retain(|package, _| !joint_links.contains(package));
    write_entry_links(&group.explanation_links, related, out)?;
    notes.write(subject, "    ", out)
}

fn write_entry_links(
    explanations: &BTreeSet<&str>,
    mut related: BTreeMap<&str, bool>,
    out: &mut dyn Write,
) -> io::Result<()> {
    for &anchor in explanations {
        let link = if related.remove(anchor) == Some(true) {
            "fix explanation and update"
        } else {
            "fix explanation"
        };
        super::line(
            &format!("See the {link} for {}.", safe(anchor)),
            "    ",
            out,
        )?;
    }
    for package in related.into_keys() {
        super::line(
            &format!("See the update for {}.", safe(package)),
            "    ",
            out,
        )?;
    }
    Ok(())
}

fn write_finding_context(
    view: &super::super::View,
    subject: &str,
    group: &Group<'_>,
    data: &Remediation,
    open: &[usize],
    out: &mut dyn Write,
) -> io::Result<()> {
    let findings = group
        .findings
        .iter()
        .map(|&index| &view.vulnerabilities[index]);
    let mut seen = BTreeSet::new();
    let versions: Vec<_> = open
        .iter()
        .map(|&index| &view.vulnerabilities[index])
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

fn write_alternatives<'a>(
    view: &super::super::View,
    group: &Group<'_>,
    data: &Remediation,
    shown_candidates: &[&'a Record],
    scope: &CompactChecks<'_>,
    preview: &super::fix_explanations::Preview<'_>,
    out: &mut dyn Write,
) -> io::Result<(BTreeSet<usize>, BTreeSet<&'a str>)> {
    let context = Context::new(group.alternatives.iter().flat_map(|a| facts(a.record)));
    let mut suggested = group.suggested;
    let mut explanations = BTreeSet::new();
    let mut joint_links = BTreeSet::new();
    let blocks = update_blocks(group, scope);
    let matches_block = |i: usize, block: &[&Alternative<'_>]| {
        block
            .iter()
            .any(|action| preview.groups[i].requirement(action.record).is_some())
    };
    for (position, block) in blocks.iter().enumerate() {
        let alternative = block[0];
        let verified = alternative.qualification.suggested();
        if suggested && !verified {
            writeln!(out, "\n    Blocked or unverified alternatives")?;
            suggested = false;
        }
        let mut checks = BTreeSet::new();
        let render = |action: &Alternative<'_>| {
            let mut shown = group
                .explanations
                .iter()
                .filter_map(|&i| preview.groups[i].requirement(action.record))
                .collect();
            action.plan(&data.status, &context).compact_terminal(
                action.record,
                scope,
                &data.limits.reasons,
                &mut shown,
            )
        };
        let first = render(alternative);
        super::lines(&first.0[..first.2], "    ", out)?;
        let matching = group.explanations.iter().copied().filter(|&i| {
            matches_block(i, block)
                || position == 0 && !blocks.iter().skip(1).any(|b| matches_block(i, b))
        });
        for i in matching.filter(|&i| explanations.insert(i)) {
            let explanation = &preview.groups[i];
            preview.write_group(explanation, out)?;
            checks.extend(explanation.retry_action().map(str::to_owned));
        }
        let evidence: Vec<_> = std::iter::once(first)
            .chain(block.iter().skip(1).map(|a| render(a)))
            .flat_map(|(lines, limits, edits)| lines.into_iter().skip(edits).chain(limits))
            .filter(|line| checks.insert(line.clone()))
            .collect();
        let label = if verified {
            "Fixes"
        } else if alternative.record.checks.advisories == "non_affecting" {
            "Would address"
        } else {
            "Advisory fixes to verify"
        };
        if !verified {
            super::lines(&evidence, "    ", out)?;
        }
        write_candidate_effects(view, block, label, scope, out)?;
        if verified {
            super::lines(&evidence, "    ", out)?;
        }
        if verified
            && let Some((subject, message)) =
                joint_choice(view, block, shown_candidates, &data.status)
        {
            joint_links.insert(subject);
            super::line(&message, "    ", out)?;
        }
    }
    Ok((explanations, joint_links))
}

fn joint_choice<'a>(
    view: &super::super::View,
    block: &[&Alternative<'_>],
    shown: &[&'a Record],
    status: &str,
) -> Option<(&'a str, String)> {
    let [single] = block[0].record.changes.as_slice() else {
        return None;
    };
    let single = &single.data;
    let occurrences = single
        .occurrence_refs
        .as_ref()
        .filter(|refs| !refs.is_empty())?;
    if single.conflicting_target_versions.is_empty() || single.paths.is_empty() {
        return None;
    }
    let covered: BTreeSet<_> = block
        .iter()
        .flat_map(|action| &action.record.addressed_indices)
        .filter(|&&i| !view.vulnerabilities[i].ignored)
        .collect();
    let mut choices = shown.iter().copied().filter_map(|record| {
        if record.changes.len() <= 1
            || !Qualification::new(record, status).suggested()
            || record.guidance_subject() == block[0].record.guidance_subject()
            || !covered.iter().all(|i| record.addressed_indices.contains(i))
            || !record
                .addressed_indices
                .iter()
                .any(|i| !covered.contains(i) && !view.vulnerabilities[*i].ignored)
        {
            return None;
        }
        let change = record
            .changes
            .iter()
            .map(|change| &change.data)
            .find(|joint| {
                joint.registry == single.registry
                    && joint.name == single.name
                    && joint.from_version == single.from_version
                    && joint.paths == single.paths
                    && joint.occurrence_refs.as_ref() == Some(occurrences)
                    && single
                        .conflicting_target_versions
                        .contains(&joint.target_version)
                    && joint
                        .conflicting_target_versions
                        .contains(&single.target_version)
            })?;
        Some((record, change))
    });
    let (record, change) = choices.next().filter(|_| choices.next().is_none())?;
    Some((
        record.guidance_subject(),
        format!(
            "The joint update for {} also addresses these findings and selects {} {}.",
            safe(record.guidance_subject()),
            safe(&single.name),
            safe(&change.target_version)
        ),
    ))
}

enum Effect<'a> {
    Label(&'static str),
    AffectedTarget(&'a ProposedChange),
}

impl Effect<'_> {
    const fn label(&self) -> &'static str {
        match self {
            Self::Label(label) => label,
            Self::AffectedTarget(_) => STILL_OPEN,
        }
    }
}

fn write_candidate_effects(
    view: &super::super::View,
    block: &[&Alternative<'_>],
    addressed: &'static str,
    scope: &CompactChecks<'_>,
    out: &mut dyn Write,
) -> io::Result<()> {
    let record = block[0].record;
    let mut releases = presentation::candidate_advisory_ids(block.iter().map(|a| a.record));
    let previewed: BTreeSet<_> = releases
        .iter()
        .filter(|(_, ids)| ids.len() > PREVIEW_ADVISORIES)
        .map(|(release, _)| release.clone())
        .collect();
    let mut effects = BTreeMap::<_, Vec<_>>::new();
    let mut named = BTreeSet::new();
    for (effect, i) in block
        .iter()
        .flat_map(|action| candidate_effects(view, action.record, addressed))
    {
        let Effect::AffectedTarget(change) = effect else {
            effects.entry(effect.label()).or_default().push(i);
            continue;
        };
        let Some((release, ids)) = releases
            .iter_mut()
            .find(|(release, _)| change.matches_target(release) && previewed.contains(*release))
        else {
            continue;
        };
        effects.entry(STILL_OPEN).or_default().push(i);
        let finding = &view.vulnerabilities[i];
        if !view.tentative_composer_finding(&finding.files, finding.malicious) {
            ids.retain(|id| !matches_advisory(finding, id));
            named.insert(release.clone());
        }
    }
    for label in [
        "Fixes",
        "Would address",
        "Advisory fixes to verify",
        "Fix not confirmed",
        STILL_OPEN,
        "Still installed on another route",
    ] {
        let Some(indices) = effects.remove(label) else {
            continue;
        };
        super::lines(
            &scoped_advisory_lines(view, &indices, label, record.guidance_subject(), scope),
            "    ",
            out,
        )?;
    }
    for (release, ids) in releases {
        write_release_advisories(view, record, &release, ids, named.contains(&release), out)?;
    }
    Ok(())
}

fn write_release_advisories(
    view: &super::super::View,
    record: &Record,
    release: &Coordinate,
    mut ids: BTreeSet<&str>,
    already_named: bool,
    out: &mut dyn Write,
) -> io::Result<()> {
    let mut changes = record.changes.iter().map(|change| &change.data);
    let change = changes.find(|change| change.matches_target(release));
    let bundled = if let Some(change) = change
        && !changes.any(|other| other.matches_target(release))
    {
        let before = ids.len();
        let in_bundle = locked_bundle_advisories(view, change);
        ids.retain(|id| !in_bundle.contains(id));
        before - ids.len()
    } else {
        0
    };
    let target = format!("{} {}", safe(&release.name), safe(&release.version));
    if already_named && ids.is_empty() && bundled == 0 {
        super::line(
            &format!(
                "The release check confirmed {target} is still affected. See --details for its advisory IDs."
            ),
            "    ",
            out,
        )?;
    } else if !ids.is_empty() {
        let written = if ids.len() <= PREVIEW_ADVISORIES {
            ids.iter().map(|id| safe(id)).collect::<Vec<_>>().join(", ")
        } else {
            format!("{} advisories. See --details", ids.len())
        };
        let message = if change.is_none() {
            format!("Adds {target}, which is affected by {written}.")
        } else if already_named || bundled != 0 {
            format!("The release check for {target} also flagged {written}.")
        } else {
            format!("{target} is still affected by {written}.")
        };
        super::line(&message, "    ", out)?;
    }
    if let Some(change) = change.filter(|_| bundled != 0) {
        let (advisories, verb) = if bundled == 1 {
            ("advisory", "concerns")
        } else {
            ("advisories", "concern")
        };
        let locked = format!("{} {}", safe(&change.name), safe(&change.from_version));
        let more = if already_named || !ids.is_empty() {
            " more"
        } else {
            ""
        };
        let message = format!(
            "{bundled}{more} {advisories} flagged for {target} {verb} components bundled with the locked {locked}. \
             See the bundled components section. The check does not show which archives of \
             {target} contain those components."
        );
        super::line(&message, "    ", out)?;
    }
    Ok(())
}

fn locked_bundle_advisories<'a>(
    view: &'a super::super::View,
    change: &ProposedChange,
) -> BTreeSet<&'a str> {
    view.bundled
        .iter()
        .flat_map(|bundled| &bundled.groups)
        .filter(|group| {
            let g = &group.facts;
            !group.attribution_unverified
                && g.scope == "locked_artifact"
                && g.coordinate.registry == change.registry
                && g.coordinate.name == change.name
                && g.coordinate.version == change.from_version
                && g.inputs
                    .iter()
                    .flatten()
                    .any(|input| change.paths.contains(&input.path))
        })
        .flat_map(|group| group.facts.advisory_ids.iter().map(String::as_str))
        .collect()
}

fn candidate_effects<'a>(
    view: &'a super::super::View,
    record: &'a Record,
    addressed: &'static str,
) -> impl Iterator<Item = (Effect<'a>, usize)> + 'a {
    record
        .addressed_indices
        .iter()
        .map(move |&i| (Effect::Label(addressed), i))
        .chain(
            record.remaining_indices.iter().filter_map(move |&i| {
                Some((remaining_effect(record, &view.vulnerabilities[i])?, i))
            }),
        )
        .filter(|&(_, i)| !view.vulnerabilities[i].ignored)
}

fn compact_candidates<'a>(view: &super::super::View, data: &'a Remediation) -> Vec<&'a Record> {
    let candidates: Vec<_> = data
        .recommendations
        .iter()
        .filter(|r| !r.changes.is_empty())
        .filter_map(|record| {
            let benefits: BTreeSet<_> = candidate_effects(view, record, "Would address")
                .filter(|(effect, _)| {
                    matches!(effect.label(), "Would address" | "Advisory fixes to verify")
                })
                .map(|(_, i)| i)
                .collect();
            (!benefits.is_empty()).then_some((
                record,
                Qualification::new(record, &data.status).suggested(),
                benefits,
            ))
        })
        .collect();
    candidates
        .iter()
        .filter(|(record, suggested, refs)| {
            *suggested
                || !candidates.iter().any(|(other, suggested, other_refs)| {
                    *suggested
                        && refs.is_subset(other_refs)
                        && edit_subset(&record.changes, &other.changes)
                })
        })
        .map(|(record, _, _)| *record)
        .collect()
}

fn edit_subset(edits: &[Change], recommended: &[Change]) -> bool {
    edits.len() < recommended.len()
        && edits
            .iter()
            .all(|edit| recommended.iter().any(|other| same_edit(edit, other)))
}

// Remaining references also include fixes from proposals rejected for other reasons.
fn remaining_effect<'a>(record: &'a Record, finding: &super::super::Finding) -> Option<Effect<'a>> {
    let (registry, name) = finding.package_name.split_once(':')?;
    let mut changes = record.changes.iter().map(|c| &c.data).filter(|c| {
        c.registry == registry
            && c.name == name
            && c.from_version == finding.version
            && (c.paths.is_empty() || finding.files.iter().any(|file| c.paths.contains(file)))
    });
    let Some(change) = changes.next() else {
        return Some(Effect::Label(STILL_OPEN));
    };
    if record
        .unchanged_copies
        .iter()
        .any(|(package, path)| package == &finding.package && finding.files.contains(path))
    {
        return Some(Effect::Label("Still installed on another route"));
    }
    if changes.next().is_some() {
        return Some(Effect::Label("Fix not confirmed"));
    }
    let checks = record.advisory_checks.iter().filter(|check| {
        check.comparison_side.is_none() && change.matches_target(&check.coordinate)
    });
    let matches_id = |id: &String| matches_advisory(finding, id);
    if checks.clone().any(|check| {
        check.advisory_status == "affected" && check.advisory_ids.iter().any(matches_id)
    }) {
        return (!finding.proposed_fixes.contains(&change.target_version)
            && !finding
                .verified_advisory_fixes
                .contains(&change.target_version))
        .then_some(Effect::AffectedTarget(change));
    }
    if !finding.files.iter().all(|file| change.paths.contains(file))
        || checks.clone().any(|check| {
            check
                .unresolved_advisory_ids
                .iter()
                .flatten()
                .any(matches_id)
        })
    {
        return Some(Effect::Label("Fix not confirmed"));
    }
    Some(Effect::Label(
        if finding
            .verified_advisory_fixes
            .contains(&change.target_version)
            || checks
                .clone()
                .any(|check| check.advisory_status == "non_affecting")
        {
            "Would address"
        } else if finding.proposed_fixes.contains(&change.target_version) {
            "Advisory fixes to verify"
        } else {
            "Fix not confirmed"
        },
    ))
}

fn matches_advisory(finding: &super::super::Finding, id: &str) -> bool {
    finding.advisory.as_deref() == Some(id) || finding.aliases.iter().any(|alias| alias == id)
}

fn update_blocks<'a, 'r>(
    group: &'a Group<'r>,
    scope: &CompactChecks<'_>,
) -> Vec<Vec<&'a Alternative<'r>>> {
    let mut blocks: Vec<Vec<&Alternative<'_>>> = Vec::new();
    for action in group
        .alternatives
        .iter()
        .filter(|a| !a.record.changes.is_empty())
    {
        let matching = blocks
            .iter_mut()
            .find(|block| same_update(block, action, scope));
        if let Some(block) = matching {
            block.push(action);
        } else {
            blocks.push(vec![action]);
        }
    }
    blocks
}

fn same_update(block: &[&Alternative<'_>], b: &Alternative<'_>, scope: &CompactChecks<'_>) -> bool {
    let a = block[0];
    let a_record = a.record;
    let b_record = b.record;
    a.qualification == b.qualification
        && a_record.checks.advisories == b_record.checks.advisories
        && a_record.checks.requirements == b_record.checks.requirements
        && a_record.project_verification == b_record.project_verification
        && a_record.blockers() == b_record.blockers()
        && a_record.causes.is_some() == b_record.causes.is_some()
        && candidate_causes(a_record).eq(candidate_causes(b_record))
        && scope.needs_project_file(a_record) == scope.needs_project_file(b_record)
        && a_record.changes.len() == b_record.changes.len()
        && a_record
            .changes
            .iter()
            .zip(&b_record.changes)
            .all(|(a, b)| same_edit(a, b))
        && block.iter().map(|other| other.record).all(|other| {
            !other
                .addressed_indices
                .iter()
                .any(|i| b_record.remaining_indices.contains(i))
                && !b_record
                    .addressed_indices
                    .iter()
                    .any(|i| other.remaining_indices.contains(i))
        })
}

fn candidate_causes(
    record: &Record,
) -> impl Iterator<Item = &crate::api::audit::remediation::decisions::Cause> {
    record
        .causes
        .iter()
        .flatten()
        .filter(|cause| cause.reason != CHECKED_DEPENDENCY_CHANGED)
}

fn same_edit(a: &Change, b: &Change) -> bool {
    let (a, b) = (&a.data, &b.data);
    a.registry == b.registry
        && a.name == b.name
        && a.from_version == b.from_version
        && a.target_version == b.target_version
        && a.strategy == b.strategy
        && a.paths == b.paths
        && a.occurrence_refs == b.occurrence_refs
        && a.conflicting_target_versions == b.conflicting_target_versions
}

fn compare_advisories(a: &super::super::Finding, b: &super::super::Finding) -> std::cmp::Ordering {
    let score = |finding: &super::super::Finding| finding.severity_score.unwrap_or(-1.0);
    a.malicious
        .cmp(&b.malicious)
        .then_with(|| score(a).total_cmp(&score(b)))
}

fn scoped_advisory_lines(
    view: &super::super::View,
    indices: &[usize],
    label: &str,
    subject: &str,
    scope: &CompactChecks<'_>,
) -> Vec<String> {
    let mut by_id = BTreeMap::new();
    let mut files = BTreeSet::new();
    let mut seen = BTreeSet::new();
    for &index in indices {
        let finding = &view.vulnerabilities[index];
        if finding.ignored || !seen.insert(index) {
            continue;
        }
        files.extend(finding.files.iter().cloned());
        let (best, count) = by_id
            .entry((&finding.package, finding.advisory.as_deref()))
            .or_insert((finding, 0));
        *count += 1;
        if compare_advisories(finding, best).is_ge() {
            *best = finding;
        }
    }
    let mut tentative = 0;
    let mut findings: Vec<_> = by_id
        .into_values()
        .filter_map(|(finding, count)| {
            let unverified = view.tentative_composer_finding(&finding.files, finding.malicious);
            tentative += if unverified { count } else { 0 };
            (!unverified).then_some(finding)
        })
        .collect();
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
    findings.sort_by(|a, b| compare_advisories(b, a));
    let labels: Vec<_> = findings
        .iter()
        .take(PREVIEW_ADVISORIES)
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
            if finding.package != subject {
                text = format!("{} — {text}", safe(&finding.package));
            }
            if findings.len() == 1
                && let Some(title) = &finding.title
            {
                let _ = write!(text, " — {}", safe(title));
            }
            text
        })
        .collect();
    let tail = if findings.len() > PREVIEW_ADVISORIES {
        let more = (findings.len() - PREVIEW_ADVISORIES) as u64;
        format!(
            " and {more} more {} (see --details or --json)",
            noun(more, "advisory", "advisories")
        )
    } else {
        String::new()
    };
    lines.push(format!("{label}{source}: {}{tail}", labels.join(", ")));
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
