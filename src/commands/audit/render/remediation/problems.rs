//! Borrowed human problem context and stable grouping of independent alternatives.
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::{self, Write};

use super::super::{FindingNotes, FixHints, file_list, fix_hints, list, noun, paths, safe};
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
        super::lines(
            &presentation::candidate_advisories(&std::iter::once(alternative.record), true),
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

pub(super) fn write_compact<'a>(
    notes: &mut FindingNotes<'a>,
    data: &'a Remediation,
    preview: &super::fix_explanations::Preview<'a>,
    out: &mut dyn Write,
    palette: Palette,
) -> io::Result<bool> {
    let shown = compact_candidates(notes.view, data);
    let without_edits = data.recommendations.iter().filter(|r| {
        r.changes.is_empty()
            && r.finding_indices
                .iter()
                .any(|&i| !notes.view.vulnerabilities[i].ignored)
    });
    let (mut groups, mut order) = groups(data, shown.iter().copied().chain(without_edits));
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
        return Ok(false);
    }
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
    let scope = CompactChecks::new(data, &shared);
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
    write_common_scope(&scope, preview, data.recommendations.len(), out, palette)?;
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
        write_entry(notes, (subject, &group), data, &shown, &scope, preview, out)?;
    }
    writeln!(
        out,
        "  See --details for advisory scopes and individual checks."
    )?;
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
    write_alternatives(view, group, data, scope, preview, out)?;
    let mut has_candidate = group
        .alternatives
        .iter()
        .any(|a| !a.record.changes.is_empty());
    for candidate in presentation::actionable_candidates(data, view, &group.findings) {
        has_candidate |= !candidate.changes.is_empty();
        super::decision(candidate, out)?;
    }
    if !has_candidate
        && let Some(version) = group
            .explanations
            .iter()
            .find_map(|&i| preview.groups[i].candidate_version())
        && let Some(reason) =
            presentation::unchecked_candidate_dependencies(data, &group.findings, version)
    {
        super::line(&reason, "    ", out)?;
    }
    let mut covered = BTreeSet::<usize>::new();
    let mut related = BTreeSet::new();
    for candidate in shown_candidates {
        let destination = candidate.guidance_subject();
        let applies = |i: &&usize| group.findings.contains(i);
        let addressed = candidate.addressed_indices.iter().filter(applies);
        let remaining = candidate.remaining_indices.iter().filter(applies);
        let local = destination == subject;
        if !local && addressed.clone().chain(remaining.clone()).next().is_some() {
            related.insert(destination);
        }
        covered.extend(addressed.chain(remaining.filter(|_| local)));
    }
    if !has_candidate
        && related.is_empty()
        && data
            .recommendations
            .iter()
            .any(|r| !r.changes.is_empty() && r.guidance_subject() == subject)
    {
        super::line(
            "No checked update fixes these findings. See --details.",
            "    ",
            out,
        )?;
    }
    let open: Vec<_> = group
        .findings
        .iter()
        .copied()
        .filter(|i| !covered.contains(i))
        .collect();
    super::lines(
        &scoped_advisory_lines(view, &open, "Still open", subject, scope),
        "    ",
        out,
    )?;
    for package in related {
        super::line(
            &format!("See the update for {}.", safe(package)),
            "    ",
            out,
        )?;
    }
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

fn write_alternatives(
    view: &super::super::View,
    group: &Group<'_>,
    data: &Remediation,
    scope: &CompactChecks<'_>,
    preview: &super::fix_explanations::Preview<'_>,
    out: &mut dyn Write,
) -> io::Result<()> {
    let context = Context::new(group.alternatives.iter().flat_map(|a| facts(a.record)));
    let mut suggested = group.suggested;
    for block in update_blocks(group, scope) {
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
        let subject = alternative.record.guidance_subject();
        let mut effects = BTreeMap::<_, Vec<_>>::new();
        for (label, i) in block
            .iter()
            .flat_map(|action| candidate_effects(view, action.record, label))
        {
            effects.entry(label).or_default().push(i);
        }
        for label in [
            "Fixes",
            "Would address",
            "Advisory fixes to verify",
            "Fix not confirmed",
            "Still open with this update",
            "Still installed on another route",
        ] {
            let indices = effects.remove(label).unwrap_or_default();
            super::lines(
                &scoped_advisory_lines(view, &indices, label, subject, scope),
                "    ",
                out,
            )?;
        }
        super::lines(
            &presentation::candidate_advisories(&block.iter().map(|a| a.record), false),
            "    ",
            out,
        )?;
        super::lines(&evidence, "    ", out)?;
    }
    Ok(())
}

fn candidate_effects<'a>(
    view: &'a super::super::View,
    record: &'a Record,
    addressed: &'static str,
) -> impl Iterator<Item = (&'static str, usize)> + 'a {
    record
        .addressed_indices
        .iter()
        .map(move |&i| (addressed, i))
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
                .filter(|(label, _)| matches!(*label, "Would address" | "Advisory fixes to verify"))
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
fn remaining_effect(record: &Record, finding: &super::super::Finding) -> Option<&'static str> {
    let (registry, name) = finding.package_name.split_once(':')?;
    let mut changes = record.changes.iter().map(|c| &c.data).filter(|c| {
        c.registry == registry
            && c.name == name
            && c.from_version == finding.version
            && (c.paths.is_empty() || finding.files.iter().any(|file| c.paths.contains(file)))
    });
    let Some(change) = changes.next() else {
        return Some("Still open with this update");
    };
    if record
        .unchanged_copies
        .iter()
        .any(|(package, path)| package == &finding.package && finding.files.contains(path))
    {
        return Some("Still installed on another route");
    }
    if changes.next().is_some() {
        return Some("Fix not confirmed");
    }
    let checks = record.advisory_checks.iter().filter(|check| {
        check.comparison_side.is_none() && change.matches_target(&check.coordinate)
    });
    let matches_id =
        |id: &String| Some(id) == finding.advisory.as_ref() || finding.aliases.contains(id);
    if let Some(check) = checks.clone().find(|check| {
        check.advisory_status == "affected" && check.advisory_ids.iter().any(matches_id)
    }) {
        return (check.advisory_ids.len() > 3
            && !finding.proposed_fixes.contains(&change.target_version)
            && !finding
                .verified_advisory_fixes
                .contains(&change.target_version))
        .then_some("Still open with this update");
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
        return Some("Fix not confirmed");
    }
    Some(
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
    )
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
        .take(3)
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
    let tail = if findings.len() > 3 {
        let more = (findings.len() - 3) as u64;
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
