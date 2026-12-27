//! Borrowed human problem context and stable grouping of independent alternatives.
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write};

use super::super::{FindingNotes, FixHints, file_list, fix_hints, paths, safe};
use crate::commands::audit::{
    presentation::{
        Plan,
        context::{Context, facts},
        remediation::{Qualification, go_choices, terminal},
    },
    view::remediation::{Finding, Record, Remediation},
};
use crate::{commands::plural, style::Palette};

type Groups<'a> = BTreeMap<&'a str, Group<'a>>;
type Problems<'a> = BTreeMap<&'a str, BTreeSet<&'a Finding>>;

#[derive(Default)]
struct Group<'a> {
    suggested: bool,
    alternatives: Vec<Alternative<'a>>,
}

struct Alternative<'a> {
    record: &'a Record,
    qualification: Qualification,
}

struct CompactChecks {
    shared_verification: bool,
    covered: BTreeSet<usize>,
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
    out: &mut dyn Write,
    palette: Palette,
) -> io::Result<()> {
    let (mut groups, mut order) = groups(data);
    let mut problems = problems(data);
    if !details {
        order.sort_by_key(|subject| !groups.get(subject).is_some_and(|group| group.suggested));
    }
    let checks = CompactChecks {
        shared_verification: !details && terminal::unchecked_proposals(data),
        covered: super::fix_explanations::covered(notes.view),
    };
    if checks.shared_verification {
        writeln!(
            out,
            "\nThe service did not check whether any proposed update works with the whole project."
        )?;
    }
    let mut previous = None;
    let mut omitted_checks = 0;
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
            detailed_alternatives(&group.alternatives, &data.status, &context, out)?;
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
        omitted_checks += compact_group(notes, subject, &group, data, &displayed, &checks, out)?;
        write_support(support, out)?;
    }
    if omitted_checks != 0 {
        let actions = plural(omitted_checks, "candidate");
        writeln!(
            out,
            "\nUse --details for the individual checks on {actions}."
        )?;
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

fn groups(data: &Remediation) -> (Groups<'_>, Vec<&str>) {
    let mut groups = Groups::new();
    let mut order = Vec::new();
    for record in &data.recommendations {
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
    out: &mut dyn Write,
) -> io::Result<()> {
    for (index, alternative) in alternatives.iter().enumerate() {
        if alternatives.len() > 1 {
            writeln!(out, "\n    Alternative {}", index + 1)?;
        }
        super::detailed_plan(&alternative.plan(status, context), out)?;
    }
    Ok(())
}

fn compact_group(
    notes: &mut FindingNotes<'_>,
    subject: &str,
    group: &Group<'_>,
    data: &Remediation,
    findings: &[&Finding],
    checks: &CompactChecks,
    out: &mut dyn Write,
) -> io::Result<usize> {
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
    let mut omitted_checks = 0;
    for a in &group.alternatives {
        if suggested && !a.qualification.suggested() {
            writeln!(out, "\n    Blocked or unverified alternatives")?;
            suggested = false;
        }
        let covered = !a.record.finding_indices.is_empty()
            && a.record.finding_indices.is_subset(&checks.covered);
        let (lines, limits, omitted) = a.plan(&data.status, &context).terminal(
            a.record,
            checks.shared_verification,
            &data.limits.reasons,
            leading_advisory,
            covered,
        );
        omitted_checks += usize::from(omitted);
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
    Ok(omitted_checks)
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
