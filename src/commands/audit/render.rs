//! Compact human presentation of the same results emitted as JSON.
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write};

use super::view::{Duplicate, DuplicateVersion, Finding, Issue, Origin, View, remediation::State};
use crate::api::audit::routine::{Advice, HeldRelease, KnownAdvice, ReleaseAge, RoutineUpdate};
use crate::coverage::Attention;
use crate::style::Palette;

pub(super) mod bundled;
pub(super) mod components;
pub(super) mod composer_advisory;
pub(super) mod composer_platform;
pub(super) mod lifecycle;
pub(super) mod native;
pub(super) mod remediation;
pub(super) mod support;

pub(super) const REQUIRED_FILES_ACTION: &str = "check githits-scan detect and exclusions; add supported files to [lockfiles].manifests in githits-scan.toml";

pub(super) use crate::commands::safe;

pub(super) use super::presentation::{FixHints, list, requirement_status};

fn paths(files: &BTreeSet<String>) -> String {
    if files.is_empty() {
        return String::new();
    }
    format!(" [{}]", list(files))
}
pub(super) fn file_list(
    label: &str,
    files: &BTreeSet<String>,
    indent: &str,
    out: &mut dyn Write,
) -> io::Result<()> {
    if files.is_empty() {
        return Ok(());
    }
    let inline = format!("{indent}{label}: {}", list(files));
    if inline.chars().count() <= 100 {
        return writeln!(out, "{inline}");
    }
    writeln!(out, "{indent}{label} ({}):", files.len())?;
    for file in files {
        writeln!(out, "{indent}  {}", safe(file))?;
    }
    Ok(())
}

// Standalone rows, ignored findings and fix guidance can share a package.
pub(super) struct FindingNotes<'a> {
    view: &'a View,
    shown: BTreeSet<&'a str>,
    compact: bool,
}

impl<'a> FindingNotes<'a> {
    pub(super) const fn new(view: &'a View) -> Self {
        Self {
            view,
            shown: BTreeSet::new(),
            compact: false,
        }
    }

    pub(super) fn write(
        &mut self,
        package: &str,
        indent: &str,
        out: &mut dyn Write,
    ) -> io::Result<()> {
        let Some((key, notes)) = self.view.coverage_notes.get_key_value(package) else {
            return Ok(());
        };
        if !self.shown.insert(key) {
            return Ok(());
        }
        write_finding_notes(notes, self.compact, indent, out)
    }
}

fn write_finding_notes(
    notes: &[super::view::CoverageNote],
    compact: bool,
    indent: &str,
    out: &mut dyn Write,
) -> io::Result<()> {
    let mut seen = BTreeSet::new();
    let mut grouped = compact.then(|| grouped_finding_notes(notes));
    for note in notes {
        let message = finding_note_message(note, grouped.as_mut());
        let action = Cow::Borrowed(note.lines[1].as_str());
        message
            .into_iter()
            .chain(std::iter::once(action))
            .filter(|line| !line.is_empty() && seen.insert(line.clone()))
            .try_for_each(|line| remediation::line(&line, indent, out))?;
    }
    Ok(())
}

type GroupedFindingNotes<'a> = BTreeMap<(Option<&'a str>, &'a str, &'a str), BTreeSet<&'a str>>;

fn finding_note_message<'a>(
    note: &'a super::view::CoverageNote,
    grouped: Option<&mut GroupedFindingNotes<'a>>,
) -> Option<Cow<'a, str>> {
    let Some((groups, (_, names, uncertainty))) = grouped.zip(grouped_note(note)) else {
        return Some(Cow::Borrowed(&note.lines[0]));
    };
    let ids = groups.remove(&(names, uncertainty, &note.lines[1]))?;
    let ids = ids.into_iter().collect::<Vec<_>>().join(", ");
    Some(Cow::Owned(names.map_or_else(
        || format!("{ids} — {uncertainty}"),
        |names| format!("OSV and GitHub advisories name {names} for {ids}. {uncertainty}"),
    )))
}

fn grouped_finding_notes(notes: &[super::view::CoverageNote]) -> GroupedFindingNotes<'_> {
    let mut groups = GroupedFindingNotes::new();
    for note in notes {
        if let Some((id, packages, uncertainty)) = grouped_note(note) {
            groups
                .entry((packages, uncertainty, &note.lines[1]))
                .or_default()
                .insert(id);
        }
    }
    groups
}

fn grouped_note(note: &super::view::CoverageNote) -> Option<(&str, Option<&str>, &str)> {
    use super::view::CoverageNoteGroup;
    match note.group.as_ref()? {
        CoverageNoteGroup::RelatedPackage(id) => {
            let (names, uncertainty) = named_packages(&note.lines[0], id)?;
            Some((id, Some(names), uncertainty))
        }
        CoverageNoteGroup::CompetingManifests(id) => {
            let message = note.lines[0].strip_prefix(&format!("{id} — "))?;
            Some((id, None, message))
        }
    }
}

// Package names are supplied in the prose of this typed advisory gap. Only
// combine the complete known form where both sources list the same names.
fn named_packages<'a>(message: &'a str, id: &str) -> Option<(&'a str, &'a str)> {
    let message = message.strip_prefix("The reviewed OSV advisory names ")?;
    let (names, github) =
        message.split_once(&format!(" for {id}. The GitHub project advisory names "))?;
    let uncertainty = github.strip_prefix(&format!("{names} for {id}. "))?;
    uncertainty.strip_prefix(
        "The repository match does not establish whether the affected code ships in ",
    )?;
    Some((names, uncertainty))
}

fn heading(name: &str, count: usize, out: &mut dyn Write, palette: Palette) -> io::Result<()> {
    writeln!(out, "\n{} ({count})", palette.bold(name))
}
pub(super) fn write(
    view: &View,
    details: bool,
    out: &mut dyn Write,
    palette: Palette,
) -> io::Result<()> {
    header(view, out, palette)?;
    let component_details = if let Some(components) = &view.components {
        components::write(
            components,
            view.skipped_components.as_deref(),
            details,
            out,
            palette,
        )?
    } else {
        false
    };
    if details {
        file_list("Manifests", &view.manifests, "", out)?;
    }
    composer_advisory::write(view, out)?;
    let mut notes = FindingNotes::new(view);
    let compact = active_findings(&mut notes, details, out, palette)?;
    let ignored: Vec<_> = view
        .vulnerabilities
        .iter()
        .filter(|finding| finding.ignored)
        .collect();
    if !ignored.is_empty() {
        heading("Ignored vulnerabilities", ignored.len(), out, palette)?;
        vulnerability_rows(&mut notes, ignored, details, out)?;
        writeln!(
            out,
            "  Ignored advisories do not cause failure. Any mitigation guidance retains producer evidence, including ignored advisories."
        )?;
    }
    if details {
        remediation::write(&mut notes, details, out, palette)?;
    }
    if let Some(bundled) = &view.bundled {
        bundled::write(
            bundled,
            view.skipped_components.is_some(),
            details,
            out,
            palette,
        )?;
    }
    native::mismatches(view, out, palette)?;
    lifecycle::write(view, details, out, palette)?;
    if details {
        maintenance(view, out, palette)?;
    } else if !compact {
        remediation::write(&mut notes, false, out, palette)?;
        if !view.outdated.is_empty() {
            outdated_preview(&view.outdated, out, palette)?;
        }
    }
    for (excluded, title) in [(false, "Incomplete checks"), (true, "Packages not checked")] {
        let issues: Vec<_> = view
            .issues
            .iter()
            .filter(|i| {
                i.attention == Attention::Actionable
                    && (details || !i.details_only)
                    && i.has_human_issue()
                    && package_exclusion(i) == excluded
            })
            .collect();
        if issues.is_empty() {
            continue;
        }
        writeln!(out, "\n{}", palette.bold(title))?;
        for i in &issues {
            issue(i, out)?;
        }
        if issues.iter().any(|i| !i.required_files.is_empty()) {
            writeln!(out, "  action: {REQUIRED_FILES_ACTION}")?;
        }
    }
    composer_platform::write(&view.composer_platform, details, out)?;
    coverage_notes(
        view.issues
            .iter()
            .filter(|i| i.has_human_issue())
            .map(|i| (i, i.human_packages())),
        details,
        out,
    )?;
    if compact && !view.outdated.is_empty() {
        outdated_preview(&view.outdated, out, palette)?;
    }
    if details {
        for note in &view.limitations {
            writeln!(out, "\n{}", safe(note))?;
        }
    } else if component_details || has_details(view) {
        writeln!(out, "\nUse --details for the full audit report.")?;
    }
    Ok(())
}

fn active_findings(
    notes: &mut FindingNotes<'_>,
    details: bool,
    out: &mut dyn Write,
    palette: Palette,
) -> io::Result<bool> {
    let view = notes.view;
    if !details
        && view
            .fix_explanations
            .as_ref()
            .is_some_and(|rows| !rows.is_empty())
        && let State::Present(data) = &view.remediation
    {
        notes.compact = true;
        remediation::compact(notes, data, out, palette)?;
        return Ok(true);
    }
    vulnerability_section(notes, details, out, palette)?;
    Ok(false)
}

fn has_package_warnings(view: &View) -> bool {
    view.summary.lifecycle.is_some_and(|count| count != 0)
        || view
            .summary
            .retained_lifecycle_warnings
            .is_some_and(|count| count != 0)
        || view.summary.deprecated.is_some_and(|count| count != 0)
}

fn has_details(view: &View) -> bool {
    view.manifests.iter().any(|path| {
        view.components.is_none()
            || !crate::catalog::is_component_manifest(std::path::Path::new(path))
    }) || !view.vulnerabilities.is_empty()
        || view.bundled.is_some()
        || !view.composer_platform.is_empty()
        || !view.outdated.is_empty()
        || !view.duplicates.is_empty()
        || has_package_warnings(view)
        || view
            .issues
            .iter()
            .any(|issue| issue.summarize_coverage || issue.details_only)
        || !view.limitations.is_empty()
        || support::notices(view, false) != support::notices(view, true)
        || matches!(&view.remediation, State::Present(data) if !data.recommendations.is_empty())
}
pub(super) fn coverage_notes<'a>(
    issues: impl Iterator<Item = (&'a Issue, &'a BTreeSet<String>)>,
    details: bool,
    out: &mut dyn Write,
) -> io::Result<()> {
    let mut notes = BTreeMap::<_, BTreeSet<_>>::new();
    let no_files = BTreeSet::new();
    for (i, packages) in issues
        .filter(|(i, _)| i.attention == Attention::Informational && (details || !i.details_only))
    {
        if i.summarize_coverage && !details {
            notes.entry((&i.reason, &no_files)).or_default();
        } else {
            notes
                .entry((&i.reason, &i.files))
                .or_default()
                .extend(packages);
        }
    }
    if notes.is_empty() {
        return Ok(());
    }
    writeln!(out, "\nCoverage notes")?;
    for ((note, files), packages) in notes {
        let packages = packages
            .into_iter()
            .map(|p| safe(p))
            .collect::<Vec<_>>()
            .join(", ");
        let context = if packages.is_empty() {
            String::new()
        } else {
            format!("{packages} — ")
        };
        writeln!(out, "  {context}{}{}", safe(note), paths(files))?;
    }
    Ok(())
}

fn header(view: &View, out: &mut dyn Write, palette: Palette) -> io::Result<()> {
    if let Some(analysis) = &view.analysis {
        writeln!(out, "Saved analysis from {}", safe(&analysis.generated_at))?;
    }
    let component_findings = || {
        view.components
            .iter()
            .flat_map(super::view::components::Components::findings)
    };
    let has_findings = view.vulnerabilities.iter().any(|finding| !finding.ignored)
        || component_findings().any(|finding| !finding.ignored)
        || has_package_warnings(view)
        || !view.outdated.is_empty()
        || !view.duplicates.is_empty()
        || !view.manifest_lock_mismatches.is_empty();
    let has_bundled_matches = view
        .bundled
        .as_ref()
        .is_some_and(|bundle| bundle.has_unignored_match);
    let has_ignored = view.vulnerabilities.iter().any(|finding| finding.ignored)
        || component_findings().any(|finding| finding.ignored)
        || view.bundled.as_ref().is_some_and(|bundle| {
            bundle
                .groups
                .iter()
                .any(|g| !g.ignored_advisories.is_empty())
        });
    let show_dependencies = view.summary.dependencies != 0 || view.components.is_none();
    let headline = if has_findings {
        Some("Audit findings")
    } else if has_bundled_matches {
        Some("Audit needs attention for bundled advisories")
    } else if view.actionable_incomplete {
        Some("Incomplete audit checks need attention")
    } else if let Some(headline) = support::headline(view) {
        Some(headline)
    } else if has_ignored {
        Some("No unignored audit findings in available evidence")
    } else if show_dependencies
        || view.components.as_ref().is_some_and(|c| {
            c.rows.is_empty() || c.rows.iter().any(|row| !row.incomplete_checks.is_empty())
        })
    {
        Some("No audit findings in available evidence")
    } else {
        None
    };
    if let Some(headline) = headline {
        writeln!(out, "{}", palette.bold(headline))?;
    }
    if show_dependencies {
        dependency_summary(&view.summary, out)?;
    }
    if show_dependencies
        && view.summary.vulnerabilities == 0
        && (has_findings || view.actionable_incomplete || has_bundled_matches)
    {
        let message = if view.components.is_some() {
            "No confirmed dependency vulnerabilities were reported."
        } else if view.bundled.is_some() {
            "No confirmed package vulnerabilities were reported."
        } else {
            "No vulnerabilities were reported in the available evidence."
        };
        writeln!(out, "{message}")?;
    }
    if view.components.is_some() && (headline.is_some() || view.analysis.is_some()) {
        writeln!(out)?;
    }
    Ok(())
}

fn dependency_summary(s: &super::view::Summary, out: &mut dyn Write) -> io::Result<()> {
    let mut findings: Vec<_> = [
        (s.vulnerabilities, "vulnerability", "vulnerabilities"),
        (
            s.lifecycle.unwrap_or_default() + s.retained_lifecycle_warnings.unwrap_or_default(),
            "package warning",
            "package warnings",
        ),
        (
            s.deprecated.unwrap_or(0),
            "deprecated release",
            "deprecated releases",
        ),
        (s.outdated, "outdated version", "outdated versions"),
        (s.duplicates, "duplicate package", "duplicate packages"),
    ]
    .into_iter()
    .filter(|(count, _, _)| *count != 0)
    .map(|(count, one, many)| format!("{count} {}", noun(count, one, many)))
    .collect();
    if let Some(count) = s.manifest_lock_mismatches.filter(|count| *count != 0) {
        findings.push(format!(
            "{count} manifest/lock {}",
            if count == 1 {
                "disagreement"
            } else {
                "disagreements"
            }
        ));
    }
    write!(
        out,
        "{} {}",
        s.dependencies,
        noun(s.dependencies, "dependency", "dependencies")
    )?;
    if !findings.is_empty() {
        write!(out, "; {}", findings.join(", "))?;
    }
    writeln!(out)?;
    if let Some(ignored) = s.ignored_vulnerabilities {
        writeln!(
            out,
            "{ignored} ignored {} (included in the total)",
            noun(ignored, "vulnerability", "vulnerabilities")
        )?;
    }
    Ok(())
}

fn maintenance(view: &View, out: &mut dyn Write, palette: Palette) -> io::Result<()> {
    outdated(&view.outdated, out, palette)?;
    if !view.duplicates.is_empty() {
        heading("Duplicate versions", view.duplicates.len(), out, palette)?;
        for d in &view.duplicates {
            duplicate(d, out)?;
        }
    }
    Ok(())
}

fn outdated_preview(findings: &[Finding], out: &mut dyn Write, palette: Palette) -> io::Result<()> {
    const LIMIT: usize = 3;
    writeln!(out, "\n{}", palette.bold("Latest releases"))?;
    for finding in findings.iter().take(LIMIT) {
        write!(out, "  {}", safe(&finding.package))?;
        if let Some(latest) = &finding.latest {
            write!(out, " — latest release {}", safe(latest))?;
        }
        match finding.files.first() {
            None => {}
            Some(file) if finding.files.len() == 1 => write!(out, " [{}]", safe(file))?,
            Some(file) => write!(
                out,
                " [{} and {}]",
                safe(file),
                crate::commands::plural(finding.files.len() - 1, "more file")
            )?,
        }
        writeln!(out)?;
        support_lines(finding, out)?;
    }
    if findings.len() > LIMIT {
        writeln!(
            out,
            "  … {}",
            crate::commands::plural(findings.len() - LIMIT, "more outdated version")
        )?;
    }
    Ok(())
}

fn outdated(findings: &[Finding], out: &mut dyn Write, palette: Palette) -> io::Result<()> {
    if findings.is_empty() {
        return Ok(());
    }
    heading("Outdated versions", findings.len(), out, palette)?;
    for finding in findings {
        finding_line(finding, out)?;
        support_lines(finding, out)?;
        if let Some(update) = &finding.routine_update {
            routine_update(update, out)?;
        }
    }
    Ok(())
}

const fn noun(count: u64, one: &'static str, many: &'static str) -> &'static str {
    if count == 1 { one } else { many }
}

fn vulnerability_section(
    notes: &mut FindingNotes<'_>,
    details: bool,
    out: &mut dyn Write,
    palette: Palette,
) -> io::Result<()> {
    let view = notes.view;
    let uncovered: Vec<_> = view
        .vulnerabilities
        .iter()
        .enumerate()
        .filter(|(index, finding)| !finding.ignored && !view.remediation.covers_finding(*index))
        .map(|(_, finding)| finding)
        .collect();
    if uncovered.is_empty() {
        return Ok(());
    }
    heading("Vulnerabilities", uncovered.len(), out, palette)?;
    vulnerability_rows(notes, uncovered, details, out)
}

fn vulnerability_rows(
    notes: &mut FindingNotes<'_>,
    findings: Vec<&Finding>,
    details: bool,
    out: &mut dyn Write,
) -> io::Result<()> {
    let mut candidates = BTreeMap::<_, usize>::new();
    let mut shown = BTreeSet::new();
    for finding in findings {
        if !details
            && notes
                .view
                .tentative_composer_finding(&finding.files, finding.malicious)
        {
            *candidates
                .entry((&finding.package, &finding.files))
                .or_default() += 1;
            continue;
        }
        vulnerability(finding, details, out)?;
        notes.write(&finding.package, "    ", out)?;
        for note in finding.support.iter().filter(|note| shown.insert(*note)) {
            remediation::line(note, "    ", out)?;
        }
    }
    for ((package, files), count) in candidates {
        writeln!(
            out,
            "  {}{} — {} for a candidate retained after Composer selection failed.",
            safe(package),
            paths(files),
            crate::commands::plural(count, "finding")
        )?;
    }
    Ok(())
}

fn support_lines(f: &Finding, out: &mut dyn Write) -> io::Result<()> {
    for note in &f.support {
        remediation::line(note, "    ", out)?;
    }
    Ok(())
}

fn vulnerability(f: &Finding, details: bool, out: &mut dyn Write) -> io::Result<()> {
    if details {
        return finding(f, out);
    }
    finding_line(f, out)?;
    fix_hints(
        &FixHints::new(
            Some(&f.version),
            &f.proposed_fixes,
            &f.verified_advisory_fixes,
        ),
        "    ",
        false,
        out,
    )
}

fn fix_hints(hints: &FixHints, indent: &str, details: bool, out: &mut dyn Write) -> io::Result<()> {
    if let Some(message) = &hints.conflict {
        remediation::line(message, indent, out)?;
    }
    if !hints.reported.is_empty() {
        let label = if details {
            "advisory-reported fix versions"
        } else {
            "Advisory-reported fix versions"
        };
        remediation::line(&format!("{label}: {}", hints.reported), indent, out)?;
    }
    if (details || hints.conflict.is_some()) && !hints.verified.is_empty() {
        let label = if details {
            "verified advisory fixes"
        } else {
            "Verified advisory fixes"
        };
        remediation::line(&format!("{label}: {}", hints.verified), indent, out)?;
    }
    Ok(())
}

fn routine_update(update: &RoutineUpdate, out: &mut dyn Write) -> io::Result<()> {
    match &update.advice {
        Advice::Known(KnownAdvice::Recommended {
            target_version,
            age,
            held_release,
        }) => {
            remediation::line(&format!("Consider {}", safe(target_version)), "    ", out)?;
            if matches!(age, ReleaseAge::PublicationTimeUnavailable) {
                remediation::line(
                    "The grace period could not be applied because the release date is unavailable.",
                    "    ",
                    out,
                )?;
            }
            if let Some(held) = held_release {
                routine_hold(held, out)?;
            }
        }
        Advice::Known(KnownAdvice::Held { held_release }) => routine_hold(held_release, out)?,
        Advice::Unrecognized(_) => {
            remediation::line(
                "This Scan version could not interpret the service's routine update advice. See JSON for details.",
                "    ",
                out,
            )?;
        }
    }
    file_list("Applies in", &update.paths, "    ", out)
}

fn routine_hold(held: &HeldRelease, out: &mut dyn Write) -> io::Result<()> {
    remediation::line(
        &format!(
            "{} is inside the release grace period until {}.",
            safe(&held.version),
            safe(&held.eligible_at),
        ),
        "    ",
        out,
    )
}
fn finding(f: &Finding, out: &mut dyn Write) -> io::Result<()> {
    finding_line(f, out)?;
    if let Some(title) = f.title.as_ref().filter(|s| !s.is_empty()) {
        writeln!(out, "    {}", safe(title))?;
    }
    if !f.aliases.is_empty() {
        writeln!(out, "    aliases: {}", list(&f.aliases))?;
    }
    fix_hints(
        &FixHints::new(
            Some(&f.version),
            &f.proposed_fixes,
            &f.verified_advisory_fixes,
        ),
        "    ",
        true,
        out,
    )
}

fn finding_line(f: &Finding, out: &mut dyn Write) -> io::Result<()> {
    write!(out, "  {}", safe(&f.package))?;
    if let Some(latest) = &f.latest {
        write!(out, " has latest release {}", safe(latest))?;
    }
    if let Some(id) = &f.advisory {
        write!(out, " — {}", safe(id))?;
    }
    if let Some(ignore) = &f.ignore {
        write!(out, " IGNORED — {}", safe(&ignore.reason))?;
    }
    if let Some(severity) = f.human_severity() {
        write!(out, " ({})", safe(&severity))?;
    }
    if let Some(change) = &f.change {
        let label = match change.as_str() {
            "major" | "minor" | "patch" => change.as_str(),
            "unknown" => "the service did not classify the version change",
            _ => "this Scan version does not recognize the reported version change classification",
        };
        write!(out, " ({label})")?;
    }
    if f.malicious {
        write!(out, " MALICIOUS")?;
    }
    writeln!(out, "{}", paths(&f.files))
}

fn shared_file(d: &Duplicate) -> Option<&str> {
    let file = d.versions.first()?.files.first()?.as_str();
    (d.versions.iter().all(|v| {
        v.files.len() == 1 && v.files.contains(file) && v.origins.iter().all(|o| o.file == file)
    }) && d.unattributed_requirements.iter().all(|u| u.file == file))
    .then_some(file)
}

fn duplicate(d: &Duplicate, out: &mut dyn Write) -> io::Result<()> {
    let shared = shared_file(d);
    write!(out, "  {}", safe(&d.package))?;
    if let Some(file) = shared {
        write!(out, " [{}]", safe(file))?;
    }
    writeln!(out)?;
    for v in &d.versions {
        duplicate_version(v, out, shared.is_none())?;
    }
    if !d.unattributed_requirements.is_empty() {
        writeln!(out, "    Declarations without a recorded dependency link")?;
    }
    for u in &d.unattributed_requirements {
        write!(
            out,
            "      {}",
            request(
                Some(&u.requester),
                u.requested_requirement.as_deref(),
                &u.requirement_status
            )
        )?;
        match u.target_status.as_str() {
            "untargeted" => (),
            "absent" => write!(out, "; dependency absent from recorded graph")?,
            value => write!(out, "; unrecognized link status: {}", safe(value))?,
        }
        if shared.is_none() {
            write!(out, " [{}]", safe(&u.file))?;
        }
        writeln!(out)?;
    }
    Ok(())
}

fn duplicate_version(
    v: &DuplicateVersion,
    out: &mut dyn Write,
    show_files: bool,
) -> io::Result<()> {
    let files = if show_files {
        paths(&v.files)
    } else {
        String::new()
    };
    writeln!(out, "    {}{files}", safe(&v.version))?;
    for o in &v.origins {
        write!(out, "      {}", origin_request(o))?;
        if v.files.len() != 1 || !v.files.contains(&o.file) {
            write!(out, " [{}]", safe(&o.file))?;
        }
        writeln!(out)?;
    }
    Ok(())
}

fn origin_request(origin: &Origin) -> String {
    if origin.status != "parent_release_compatible" {
        return request(
            origin.requester.as_deref(),
            origin.requested_requirement.as_deref(),
            &origin.status,
        );
    }
    let requester = safe(origin.requester.as_deref().unwrap_or("unknown requester"));
    origin.requested_requirement.as_deref().map_or_else(
        || format!("possible requester: {requester} — requirement unavailable"),
        |requirement| {
            format!(
                "possible requester: {requester} (requires {})",
                safe(requirement)
            )
        },
    )
}

fn request(requester: Option<&str>, requirement: Option<&str>, status: &str) -> String {
    let label = match status {
        "recorded" => "requirement missing",
        "parent_release_declared" => "published requirement unavailable",
        "requirement_not_recorded" | "not_recorded" => "requirement not recorded",
        "requirement_withheld" | "withheld" => "requirement withheld",
        "requirement_ambiguous" => "requirement ambiguous",
        "provider_requirement" => "requirement bound to a provider package",
        "parent_not_recorded" => "requesting dependency not recorded",
        value => value,
    };
    let Some(requirement) = requirement else {
        return requester.map_or_else(|| safe(label), |r| format!("{} — {}", safe(r), safe(label)));
    };
    let mut text = format!(
        "{} requests {}",
        safe(requester.unwrap_or("unknown requester")),
        safe(requirement)
    );
    if !matches!(status, "recorded" | "parent_release_declared") {
        text.push_str(" (");
        text.push_str(&safe(label));
        text.push(')');
    }
    text
}

pub(super) fn issue(i: &Issue, out: &mut dyn Write) -> io::Result<()> {
    if package_exclusion(i) {
        return writeln!(
            out,
            "  {} — {}{}",
            list(&i.packages),
            safe(&i.reason),
            paths(&i.files)
        );
    }
    let reason = if i.reason.is_empty() && i.status == "unknown" {
        ": the service supplied no explanation".into()
    } else if i.reason.is_empty() {
        String::new()
    } else {
        format!(": {}", safe(&i.reason))
    };
    let title = match (i.check.as_str(), i.status.as_str()) {
        ("vulnerabilities", "affected" | "non_affecting" | "unknown" | "incomplete") => {
            "Vulnerability coverage".into()
        }
        (check, "unknown") => format!("Could not verify {}", safe(check)),
        (check, "not_collected") => format!("{} not collected", safe(check)),
        (check, status) => format!("{} {}", safe(check), safe(status)),
    };
    writeln!(out, "  {title}{reason}{}", paths(&i.files))?;
    native::missing_requests(&i.missing_requests, out)?;
    if !i.required_files.is_empty() {
        file_list("required files", &i.required_files, "    ", out)?;
    }
    if let Some(count) = i.package_count {
        writeln!(out, "    {count} packages ({})", list(&i.registries))?;
    }
    if !i.human_packages().is_empty() {
        remediation::line(&list(i.human_packages()), "    ", out)?;
    }
    if !i.advisories.is_empty() {
        writeln!(out, "    advisories: {}", list(&i.advisories))?;
    }
    Ok(())
}

fn package_exclusion(issue: &Issue) -> bool {
    issue.check == "package checks" && issue.status == "excluded"
}
