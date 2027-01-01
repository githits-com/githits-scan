//! Reader-facing groups of service-authored fix explanations.
use std::fmt::Write as _;
use std::io::{self, Write};
use std::{cmp::Reverse, collections::BTreeSet};

use serde_json::Value;

use super::super::{View, list, safe};
use crate::api::audit::report::FixExplanation;
use crate::api::audit::wire::Coordinate;
use crate::catalog::{Owner, Role, classify, sibling_path};
use crate::commands::audit::presentation::{
    RETRY_CHECK, Requirement, requirement_key, unchecked_candidate_dependencies,
};
use crate::commands::audit::view::remediation::{Record, Remediation};
use crate::commands::audit::view::{Finding, INVALID_FIX_EXPLANATIONS};
use crate::commands::plural;
use crate::style::Palette;

const PREVIEW_GROUPS: usize = 8;
const PREVIEW_PACKAGES: usize = 4;
const RETRY_ACTION: &str = "Run the audit again to retry the check.";

pub(super) struct Group<'a> {
    row: &'a FixExplanation,
    findings: Vec<&'a Finding>,
}

impl Group<'_> {
    fn candidate_version(&self) -> Option<&str> {
        self.row.facts.get("candidate")?.get("version")?.as_str()
    }

    fn candidate(&self) -> Option<Coordinate> {
        serde_json::from_value(self.row.facts.get("candidate")?.clone()).ok()
    }

    pub(super) fn unfinished_checks(&self, data: &Remediation) -> Option<String> {
        let candidate = self.candidate()?;
        let source = self.row.facts.get("path").and_then(Value::as_str);
        unchecked_candidate_dependencies(data, &self.row.finding_refs, &candidate, |path| {
            source.is_none_or(|source| same_requirement_source(path, source))
                && self
                    .findings
                    .iter()
                    .any(|finding| finding.files.contains(path))
        })
    }

    fn action(&self) -> Option<&str> {
        let step = self.row.next_step.as_deref()?;
        (!step.trim().is_empty()).then_some(step)
    }

    pub(super) fn retry_action(&self) -> Option<&'static str> {
        matches!(self.action(), Some(RETRY_ACTION | RETRY_CHECK)).then_some(RETRY_CHECK)
    }
}

impl<'a> Group<'a> {
    pub(super) fn subject(&self) -> Option<&'a str> {
        let packages: BTreeSet<_> = self.packages().collect();
        if packages.len() > PREVIEW_PACKAGES {
            return None;
        }
        self.named_subject().or_else(|| packages.first().copied())
    }

    pub(super) fn packages(&self) -> impl Iterator<Item = &'a str> + '_ {
        self.findings.iter().map(|finding| finding.package.as_str())
    }

    pub(super) fn candidate_subject(&self, records: &[&'a Record]) -> Option<&'a str> {
        self.subject()?;
        let candidate = self.candidate()?;
        let mut subjects = records
            .iter()
            .filter(|record| {
                self.applies_to(record.guidance_subject())
                    && self
                        .row
                        .finding_refs
                        .iter()
                        .any(|i| record.finding_indices.contains(i))
                    && self.requirement(record).is_some()
                    && record
                        .changes
                        .iter()
                        .any(|change| change.data.matches_target(&candidate))
            })
            .map(|record| record.guidance_subject());
        subjects
            .next()
            .filter(|first| subjects.all(|other| other == *first))
    }

    fn named_subject(&self) -> Option<&'a str> {
        let package = self.row.facts.get("package")?;
        let registry = package.get("registry")?.as_str()?;
        let name = package.get("name")?.as_str()?;
        let package_name = format!("{registry}:{name}");
        let mut matches = self
            .findings
            .iter()
            .filter(|finding| finding.package_name == package_name)
            .map(|finding| finding.package.as_str());
        matches
            .next()
            .filter(|first| matches.all(|other| other == *first))
    }

    /// Compare a displayed requirement to native check evidence without changing the message.
    pub(super) fn requirement(&self, record: &Record) -> Option<Requirement> {
        let facts = &self.row.facts;
        let package = facts.get("package")?.get("name")?.as_str()?;
        let range = facts.get("requirement")?.as_str()?;
        let path = facts.get("path")?.as_str()?;
        if !record.changes.iter().any(|c| {
            let change = &c.data;
            change.name == package
                && facts
                    .get("package")
                    .and_then(|p| p.get("registry"))
                    .and_then(serde_json::Value::as_str)
                    .is_none_or(|registry| change.registry == registry)
                && change
                    .paths
                    .iter()
                    .any(|source| same_requirement_source(source, path))
                && self.matches_checked_version(&change.target_version)
        }) {
            return None;
        }
        let (owner, version) = match self.row.reason.as_str() {
            "project_requirement_blocks_fix" => ("", ""),
            "dependency_requirement_blocks_fix" => {
                let blocker = facts.get("blocker")?;
                (
                    blocker.get("name")?.as_str()?,
                    blocker.get("version")?.as_str()?,
                )
            }
            _ => return None,
        };
        Some(requirement_key(owner, version, package, range, path))
    }

    fn matches_checked_version(&self, version: &str) -> bool {
        if let Some(target) = self.candidate_version() {
            return version == target;
        }
        let facts = &self.row.facts;
        let highest = facts.get("fixes").and_then(|fixes| fixes.get("highest"));
        if let Some(highest) = highest.and_then(Value::as_str) {
            return version == highest;
        }
        // Some checked-attempt explanations retain their exact target only in the message.
        self.row
            .message
            .contains(&format!("which excludes the checked version, {version}."))
    }

    pub(super) fn applies_to(&self, subject: &str) -> bool {
        self.findings
            .iter()
            .any(|finding| finding.package == subject)
    }
}

fn same_requirement_source(lockfile: &str, source: &str) -> bool {
    lockfile == source
        || matches!(classify(std::path::Path::new(lockfile)).map(|file| file.role), Some(Role::Lockfile(Owner::Named(manifest))) if sibling_path(lockfile, manifest) == source)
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
        rank(&mut groups)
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

fn rank(groups: &mut [Group<'_>]) -> usize {
    groups.sort_by_key(|group| (group.action().is_none(), Reverse(group.findings.len())));
    let actions = groups
        .iter()
        .take_while(|group| group.action().is_some())
        .count();
    groups.len().min(PREVIEW_GROUPS.max(actions))
}

pub(super) struct Preview<'a> {
    pub groups: Vec<Group<'a>>,
    omitted: usize,
    data: &'a Remediation,
}

impl<'a> Preview<'a> {
    pub(super) fn new(
        view: &'a View,
        data: &'a Remediation,
        needs_reason: impl Fn(&str) -> bool,
    ) -> Self {
        let mut groups: Vec<_> = groups(view, false).collect();
        let shown = rank(&mut groups);
        let mut explained = BTreeSet::new();
        let mut index = 0;
        let total = groups.len();
        groups.retain(|group| {
            let include = index < shown
                || group
                    .packages()
                    .any(|package| needs_reason(package) && !explained.contains(package));
            index += 1;
            explained.extend(group.packages().filter(|_| include));
            include
        });
        let omitted = total - groups.len();
        Self {
            groups,
            omitted,
            data,
        }
    }

    pub(super) fn mentions_uv_upload(&self) -> bool {
        self.groups.iter().any(|row| {
            row.action()
                == Some("Upload pyproject.toml together with uv.lock and run the audit again.")
        })
    }

    pub(super) fn write(&self, out: &mut dyn Write, palette: Palette) -> io::Result<()> {
        let shared = self.groups.iter().filter(|group| group.subject().is_none());
        let preface = self.action_note();
        if shared.clone().next().is_some() {
            writeln!(out, "\n{}", palette.bold("Why fixes could not be verified"))?;
        }
        if let Some(note) = preface {
            super::line(
                &format!("Applies to every action below: {}", safe(note)),
                "",
                out,
            )?;
        }
        for group in shared {
            super::line(
                &format!(
                    "{} on {}",
                    plural(group.findings.len(), "finding"),
                    packages(group, PREVIEW_PACKAGES)
                ),
                "  ",
                out,
            )?;
            self.write_message(group, out)?;
        }
        Ok(())
    }

    pub(super) fn write_group(&self, group: &Group<'_>, out: &mut dyn Write) -> io::Result<()> {
        let anchor = group.subject();
        if group
            .findings
            .iter()
            .any(|f| Some(f.package.as_str()) != anchor)
        {
            super::line(
                &format!("Applies to {}.", packages(group, PREVIEW_PACKAGES)),
                "    ",
                out,
            )?;
        }
        self.write_message(group, out)
    }

    fn action_note(&self) -> Option<&str> {
        const STEPS: &str = "Update the lockfile and audit again. Existing npm peer conflicts can stop this update.";
        let last = action_note(&self.groups)?;
        let mut steps = self.groups.iter().filter_map(Group::action);
        Some(if steps.all(|step| step.ends_with(STEPS)) {
            STEPS
        } else {
            last
        })
    }

    fn write_message(&self, group: &Group<'_>, out: &mut dyn Write) -> io::Result<()> {
        let message = self.message(group);
        let Some(step) = group.action() else {
            return super::line(&message, "    ", out);
        };
        let step = self
            .action_note()
            .and_then(|note| step.strip_suffix(note))
            .map_or(step, str::trim_end);
        let version = group
            .candidate_version()
            .filter(|_| group.retry_action().is_none());
        let label = version.map_or_else(|| "action".into(), |v| format!("To try {}", safe(v)));
        let action = format!("{label}: {}", safe(step));
        let mut lines = [message, action];
        if version.is_some() {
            lines.swap(0, 1);
        }
        super::lines(&lines, "    ", out)
    }

    fn message(&self, group: &Group<'_>) -> String {
        let original = group.row.message.as_str();
        if group.row.reason == "upgrade_unconfirmed"
            && original == "GitHits recorded no decisive check for this finding."
        {
            return self.introduction_message(group);
        }
        safe(original)
    }

    fn introduction_message(&self, group: &Group<'_>) -> String {
        let missing: BTreeSet<_> = self
            .data
            .recommendations
            .iter()
            .filter(|r| {
                r.limitations
                    .iter()
                    .any(|reason| reason == "introduction_not_recorded")
            })
            .flat_map(|r| {
                group
                    .row
                    .finding_refs
                    .iter()
                    .filter(|i| r.finding_indices.contains(i))
            })
            .collect();
        if missing.is_empty() {
            return safe(&group.row.message);
        }
        let count = plural(missing.len(), "finding");
        let mut message = format!(
            "For {count} in this group, the report does not say how the affected packages were introduced."
        );
        let files: BTreeSet<_> = group.findings.iter().flat_map(|f| &f.files).collect();
        if files.len() == 1
            && let Some(file) = files.first()
            && let Some(Role::Lockfile(Owner::Named(manifest))) =
                classify(std::path::Path::new(file)).map(|c| c.role)
        {
            let _ = write!(
                message,
                " If you only supplied {}, include {} in the audit.",
                safe(file),
                safe(&sibling_path(file, manifest))
            );
        }
        message
    }

    pub(super) fn omitted(&self, out: &mut dyn Write) -> io::Result<()> {
        if self.omitted == 0 {
            return Ok(());
        }
        let count = plural(self.omitted, "more explanation");
        writeln!(out, "  Use --details to see {count}.")
    }
}
