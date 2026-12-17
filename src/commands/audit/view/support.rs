//! Project support from the same immutable report as each finding and action.
//! Dates describe service decisions at audit time, never the replay machine's clock.
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use super::{View, remediation::State};
use crate::api::audit::{
    report::Data,
    routine::{Advice, KnownAdvice},
    support::{Subject, SupportLine},
    wire::Coordinate,
};
use crate::commands::safe;

type Package<'a> = (&'a str, &'a str, &'a str);

#[derive(Default)]
struct Index<'a> {
    selected: BTreeMap<Package<'a>, (&'a SupportLine, BTreeSet<&'a str>)>,
    usages: BTreeMap<&'a str, &'a SupportLine>,
    targets: BTreeMap<(&'a Subject, &'a str), &'a SupportLine>,
    packages: BTreeMap<(&'a str, &'a str), &'a Subject>,
}

impl<'a> Index<'a> {
    fn new(lines: &'a [SupportLine]) -> Self {
        let mut index = Self::default();
        for line in lines {
            index.insert(line);
        }
        index
    }

    fn insert(&mut self, line: &'a SupportLine) {
        for release in &line.selected {
            self.usages
                .extend(release.component_ids.iter().map(|id| (id.as_str(), line)));
        }
        for target in &line.targets {
            self.targets.insert((&line.subject, target), line);
        }
        let Subject::Package { registry, name } = &line.subject else {
            return;
        };
        self.packages.insert((registry, name), &line.subject);
        for release in &line.selected {
            self.selected.insert(
                (registry, name, &release.version),
                (line, release.paths.iter().map(String::as_str).collect()),
            );
        }
    }

    fn selected(&self, c: &Coordinate, paths: &[String]) -> Option<&SupportLine> {
        let (line, selected) =
            self.selected
                .get(&(c.registry.as_str(), c.name.as_str(), c.version.as_str()))?;
        (!paths.is_empty() && paths.iter().all(|p| selected.contains(p.as_str()))).then_some(*line)
    }

    fn target(&self, registry: &str, name: &str, version: &str) -> Option<&SupportLine> {
        let subject = self.packages.get(&(registry, name))?;
        self.targets.get(&(subject, version)).copied()
    }

    fn finding(&self, c: &Coordinate, paths: &[String], fixes: &[String]) -> Vec<String> {
        let selected = self.selected(c, paths).or_else(|| {
            fixes
                .contains(&c.version)
                .then(|| self.target(&c.registry, &c.name, &c.version))
                .flatten()
        });
        let mut notes = Vec::new();
        if let Some(line) = selected.filter(|l| material(l)) {
            notes.push(format!(
                "{} — {}",
                safe(&c.to_string()),
                selected_status(line)
            ));
        }
        notes.extend(
            fixes
                .iter()
                .filter(|fix| *fix != &c.version)
                .filter_map(|fix| self.fix(&c.registry, &c.name, fix)),
        );
        notes
    }

    fn fix(&self, registry: &str, name: &str, version: &str) -> Option<String> {
        let line = self
            .target(registry, name, version)
            .filter(|l| material(l))?;
        Some(format!(
            "Fix {}:{}@{} — {}",
            safe(registry),
            safe(name),
            safe(version),
            status(line)
        ))
    }

    fn change(&self, change: &crate::api::audit::remediation::Change) -> Vec<String> {
        let mut notes = Vec::new();
        if let Some(line) = self.target(&change.registry, &change.name, &change.target_version) {
            notes.extend(target_status(line));
        } else if self
            .packages
            .contains_key(&(change.registry.as_str(), change.name.as_str()))
        {
            notes.push("no security support assessment for the target".to_owned());
        }
        let mut added = BTreeSet::new();
        for (c, line) in change
            .added_dependencies
            .iter()
            .flatten()
            .flat_map(|branch| &branch.coordinates)
            .map(|x| &x.coordinate)
            .filter_map(|c| {
                self.target(&c.registry, &c.name, &c.version)
                    .filter(|l| material(l))
                    .map(|line| (c, line))
            })
        {
            added.insert(format!("adds {} — {}", safe(&c.to_string()), status(line)));
        }
        notes.extend(added);
        notes
    }
}

pub(super) fn attach(view: &mut View, data: &Data) {
    let Some(lines) = data
        .lifecycle
        .as_ref()
        .and_then(|l| l.upstream_support.as_deref())
    else {
        return;
    };
    let index = Index::new(lines);
    for (out, f) in view
        .vulnerabilities
        .iter_mut()
        .zip(&data.findings.vulnerabilities)
    {
        out.support = index.finding(&f.coordinate, &f.paths, &f.verified_remedies);
    }
    for (out, f) in view.outdated.iter_mut().zip(&data.findings.outdated) {
        let c = &f.coordinate;
        if let Some(selected) = index.selected(c, &f.paths).filter(|l| material(l)) {
            out.support.push(format!(
                "Installed {} — {}",
                safe(&c.version),
                selected_status(selected)
            ));
        }
        if let Some(line) = index.target(&c.registry, &c.name, &f.latest_version) {
            update_note(
                out,
                line,
                format!("Latest {} — {}", safe(&f.latest_version), status(line)),
            );
        }
        if let Some(update) = &f.routine_update
            && let Advice::Known(KnownAdvice::Recommended { target_version, .. }) = &update.advice
            && target_version != &f.latest_version
            && let Some(line) = index.target(&c.registry, &c.name, target_version)
        {
            update_note(
                out,
                line,
                format!(
                    "Routine update {} in {} — {}",
                    safe(target_version),
                    super::super::presentation::list(&update.paths),
                    status(line)
                ),
            );
        }
    }
    for row in view.components.iter_mut().flat_map(|c| &mut c.rows) {
        attach_usage(row, &index);
    }
    let (State::Present(remediation), Some(raw)) = (&mut view.remediation, &data.remediation)
    else {
        return;
    };
    for (r, wire) in remediation.recommendations.iter().zip(&raw.recommendations) {
        let notes = wire
            .finding_refs
            .iter()
            .chain(&wire.addressed_finding_refs)
            .chain(&wire.remaining_finding_refs)
            .filter_map(|&i| view.vulnerabilities.get(i))
            .flat_map(|f| &f.support);
        remediation
            .support_by_subject
            .entry(r.guidance_subject().to_owned())
            .or_default()
            .extend(notes.cloned());
    }
    attach_changes(remediation, &index);
}

fn selected_status(line: &SupportLine) -> String {
    if line.status == "end_of_life" && !line.stale {
        return "no longer receives security fixes".into();
    }
    status(line)
}

pub(in crate::commands::audit) fn status(line: &SupportLine) -> String {
    let date = line.ends_on.as_deref().map(safe);
    let mut text = match (line.status.as_str(), date) {
        ("end_of_life", Some(date)) => format!("security fixes ended {date}"),
        ("end_of_life", None) => "security fixes have ended".into(),
        ("supported", _) if line.stale => "current security support is unconfirmed".into(),
        ("conflicting", _) => "sources disagree about security support".into(),
        ("unknown", _)
            if line.stale
                && line
                    .status_evidence
                    .iter()
                    .flatten()
                    .any(|e| e.status == "supported") =>
        {
            "current security support is unconfirmed".into()
        }
        ("unknown", _) if line.gaps.is_empty() => {
            "the service did not explain why security support could not be determined".into()
        }
        ("supported" | "unknown", _) => String::new(),
        _ => "the service returned an unfamiliar security support assessment".into(),
    };
    let reasons: BTreeSet<_> = line
        .gaps
        .iter()
        .filter(|g| {
            g.reason != "security_date_unknown" || text.is_empty() && line.status == "unknown"
        })
        .map(|g| missing(&g.reason))
        .collect();
    for reason in reasons {
        if text.is_empty() {
            text.push_str(reason);
        } else {
            let _ = write!(text, " ({reason})");
        }
    }
    if line.stale {
        text.push_str(" (schedule out of date)");
    }
    text
}

fn missing(reason: &str) -> &'static str {
    match reason {
        "lookup_failed" => "the security schedule could not be read",
        "schedule_unavailable" => "the security schedule is unavailable",
        "line_absent" => "the schedule does not list this release line",
        "security_date_unknown" => "the schedule gives no security end date",
        _ => "the service gave an unfamiliar reason for missing security support",
    }
}

fn target_status(line: &SupportLine) -> Option<String> {
    if !material(line) {
        return None;
    }
    if line.status == "end_of_life" && !line.stale && !has_schedule_gap(line) {
        return Some(line.ends_on.as_deref().map_or_else(
            || "target is unsupported".into(),
            |date| format!("unsupported since {}", safe(date)),
        ));
    }
    let label = if line.status == "end_of_life" {
        "target is unsupported"
    } else {
        "target"
    };
    Some(format!("{label} — {}", status(line)))
}

fn component_target_label(version: Option<&str>, target: &str) -> &'static str {
    if version == Some(target) {
        "Observed version"
    } else {
        "Fix"
    }
}

fn attach_usage(row: &mut super::components::Row, index: &Index<'_>) {
    let selected = index.usages.get(row.observation.id.as_str());
    row.support = selected
        .filter(|line| material(line))
        .map(|line| selected_status(line));
    let package = crate::audit::supplier_package(&row.observation);
    let subject = selected.map(|line| &line.subject).or_else(|| {
        let key = package.split_once(':')?;
        index.packages.get(&key).copied()
    });
    let Some(subject) = subject else {
        return;
    };
    for finding in &mut row.findings {
        finding
            .support
            .extend(finding.facts.verified_remedies.iter().filter_map(|fix| {
                let target = index
                    .targets
                    .get(&(subject, fix.as_str()))
                    .filter(|l| material(l))?;
                let label = component_target_label(row.observation.version.as_deref(), fix);
                Some(format!("{label} {} — {}", safe(fix), status(target)))
            }));
    }
}

// An undated decision is still a decision. A missing date alone warrants
// no warning when the service confirms current support.
pub(in crate::commands::audit) fn material(line: &SupportLine) -> bool {
    line.status != "supported" || line.stale || has_schedule_gap(line)
}

fn has_schedule_gap(line: &SupportLine) -> bool {
    line.gaps
        .iter()
        .any(|g| g.reason != "security_date_unknown")
}

fn update_note(out: &mut super::Finding, line: &SupportLine, note: String) {
    if material(line) {
        out.update_warnings.push(note.clone());
        out.support.push(note);
    }
}

// A subject is rendered once for all its alternatives. Remove inline fix
// warnings only after every alternative has contributed its finding notes.
fn attach_changes(data: &mut super::remediation::Remediation, index: &Index<'_>) {
    for record in &mut data.recommendations {
        let notes = data
            .support_by_subject
            .entry(record.guidance_subject().to_owned())
            .or_default();
        for change in &mut record.changes {
            let target = &change.data;
            change.support = index.change(target);
        }
        for note in record.changes.iter().filter_map(|change| {
            let t = &change.data;
            index.fix(&t.registry, &t.name, &t.target_version)
        }) {
            notes.remove(&note);
        }
    }
}
