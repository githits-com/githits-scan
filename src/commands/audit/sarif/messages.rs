//! Reader-facing alert text and notices that must not create active vulnerabilities.
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::{self, Write as _};
use std::rc::Rc;

use serde_json::{Value, json};

use super::super::{
    presentation::{self, Plan, ReasonDetail, context, list},
    render,
    view::{
        BundledMatch, Finding, View,
        remediation::{Record, State},
    },
};
use crate::{commands::safe, coverage::Attention, style::Palette};

pub(super) fn message(text: &str) -> Value {
    // Literal braces in SARIF messages must survive placeholder substitution.
    json!({"text":text.replace('{',"{{").replace('}',"}}")})
}

pub(super) fn notice(level: &str, text: &str) -> Value {
    json!({"level":level,"message":message(text)})
}

pub(super) fn component(label: &[u8], details: &[u8]) -> String {
    let label = String::from_utf8_lossy(label);
    let mut text = format!("Component usage {} matches advisory", label.trim());
    for line in String::from_utf8_lossy(details).lines().map(str::trim) {
        text.push(' ');
        text.push_str(line);
        if !line.ends_with(['.', '?', '!']) {
            text.push('.');
        }
    }
    text
}

pub(super) fn package(f: &Finding, id: &str) -> String {
    let kind = if f.malicious {
        "reported as malicious"
    } else {
        "affected"
    };
    let mut text = format!("{} is {kind} ({}).", safe(&f.package), safe(id));
    if let Some(severity) = f.human_severity() {
        let _ = write!(text, " {}.", safe(&presentation::capitalize(severity)));
    }
    if let Some(title) = &f.title {
        let _ = write!(text, " {}", safe(title.trim()));
        if !text.ends_with(['.', '?', '!']) {
            text.push('.');
        }
    }
    if !f.aliases.is_empty() {
        let _ = write!(text, " Aliases: {}.", list(&f.aliases));
    }
    let hints = presentation::FixHints::new(
        Some(&f.version),
        &f.proposed_fixes,
        &f.verified_advisory_fixes,
    );
    if let Some(conflict) = &hints.conflict {
        let _ = write!(text, " {conflict}");
    }
    if !hints.reported.is_empty() {
        let _ = write!(text, " Advisory-reported fix versions: {}.", hints.reported);
    }
    if !hints.verified.is_empty() {
        let _ = write!(
            text,
            " Versions checked against the package’s known advisories: {}.",
            hints.verified
        );
    }
    for note in &f.support {
        let _ = write!(text, " {note}.");
    }
    if !hints.verified.is_empty() || !hints.reported.is_empty() {
        text.push_str(" Verify project compatibility before upgrading.");
    }
    text
}

pub(super) fn bundled(group: &BundledMatch, id: &str) -> String {
    let g = &group.facts;
    let mut text = format!(
        "{} applies only if you install {} archive {} ({}) containing {} {}.",
        safe(id),
        safe(&g.coordinate.to_string()),
        safe(&g.artifact_path),
        safe(&g.platform),
        safe(&g.component),
        safe(&g.component_version)
    );
    let _ = write!(text, " Archive digest: {}.", safe(&g.artifact_digest));
    if !g.member_paths.is_empty() {
        let _ = write!(text, " Archive members: {}.", list(&g.member_paths));
    }
    if let Some(ids) = &g.component_observation_ids {
        let _ = write!(text, " Component usages: {}.", list(ids));
    }
    if group.attribution_unverified {
        text.push_str(" Scan could not verify the archive binding or advisory count.");
    }
    text
}

pub(super) struct Candidate<'a> {
    record: &'a Record,
    files: BTreeSet<&'a str>,
    text: String,
}

impl Candidate<'_> {
    fn applies_to(&self, file: &str) -> bool {
        self.files.is_empty() || self.files.contains(file)
    }

    fn has_alert(&self, f: &Finding) -> bool {
        !f.ignored
            && f.advisory.as_ref().is_some_and(|id| !id.trim().is_empty())
            && f.files
                .iter()
                .any(|path| super::valid_path(path) && self.applies_to(path))
    }
}

pub(super) type Guidance<'a> = BTreeMap<usize, Vec<Rc<Candidate<'a>>>>;

pub(super) fn package_alert(
    view: &View,
    id: &str,
    file: &str,
    indices: &[usize],
    guidance: &Guidance<'_>,
) -> (&'static str, String) {
    let mut rows = BTreeSet::new();
    let mut error = false;
    for index in indices {
        let f = &view.vulnerabilities[*index];
        let tentative = !f.malicious && view.failed_composer_selection(file);
        let candidates = guidance.get(index).map_or(&[][..], Vec::as_slice);
        rows.insert(for_file(&package(f, id), file, candidates, tentative));
        error |= f.malicious || super::score(f).is_some_and(|s| s >= 7.0);
    }
    let level = if error { "error" } else { "warning" };
    (level, rows.into_iter().collect::<Vec<_>>().join("\n"))
}

fn for_file(text: &str, file: &str, candidates: &[Rc<Candidate<'_>>], tentative: bool) -> String {
    let mut result = String::new();
    if tentative {
        result.push_str("Composer retained this candidate after selection failed. ");
    }
    result.push_str(text);
    let applicable = candidates.iter().filter(|c| c.applies_to(file));
    for choice in presentation::remediation::go_choices(applicable.clone().map(|c| c.record)) {
        let _ = write!(result, " {choice}");
    }
    for candidate in applicable {
        result.push_str(&candidate.text);
    }
    result
}

// Joint guidance can cover several findings. Retain one explanation per record.
pub(super) fn guidance<'a>(view: &'a View, notes: &mut Vec<Value>) -> Guidance<'a> {
    let mut guidance = BTreeMap::<_, Vec<_>>::new();
    let State::Present(data) = &view.remediation else {
        return guidance;
    };
    for r in &data.recommendations {
        let plan = Plan::new(
            r,
            &data.status,
            &context::Context::record(r),
            ReasonDetail::Evidence,
        );
        let (summary, _) = plan.compact(r, &data.limits.reasons);
        if r.addressed_indices.is_empty() {
            notes.push(notice(
                "note",
                &format!("{} — {summary}", safe(r.guidance_subject())),
            ));
            continue;
        }
        let candidate = Rc::new(Candidate {
            record: r,
            files: r
                .changes
                .iter()
                .flat_map(|c| &c.data.paths)
                .map(String::as_str)
                .collect(),
            text: format!(" Candidate for {} — {summary}", safe(r.guidance_subject())),
        });
        // Change paths can refer to an editable manifest distinct from the
        // evidence file. Keep the plan even when no active alert can carry it.
        if !r
            .addressed_indices
            .iter()
            .any(|&i| candidate.has_alert(&view.vulnerabilities[i]))
        {
            notes.push(notice("note", candidate.text.trim()));
            continue;
        }
        for &key in &r.addressed_indices {
            guidance.entry(key).or_default().push(Rc::clone(&candidate));
        }
    }
    guidance
}

pub(super) fn coverage(view: &View) -> io::Result<Vec<Value>> {
    let mut notes: Vec<_> = render::support::notices(view, false)
        .iter()
        .map(|text| notice("note", text))
        .collect();
    notes.extend(
        render::remediation::fix_explanations::sarif_notes(view).map(|text| notice("note", &text)),
    );
    for finding in &view.outdated {
        for warning in &finding.update_warnings {
            notes.push(notice(
                "note",
                &format!("{} — {warning}", safe(&finding.package)),
            ));
        }
    }
    let mut buffer = Vec::new();
    render::lifecycle::warnings(view, false, &mut buffer, Palette::PLAIN)?;
    if !buffer.is_empty() {
        notes.push(notice("warning", String::from_utf8_lossy(&buffer).trim()));
        buffer.clear();
    }
    render::native::mismatches(view, &mut buffer, Palette::PLAIN)?;
    if !buffer.is_empty() {
        notes.push(notice("warning", String::from_utf8_lossy(&buffer).trim()));
        buffer.clear();
    }
    let visible = view.issues.iter().filter(|issue| issue.has_human_issue());
    let mut required = false;
    for issue in visible
        .clone()
        .filter(|i| i.attention == Attention::Actionable)
    {
        render::issue(issue, &mut buffer)?;
        notes.push(notice("warning", String::from_utf8_lossy(&buffer).trim()));
        buffer.clear();
        required |= !issue.required_files.is_empty();
    }
    if required {
        notes.push(notice("warning", render::REQUIRED_FILES_ACTION));
    }
    render::coverage_notes(visible.map(|i| (i, i.human_packages())), true, &mut buffer)?;
    if !buffer.is_empty() {
        notes.push(notice("note", String::from_utf8_lossy(&buffer).trim()));
        buffer.clear();
    }
    for platform in &view.composer_platform {
        render::composer_platform::limits(platform, &mut buffer)?;
        if !buffer.is_empty() {
            notes.push(notice(
                "note",
                &format!(
                    "{}: {}",
                    safe(&platform.path),
                    String::from_utf8_lossy(&buffer).trim()
                ),
            ));
            buffer.clear();
        }
    }
    if let Some(bundle) = &view.bundled
        && bundle.coverage_incomplete
    {
        render::bundled::coverage(bundle, false, true, &mut buffer, Palette::PLAIN)?;
    }
    render::composer_advisory::write(view, &mut buffer)?;
    render::composer_platform::write(&view.composer_platform, false, &mut buffer)?;
    if !buffer.is_empty() {
        notes.push(notice("warning", String::from_utf8_lossy(&buffer).trim()));
    }
    if let State::Present(data) = &view.remediation {
        buffer.clear();
        for choice in presentation::remediation::go_choices(data.recommendations.iter()) {
            notes.push(notice("note", &choice));
        }
        let (sections, _) = presentation::compact_sections(data, &BTreeSet::new());
        for section in sections {
            render::remediation::decision(section, &mut buffer)?;
            notes.push(notice("note", String::from_utf8_lossy(&buffer).trim()));
            buffer.clear();
        }
        for limit in presentation::remediation::limits(data) {
            notes.push(notice("note", &limit));
        }
    }
    for note in &view.limitations {
        notes.push(notice("note", &safe(note)));
    }
    for note in presentation::messages(view) {
        notes.push(notice("note", &note));
    }
    Ok(notes)
}

pub(super) fn inventory(
    view: &View,
    skipped: &[crate::audit::inventory::Skipped],
    notes: &mut Vec<Value>,
) -> io::Result<()> {
    let mut buffer = Vec::new();
    render::components::write_skipped(skipped, true, &mut buffer)?;
    if !buffer.is_empty() {
        let level = if skipped.iter().any(|entry| entry.reason.actionable()) {
            "warning"
        } else {
            "note"
        };
        notes.push(notice(level, String::from_utf8_lossy(&buffer).trim()));
    }
    for row in view.components.iter().flat_map(|data| &data.rows) {
        if row.findings.is_empty() && row.incomplete_checks.is_empty() {
            continue;
        }
        buffer.clear();
        render::components::write_usage(row, true, true, &mut buffer)?;
        let actionable = row.findings.iter().any(|finding| !finding.ignored)
            || row
                .incomplete_checks
                .iter()
                .any(|gap| gap.actionable == Attention::Actionable);
        notes.push(notice(
            if actionable { "warning" } else { "note" },
            String::from_utf8_lossy(&buffer).trim(),
        ));
    }
    for group in view.bundled.iter().flat_map(|bundle| &bundle.groups) {
        buffer.clear();
        writeln!(
            buffer,
            "This advisory match applies only if you install the identified archive."
        )?;
        render::bundled::match_line(group, true, true, &mut buffer)?;
        let level = if group.attribution_unverified || group.unignored != 0 {
            "warning"
        } else {
            "note"
        };
        notes.push(notice(level, String::from_utf8_lossy(&buffer).trim()));
    }
    Ok(())
}
