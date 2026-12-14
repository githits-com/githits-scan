//! An observation path names content in the upstream project. The authored
//! component manifest is the repository evidence for the declared usage.
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::Path;

use super::super::{
    render::components as render,
    view::{
        BundledMatch, View,
        components::{Components, Finding, Row},
    },
};
use super::{Alert, Run, Source, notice};
use crate::{catalog, coverage::Attention};

pub(super) fn manifest(view: &View) -> Option<&str> {
    let mut paths = view
        .manifests
        .iter()
        .filter(|p| catalog::is_component_manifest(Path::new(p)));
    let path = paths.next()?;
    paths.next().is_none().then_some(path)
}

pub(super) fn bound(group: &BundledMatch, view: &View) -> bool {
    let (Some(ids), Some(data)) = (&group.facts.component_observation_ids, &view.components) else {
        return false;
    };
    !ids.is_empty()
        && ids
            .iter()
            .all(|id| data.rows.iter().filter(|r| r.observation.id == *id).count() == 1)
}

pub(super) fn write(run: &mut Run<'_>, data: &Components, file: Option<&str>) -> io::Result<()> {
    let mut usages = BTreeMap::<_, Vec<_>>::new();
    for row in &data.rows {
        usages
            .entry(row.observation.id.as_str())
            .or_default()
            .push(row);
    }
    for (id, rows) in usages {
        usage(run, id, &rows, file)?;
    }
    Ok(())
}

fn usage(run: &mut Run<'_>, usage: &str, rows: &[&Row], file: Option<&str>) -> io::Result<()> {
    let mut groups = BTreeMap::<_, Vec<_>>::new();
    let mut contexts = Vec::new();
    for (i, row) in rows.iter().enumerate() {
        contexts.push(context(run, row)?);
        for finding in &row.findings {
            let facts = &finding.facts;
            groups
                .entry((facts.advisory_id.as_str(), facts.scope.as_str()))
                .or_default()
                .push((i, finding));
        }
    }
    for (key, group) in groups {
        component_result(run, usage, file, key, &group, &contexts)?;
    }
    Ok(())
}

fn component_result(
    run: &mut Run<'_>,
    usage: &str,
    file: Option<&str>,
    (id, scope): (&str, &str),
    group: &[(usize, &Finding)],
    contexts: &[Context<'_>],
) -> io::Result<()> {
    let mut messages = BTreeSet::new();
    let mut max_severity = None;
    for &(i, finding) in group {
        let (label, gaps) = &contexts[i];
        let mut text = Vec::new();
        render::write_finding(finding, true, &mut text)?;
        for key in [None, Some(id)] {
            text.extend(gaps.get(&key).into_iter().flatten());
        }
        let mut message = super::messages::component(label, &text);
        if finding.ignored {
            run.notes.push(notice("note", &message));
            continue;
        }
        if !finding.facts.verified_remedies.is_empty()
            || finding
                .facts
                .fixed_in_versions
                .as_ref()
                .is_some_and(|versions| !versions.is_empty())
        {
            message.push_str(" Verify project compatibility before upgrading.");
        }
        max_severity = max_severity
            .into_iter()
            .chain(
                finding
                    .facts
                    .severity_score
                    .filter(|s| *s > 0.0 && *s <= 10.0),
            )
            .max_by(f64::total_cmp);
        messages.insert(message);
    }
    if messages.is_empty() {
        return Ok(());
    }
    let text = messages.into_iter().collect::<Vec<_>>().join("\n");
    let Some(file) = file else {
        run.notes.push(notice(
            "warning",
            &format!("No unique component manifest was recorded. {text}"),
        ));
        return Ok(());
    };
    let alert = Alert {
        id,
        package: usage,
        source: Source::Component { usage, scope },
        score: max_severity,
        level: if max_severity.is_some_and(|s| s >= 7.0) {
            "error"
        } else {
            "warning"
        },
    };
    run.result(&alert, file, &text)
}

type Context<'a> = (Vec<u8>, BTreeMap<Option<&'a str>, Vec<u8>>);

fn context<'a>(run: &mut Run<'_>, row: &'a Row) -> io::Result<Context<'a>> {
    let mut label = Vec::new();
    render::usage_label(row, false, &mut label)?;
    let mut gaps = BTreeMap::<_, Vec<u8>>::new();
    for gap in &row.incomplete_checks {
        let mut detail = Vec::new();
        render::write_gap(gap, &mut detail)?;
        let level = if gap.actionable == Attention::Actionable {
            "warning"
        } else {
            "note"
        };
        let id = gap.facts.advisory_id.as_deref();
        let advisory = id.map_or_else(String::new, |id| format!("{}: ", crate::commands::safe(id)));
        let text = format!(
            "{}{advisory}{}",
            String::from_utf8_lossy(&label),
            String::from_utf8_lossy(&detail)
        );
        run.notes.push(notice(level, text.trim()));
        gaps.entry(id).or_default().extend(detail);
    }
    Ok((label, gaps))
}
