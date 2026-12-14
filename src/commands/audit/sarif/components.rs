//! An observation path names content in the upstream project. The authored
//! component manifest is the repository evidence for the declared usage.
use std::collections::BTreeMap;
use std::io;
use std::path::Path;

use super::super::{
    render::components as render,
    view::{
        BundledMatch, View,
        components::{Components, Row},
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
    for row in &data.rows {
        usage(run, row, file)?;
    }
    Ok(())
}

fn usage(run: &mut Run<'_>, row: &Row, file: Option<&str>) -> io::Result<()> {
    let mut label = Vec::new();
    render::usage_label(row, &mut label)?;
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
    for finding in &row.findings {
        let facts = &finding.facts;
        let mut text = label.clone();
        render::write_finding(finding, true, &mut text)?;
        for key in [None, Some(facts.advisory_id.as_str())] {
            text.extend(gaps.get(&key).into_iter().flatten());
        }
        let message = String::from_utf8_lossy(&text);
        if finding.ignored {
            run.notes.push(notice("note", message.trim()));
            continue;
        }
        let Some(file) = file else {
            run.notes.push(notice(
                "warning",
                &format!(
                    "No unique component manifest was recorded. {}",
                    message.trim()
                ),
            ));
            continue;
        };
        let score = facts.severity_score.filter(|s| *s > 0.0 && *s <= 10.0);
        let alert = Alert {
            id: &facts.advisory_id,
            package: &row.observation.target,
            source: Source::Component {
                usage: &row.observation.id,
                scope: &facts.scope,
            },
            score,
            level: if score.is_some_and(|s| s >= 7.0) {
                "error"
            } else {
                "warning"
            },
        };
        run.result(&alert, file, message.trim())?;
    }
    Ok(())
}
