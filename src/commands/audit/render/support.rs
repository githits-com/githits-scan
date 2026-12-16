//! Independent support notices. They never become advisory results or policy findings.
use super::{View, list, safe};
use crate::api::audit::support::{Subject, SupportLine};
use crate::commands::audit::view::support::{material, status};
use std::collections::BTreeSet;
use std::fmt::Write as _;

pub(in crate::commands::audit) fn notices(view: &View, details: bool) -> Vec<String> {
    let Some(data) = &view.lifecycle else {
        return Vec::new();
    };
    let mut notes = Vec::new();
    if let Some(gap) = &data.upstream_support_gap {
        let explanation = match gap.reason.as_str() {
            "lookup_failed" => {
                "The service could not read the support catalogue. A new audit can retry the lookup."
            }
            "schedule_unavailable" => {
                "The support catalogue is not available yet. Run a new audit after the first catalogue refresh."
            }
            _ => {
                "The service could not check the support catalogue and supplied an unfamiliar reason."
            }
        };
        notes.push(explanation.to_owned());
    }
    let mut seen = BTreeSet::new();
    for line in data.upstream_support.iter().flatten() {
        if !material(line) || !seen.insert((&line.subject, &line.line)) {
            continue;
        }
        let target_conflict = details && line.status == "conflicting" && !line.targets.is_empty();
        if line.selected.is_empty() && !target_conflict {
            continue;
        }
        if line.status == "unknown"
            && data.upstream_support_gap.as_ref().is_some_and(|gap| {
                !line.gaps.is_empty() && line.gaps.iter().all(|g| g.reason == gap.reason)
            })
        {
            continue;
        }
        notes.push(notice(line, details));
    }
    notes
}

fn notice(line: &SupportLine, details: bool) -> String {
    let subject = match &line.subject {
        Subject::Package { registry, name } => format!("{}:{}", safe(registry), safe(name)),
        Subject::Repository { repository_url } => safe(repository_url),
    };
    let versions: BTreeSet<_> = line.selected.iter().map(|s| &s.version).collect();
    let mut text = if versions.is_empty() {
        format!(
            "{subject} targets {} — {}",
            list(&line.targets),
            status(line)
        )
    } else if versions.len() == 1 {
        format!("{subject} {} — {}", list(versions), status(line))
    } else {
        format!(
            "{subject} {} — {} (selected {})",
            safe(&line.line),
            status(line),
            list(versions)
        )
    };
    if !details {
        return text;
    }
    let paths: BTreeSet<_> = line.selected.iter().flat_map(|s| &s.paths).collect();
    if !paths.is_empty() {
        let _ = write!(text, " [{}]", list(paths));
    }
    if line.status == "conflicting" {
        conflict(&mut text, line);
    } else {
        let claims = line
            .security_evidence
            .iter()
            .map(|e| &e.claim)
            .chain(line.status_evidence.iter().flatten().map(|e| &e.claim));
        for claim in claims {
            let _ = write!(
                text,
                " — {} observed {}",
                safe(&claim.source),
                safe(&claim.observed_at)
            );
        }
    }
    text
}

pub(super) fn headline(view: &View) -> Option<&'static str> {
    let mut ended = view
        .lifecycle
        .as_ref()?
        .upstream_support
        .as_ref()?
        .iter()
        .filter(|l| l.status == "end_of_life" && !l.selected.is_empty())
        .peekable();
    ended.peek()?;
    if ended.all(|l| l.stale) {
        return Some("An out-of-date schedule reports that security fixes have ended");
    }
    Some("Upstream security fixes have ended for selected releases")
}

fn conflict(text: &mut String, line: &SupportLine) {
    for evidence in &line.security_evidence {
        let _ = write!(
            text,
            " — {} reports an end date of {} (observed {})",
            safe(&evidence.claim.source),
            safe(&evidence.ends_on),
            safe(&evidence.claim.observed_at)
        );
    }
    for evidence in line.status_evidence.iter().flatten() {
        let claim = match evidence.status.as_str() {
            "supported" => "reports ongoing security fixes",
            "end_of_life" => "reports that security fixes ended",
            _ => "reports an unfamiliar support status",
        };
        let _ = write!(
            text,
            " — {} {claim} (observed {})",
            safe(&evidence.claim.source),
            safe(&evidence.claim.observed_at)
        );
    }
}
