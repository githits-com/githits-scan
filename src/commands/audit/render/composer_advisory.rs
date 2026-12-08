//! Human explanation of Composer's advisory selection and its limits.

use std::collections::BTreeSet;
use std::io::{self, Write};

use super::{
    super::{
        presentation::remediation::project_edit,
        view::{
            View,
            composer_advisory::{Candidate, FilteredPool, Limitation},
            remediation::State,
        },
    },
    safe,
};

pub(super) fn write(view: &View, out: &mut dyn Write) -> io::Result<()> {
    let groups = &view.composer_advisory_selection;
    if groups.is_empty() {
        return Ok(());
    }
    writeln!(out, "\nComposer advisory selection")?;
    for (path, group) in groups {
        writeln!(out, "  {}", safe(path))?;
        for candidate in &group.blocked_candidates {
            blocked(candidate, group.filtered_pool_unsatisfied.is_some(), out)?;
        }
        if let Some(pool) = &group.filtered_pool_unsatisfied {
            filtered_pool(
                pool,
                fallback_guidance(view, path, &group.blocked_candidates),
                out,
            )?;
        }
        for limit in &group.limitations {
            limitation(limit, out)?;
        }
    }
    Ok(())
}

fn fallback_guidance(
    view: &View,
    path: &str,
    candidates: &BTreeSet<Candidate>,
) -> Option<&'static str> {
    let mut uncovered = candidates
        .iter()
        .filter(|candidate| !covered_by_proposal(view, path, candidate))
        .peekable();
    if !candidates.is_empty() && uncovered.peek().is_none() {
        return None;
    }
    Some(
        if uncovered.any(|candidate| candidate.exact_requirement.is_some()) {
            "Before changing the pin, check whether your project can use a version these Packagist advisories don't flag."
        } else {
            "Check Packagist's affected ranges before changing constraints."
        },
    )
}

fn covered_by_proposal(view: &View, path: &str, candidate: &Candidate) -> bool {
    let State::Present(data) = &view.remediation else {
        return false;
    };
    data.recommendations.iter().any(|record| {
        let ([change], [blocker]) = (record.changes.as_slice(), record.blockers.as_slice()) else {
            return false;
        };
        !record.project_conflicts()
            && record.outcome == "proposed"
            && record.checks.requirements == "blocked"
            && record.checks.release_availability == "observed"
            && record.checks.advisories == "non_affecting"
            && change.data.registry == "packagist"
            && change.data.strategy == "upgrade"
            && project_edit(blocker)
            && blocker.requirement_status == "recorded"
            && blocker.requested_requirement.is_some()
            && blocker.dependency_name.as_deref() == Some(change.data.name.as_str())
            && blocker.path == path
            && change.data.paths.iter().any(|source| source == path)
            && candidate.package.as_deref() == Some(change.data.name.as_str())
            && candidate.evidence.version.as_deref() == Some(change.data.from_version.as_str())
    })
}

fn filtered_pool(
    pool: &FilteredPool,
    guidance: Option<&str>,
    out: &mut dyn Write,
) -> io::Result<()> {
    write!(
        out,
        "    The remaining releases cannot satisfy all constraints."
    )?;
    if let Some(guidance) = guidance {
        write!(out, " {guidance}")?;
    }
    writeln!(out)?;
    if pool.examples_truncated == Some(true) {
        writeln!(out, "    More candidates were blocked than are shown.")?;
    }
    Ok(())
}

fn limitation(limit: &Limitation, out: &mut dyn Write) -> io::Result<()> {
    write!(out, "    ")?;
    let subject = subject(limit.package.as_deref(), limit.version.as_deref());
    if !subject.is_empty() {
        write!(out, "{subject}. ")?;
    }
    writeln!(out, "{} {}", safe(&limit.explanation), limit.next_step)
}

fn blocked(candidate: &Candidate, resolution_failed: bool, out: &mut dyn Write) -> io::Result<()> {
    let evidence = &candidate.evidence;
    let subject = subject(candidate.package.as_deref(), evidence.version.as_deref());
    let subject = if subject.is_empty() {
        "an unspecified candidate"
    } else {
        &subject
    };
    let advisories = evidence.advisory_count.map_or_else(
        || "Packagist advisories".into(),
        |count| {
            let noun = if count == 1 { "advisory" } else { "advisories" };
            format!("{count} Packagist {noun}")
        },
    );
    let policy = if evidence.basis.as_deref() == Some("composer_default") {
        "Composer's default policy"
    } else {
        "Composer advisory policy"
    };
    let pinned = if resolution_failed && candidate.exact_requirement.is_some() {
        "the pinned "
    } else {
        ""
    };
    writeln!(
        out,
        "    {policy} blocked {pinned}{subject} ({advisories})."
    )?;
    let affected: BTreeSet<_> = evidence
        .advisories
        .iter()
        .map(|advisory| &advisory.affected_package)
        .filter(|package| Some(*package) != candidate.package.as_ref())
        .map(|package| safe(package))
        .collect();
    if !affected.is_empty() {
        writeln!(
            out,
            "    Check the candidate's replacement declarations and Packagist affected ranges for {}.",
            affected.into_iter().collect::<Vec<_>>().join(", ")
        )?;
    }
    Ok(())
}

fn subject(package: Option<&str>, version: Option<&str>) -> String {
    match (package, version) {
        (Some(package), Some(version)) => format!("{} {}", safe(package), safe(version)),
        (Some(package), None) => safe(package),
        (None, Some(version)) => format!("candidate {}", safe(version)),
        (None, None) => String::new(),
    }
}
