//! Human explanation of Composer's advisory selection and its limits.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write};

use super::{
    super::view::composer_advisory::{Candidate, FilteredPool, Limitation, Selection},
    safe,
};

pub(super) fn write(groups: &BTreeMap<String, Selection>, out: &mut dyn Write) -> io::Result<()> {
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
            let has_pin = group
                .blocked_candidates
                .iter()
                .any(|candidate| candidate.exact_requirement.is_some());
            filtered_pool(pool, has_pin, out)?;
        }
        for limit in &group.limitations {
            limitation(limit, out)?;
        }
    }
    Ok(())
}

fn filtered_pool(pool: &FilteredPool, has_pin: bool, out: &mut dyn Write) -> io::Result<()> {
    let guidance = if has_pin {
        "Before changing the pin, check whether your project can use a version these Packagist advisories don't flag."
    } else {
        "Check Packagist's affected ranges before changing constraints."
    };
    writeln!(
        out,
        "    The remaining releases cannot satisfy all constraints. {guidance}"
    )?;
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
