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
            filtered_pool(pool, out)?;
        }
        for limit in &group.limitations {
            limitation(limit, out)?;
        }
    }
    Ok(())
}

fn filtered_pool(pool: &FilteredPool, out: &mut dyn Write) -> io::Result<()> {
    let removed = pool.removed_count.map_or_else(String::new, |count| {
        let noun = if count == 1 {
            "candidate"
        } else {
            "candidates"
        };
        format!(" removed {count} {noun}")
    });
    writeln!(
        out,
        "    After advisory blocking{removed}, the service could not find a set of releases that satisfied the project requirements."
    )?;
    if pool.examples_truncated == Some(true) {
        writeln!(
            out,
            "    The service supplied examples for only some of the blocked candidates."
        )?;
    }
    writeln!(
        out,
        "    Check the affected ranges in Packagist. Update any constraint that pins a blocked release to allow a compatible release outside those ranges."
    )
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
    write!(out, "    {policy} blocked {subject} based on {advisories}.")?;
    if resolution_failed && let Some(requirement) = &candidate.exact_requirement {
        write!(
            out,
            " The exact {} pin cannot use another release.",
            safe(requirement)
        )?;
    }
    writeln!(out)?;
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
