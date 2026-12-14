//! Concise Composer platform results and their bounded supporting examples.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write};

use super::safe;
use crate::api::audit::composer_platform::Example as Evidence;
use crate::commands::audit::view::composer_platform::{Example, Platform};

pub(in crate::commands::audit) fn write(
    platforms: &[Platform],
    details: bool,
    out: &mut dyn Write,
) -> io::Result<()> {
    if platforms.is_empty() || (!details && platforms.iter().all(no_summary)) {
        return Ok(());
    }
    writeln!(out, "\nComposer platform")?;
    for platform in platforms {
        if details {
            write_details(platform, out)?;
        } else {
            write_summary(platform, out)?;
        }
    }
    Ok(())
}

fn satisfied(example: &Example) -> bool {
    example.evidence.status == "satisfied"
}

fn no_summary(platform: &Platform) -> bool {
    platform.examples.iter().all(satisfied) && omitted_incompatibilities(platform) == 0
}

fn omitted_incompatibilities(platform: &Platform) -> u64 {
    if !platform.truncated {
        return 0;
    }
    let represented = platform
        .examples
        .iter()
        .filter(|e| e.evidence.status == "incompatible")
        .count();
    platform
        .counts
        .incompatible
        .saturating_sub(represented as u64)
}

fn write_summary(platform: &Platform, out: &mut dyn Write) -> io::Result<()> {
    let mut groups = BTreeMap::<_, Vec<_>>::new();
    for example in platform.examples.iter().filter(|e| !satisfied(e)) {
        groups
            .entry(example.evidence.capability.as_str())
            .or_default()
            .push(example);
    }
    let mut steps = BTreeSet::new();
    for (capability, examples) in groups {
        write!(
            out,
            "  {} [{}]",
            capability_name(capability),
            safe(&platform.path)
        )?;
        write_capability_summary(examples, &platform.next_steps, &mut steps, out)?;
    }
    let omitted = omitted_incompatibilities(platform);
    if omitted != 0 {
        let label = if omitted == 1 {
            "incompatibility"
        } else {
            "incompatibilities"
        };
        writeln!(
            out,
            "  [{}] The service reported {omitted} additional platform {label} without retained detail.",
            safe(&platform.path)
        )?;
    }
    Ok(())
}

fn write_capability_summary(
    examples: Vec<&Example>,
    next_steps: &[&str],
    seen_steps: &mut BTreeSet<usize>,
    out: &mut dyn Write,
) -> io::Result<()> {
    let mut outcomes = BTreeMap::new();
    let mut steps = BTreeSet::new();
    for example in examples {
        let e = &example.evidence;
        let (_, clauses) = outcomes
            .entry(outcome(e, Some("this clause")))
            .or_insert_with(|| (e, BTreeSet::new()));
        clauses.insert(clause(e));
        if let Some(step) = example.next_step.filter(|s| seen_steps.insert(*s)) {
            steps.insert(step);
        }
    }
    for (e, clauses) in outcomes.into_values() {
        let subject = clauses.into_iter().collect::<Vec<_>>().join(", ");
        write!(out, " {}", outcome(e, Some(&subject)))?;
    }
    for step in steps.into_iter().filter_map(|index| next_steps.get(index)) {
        write!(out, " {step}")?;
    }
    writeln!(out)
}

fn write_details(platform: &Platform, out: &mut dyn Write) -> io::Result<()> {
    let scope = match platform.view.as_str() {
        "runtime" => "runtime dependencies",
        "full" => "runtime and development dependencies",
        _ => "the service reported an unfamiliar install scope",
    };
    writeln!(out, "  {} ({scope})", safe(&platform.path))?;
    for example in &platform.examples {
        let e = &example.evidence;
        writeln!(
            out,
            "    {} — {} [{}].{}{} {}",
            capability_name(&e.capability),
            clause(e),
            safe(&e.declaration_path),
            detail_target(e),
            detail_comparison(e),
            outcome(e, None),
        )?;
    }
    for step in &platform.next_steps {
        writeln!(out, "    {step}")?;
    }
    limits(platform, out)
}

pub(in crate::commands::audit) fn limits(
    platform: &Platform,
    out: &mut dyn Write,
) -> io::Result<()> {
    if platform.inventory_complete == Some(false) {
        writeln!(
            out,
            "    Some locked package sections for this install scope were unavailable."
        )?;
    }
    if platform.truncated {
        writeln!(
            out,
            "    The service retained examples for only some platform clauses."
        )?;
    }
    Ok(())
}

fn capability_name(value: &str) -> String {
    if value == "php" {
        "PHP".into()
    } else {
        safe(value)
    }
}

fn clause(e: &Evidence) -> String {
    let requester = e.requester.version.as_ref().map_or_else(
        || safe(&e.requester.name),
        |v| format!("{} {}", safe(&e.requester.name), safe(v)),
    );
    let relation = match e.relation.as_str() {
        "require" => "requires",
        "conflict" => "conflicts with",
        "replace" => "replaces",
        _ => "uses an unfamiliar Composer relation for",
    };
    let requirement = match e.requirement.as_deref() {
        Some(requirement) => safe(requirement),
        None if e.requirement_status.as_deref() == Some("withheld") => {
            "a withheld constraint".into()
        }
        None => "an unavailable constraint".into(),
    };
    format!("{requester} ({relation} {requirement})")
}

fn target(e: &Evidence) -> String {
    match (e.target.status.as_str(), e.target.version.as_deref()) {
        ("recorded", Some(value)) => safe(value),
        ("inherited", Some(value)) => e.target.inherited_from.as_deref().map_or_else(
            || format!("{} (inferred)", safe(value)),
            |name| format!("{} (inferred from {})", safe(value), capability_name(name)),
        ),
        ("disabled", _) => "explicitly disabled".into(),
        _ => "version unavailable".into(),
    }
}

fn detail_target(e: &Evidence) -> String {
    match (e.target.status.as_str(), e.target.version.as_ref()) {
        ("recorded" | "inherited", Some(_)) | ("disabled", _) => {
            format!(" Declared target {}.", target(e))
        }
        _ => String::new(),
    }
}

fn detail_comparison(e: &Evidence) -> &'static str {
    match e.direct_comparison.as_str() {
        "matched" => " The target matches the constraint.",
        "mismatched" => " The target does not match the constraint.",
        "conditional" => " The match depends on whether the capability is present.",
        "unverified" => " The direct comparison could not be completed.",
        _ => "",
    }
}

fn outcome(e: &Evidence, subject: Option<&str>) -> String {
    match e.status.as_str() {
        "satisfied" => satisfied_outcome(e),
        "incompatible" => incompatible_outcome(e, subject),
        "unverified" => unverified_outcome(e, subject),
        _ => {
            let explanation = "The service reported a platform result Scan could not interpret.";
            subject.map_or_else(
                || explanation.into(),
                |subject| format!("{subject}. {explanation}"),
            )
        }
    }
}

fn satisfied_outcome(e: &Evidence) -> String {
    match e.reason.as_str() {
        "declared_target_matches" => "The declared target satisfies this requirement.".into(),
        "recorded_supplier_matches" => format!("{} satisfies this requirement.", supplier(e)),
        "no_active_conflicting_platform" => "No active capability matched this conflict.".into(),
        "platform_replacement_can_coexist" => {
            "The replacement can coexist with the declared target.".into()
        }
        _ => {
            "The service reported this clause as satisfied without a recognized explanation.".into()
        }
    }
}

fn supplier(e: &Evidence) -> String {
    e.witness.as_ref().map_or_else(
        || "A recorded supplier".into(),
        |w| {
            w.version.as_ref().map_or_else(
                || safe(&w.name),
                |v| format!("{} {}", safe(&w.name), safe(v)),
            )
        },
    )
}

fn incompatible_outcome(e: &Evidence, subject: Option<&str>) -> String {
    let details = subject.is_none();
    let subject = subject.unwrap_or("this clause");
    match e.reason.as_str() {
        "declared_target_cannot_satisfy" | "declared_target_conflicts" if details => {
            "The declared target is incompatible with this clause.".into()
        }
        "declared_target_cannot_satisfy" | "declared_target_conflicts" => {
            format!(
                "Declared target {} is incompatible with {subject}.",
                target(e)
            )
        }
        "recorded_supplier_conflicts" => format!("{} conflicts with {subject}.", supplier(e)),
        "active_platform_replaced" if details => {
            "This replacement cannot coexist with the active declared capability.".into()
        }
        "active_platform_replaced" => {
            format!(
                "{subject} cannot coexist with the active declared target {}.",
                target(e)
            )
        }
        _ => format!(
            "The service reported an incompatibility for {subject} without a recognized explanation."
        ),
    }
}

fn unverified_outcome(e: &Evidence, subject: Option<&str>) -> String {
    let explanation = match e.reason.as_str() {
        "missing_target" => "No declared target is recorded in the lockfile.",
        "ambiguous_target" => "The lockfile contains conflicting declarations for this target.",
        "invalid_target" => "The declared target value could not be interpreted.",
        "inherited_target_presence_unverified" if subject.is_none() => {
            "The inherited target leaves this capability's presence unverified."
        }
        "inherited_target_presence_unverified" => {
            return format!(
                "The target {} leaves this capability's presence unverified.",
                target(e)
            );
        }
        "root_supply_unavailable" | "supplier_evidence_unavailable" => {
            "Project or lockfile supplier evidence is incomplete. The overall platform result remains unverified."
        }
        "host_capability_unavailable" => {
            "The service could not determine whether the runtime provides this capability."
        }
        "uninterpretable_requirement" if e.requirement.is_none() => {
            "The service supplied no constraint to compare for this clause."
        }
        "uninterpretable_requirement" => "The recorded constraint could not be interpreted.",
        _ => "The service could not verify this clause and supplied no recognized explanation.",
    };
    let Some(subject) = subject else {
        return explanation.into();
    };
    if e.direct_comparison == "mismatched" {
        return format!(
            "Declared target {} fails the direct comparison for {subject}. {explanation}",
            target(e)
        );
    }
    match e.reason.as_str() {
        "missing_target"
        | "ambiguous_target"
        | "invalid_target"
        | "host_capability_unavailable" => explanation.into(),
        _ => format!("{subject}. {explanation}"),
    }
}
