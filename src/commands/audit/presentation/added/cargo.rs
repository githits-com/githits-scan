//! Cargo workspace lock changes and the evidence from an unsuccessful replay.
use super::{Branch, CheckedCoordinate, Issue, advisory_check, problem_lines, request, safe};
use crate::api::audit::remediation::added::ProjectPackage;
use std::collections::BTreeSet;

pub(in crate::commands::audit::presentation) fn project_branch(branch: &Branch) -> bool {
    branch.registry == "crates" && branch.selection_basis == "project_resolution"
}

pub(super) fn addition(branch: &Branch, path: &str, candidate: bool) -> Option<String> {
    Some(lock_additions(&selected_release(branch)?, path, candidate))
}

fn selected_release(branch: &Branch) -> Option<String> {
    Some(format!(
        "{} {}",
        safe(&branch.name),
        safe(branch.selected_version.as_deref()?)
    ))
}

fn lock_additions(releases: &str, path: &str, candidate: bool) -> String {
    let verb = if candidate { "would add" } else { "adds" };
    format!(
        "This edit {verb} {releases} to the audited dependencies in {}.",
        safe(path)
    )
}

pub(in crate::commands::audit::presentation) fn summary(
    branches: &[Branch],
    path: &str,
) -> Vec<String> {
    let branches = branches.iter().filter(|branch| project_branch(branch));
    let releases: BTreeSet<_> = branches.clone().filter_map(selected_release).collect();
    let clean: BTreeSet<_> = branches
        .clone()
        .flat_map(|branch| &branch.coordinates)
        .filter(|checked| checked.advisory_status == "non_affecting")
        .map(checked_release)
        .collect();
    let mut lines = Vec::new();
    if !releases.is_empty() {
        lines.push(lock_additions(&join(releases), path, false));
    }
    if !clean.is_empty() {
        lines.push(format!(
            "No affecting advisory was found for {}.",
            join(clean)
        ));
    }
    lines.extend(branches.flat_map(problem_lines));
    lines
}

fn join(releases: BTreeSet<String>) -> String {
    releases.into_iter().collect::<Vec<_>>().join(", ")
}

pub(super) fn declaration(branch: &Branch) -> String {
    let scope = match branch.scope.as_str() {
        "runtime" => "runtime",
        "build" => "build",
        "development" | "dev" => "development",
        _ => return format!("The recorded declaration {}.", request(branch)),
    };
    format!("The recorded {scope} declaration {}.", request(branch))
}

pub(super) fn check(checked: &CheckedCoordinate) -> String {
    if checked.advisory_status == "non_affecting" {
        return format!(
            "No affecting advisory was found for {}.",
            checked_release(checked)
        );
    }
    advisory_check(checked)
}

fn checked_release(checked: &CheckedCoordinate) -> String {
    format!(
        "{} {}",
        safe(&checked.coordinate.name),
        safe(&checked.coordinate.version)
    )
}

pub(super) fn issue_lines(issue: &Issue) -> Vec<String> {
    let mut lines = vec![issue_line(issue)];
    lines.extend(issue.independent_checks.iter().flatten().map(|checked| {
        format!(
            "The service checked advisories separately from the Cargo edit. {}",
            check(checked)
        )
    }));
    lines
}

fn issue_line(issue: &Issue) -> String {
    let package_name = match &issue.package {
        Some(ProjectPackage::Release(coordinate)) => Some(format!(
            "{} {}",
            safe(&coordinate.name),
            safe(&coordinate.version)
        )),
        Some(ProjectPackage::Member { path } | ProjectPackage::Name(path)) => Some(safe(path)),
        _ => None,
    };
    let path = issue
        .path
        .as_deref()
        .map_or_else(String::new, |path| format!(" in {}", safe(path)));
    let requester = issue.owner.as_ref().and_then(Option::as_deref);
    let requirement = issue.requirement.as_ref().and_then(Option::as_deref);
    if issue.reason == "cargo_exact_edit_retained_affected_release"
        && let (Some(name), Some(owner), Some(requirement)) =
            (&package_name, requester, requirement)
    {
        return format!(
            "The edit would leave the affected {name} locked. {} still requires it ({}).",
            safe(owner),
            safe(requirement)
        );
    }
    let subject = package_name.map_or_else(String::new, |name| format!(" for {name}"));
    let operation = match (issue.reason.as_str(), issue.phase.as_deref()) {
        (_, Some("baseline")) => "Checking the original Cargo lock",
        ("cargo_catalog_unavailable", _) => "Looking up Cargo versions",
        ("cargo_exact_metadata_unavailable", _) => "Reading Cargo release metadata",
        _ => "Checking the Cargo workspace edit",
    };
    let cause = cause(issue);
    let request = match (requester, requirement) {
        (Some(owner), Some(requirement)) => {
            format!(" Requester {} requires {}.", safe(owner), safe(requirement))
        }
        (Some(owner), None) => format!(" Requester {}.", safe(owner)),
        _ => String::new(),
    };
    format!("{operation}{subject} stopped{path}. {cause}{request}")
}

fn cause(issue: &Issue) -> String {
    let observed = issue.observed.as_ref().and_then(serde_json::Value::as_str);
    let message = match issue.reason.as_str() {
        "cargo_workspace_policy_unsupported" => return workspace_policy(issue),
        "cargo_manifest_requirement_absent_from_lock"
            if let (Some(name), Some(requirement)) =
                (observation(issue, 0), observation(issue, 1)) =>
        {
            return format!(
                "The existing lock has no release satisfying {} {}.",
                safe(name),
                safe(requirement)
            );
        }
        "cargo_exact_edit_retained_affected_release" => {
            "The edit leaves an affected release locked."
        }
        "cargo_requirement_conflict" => {
            "Cargo could not satisfy the dependency requirements together."
        }
        "cargo_requested_feature_missing" => {
            "The release does not provide a requested Cargo feature."
        }
        "cargo_native_links_conflict" => "Two crates would link the same native library.",
        "cargo_dependency_cycle" => "The dependencies would form a cycle.",
        "cargo_baseline_lock_edge_missing" => {
            "A dependency required by the original manifests is missing from the captured lock."
        }
        "cargo_configuration_unsupported" => "The check cannot reproduce this Cargo configuration.",
        "cargo_catalog_unavailable" if observed == Some("security_removed") => {
            "The registry withdrew this package for security reasons."
        }
        "cargo_catalog_unavailable" => "The service could not read the crate's version catalog.",
        "cargo_exact_metadata_unavailable" => {
            "The metadata for this exact release could not be read."
        }
        "cargo_replay_deadline_before_start" => "The time limit expired before the check started.",
        "cargo_replay_deadline" => "The time limit expired during the check.",
        "cargo_replay_fetch_limit" => "The check reached its limit for registry metadata lookups.",
        "cargo_replay_node_limit" => {
            "The check reached its limit for resolving dependency entries."
        }
        "cargo_virtual_workspace_policy_missing" => {
            "The required virtual workspace settings were unavailable."
        }
        "cargo_member_order_unavailable" => {
            "The check could not establish the order of the workspace members."
        }
        "cargo_workspace_lock_join_unavailable" | "cargo_member_lock_join_unavailable" => {
            "The check could not link the workspace manifests to the recorded Cargo lock."
        }
        "cargo_lock_registry_unsupported" => {
            "The lock names a registry the check cannot reproduce."
        }
        "cargo_lock_source_unsupported" | "cargo_registry_source_unsupported" => {
            "The check cannot reproduce the dependency's source."
        }
        "cargo_lock_edge_unsupported" => {
            "The check cannot reproduce a dependency relationship recorded in the lock."
        }
        "cargo_member_capture_incomplete" => {
            "The recorded workspace member declaration is incomplete."
        }
        "cargo_member_feature_table_invalid" => {
            "The check could not read the member's feature table."
        }
        "cargo_member_requested_feature_filtered" => {
            "The capture omitted the name of a requested feature."
        }
        "cargo_member_declaration_unsupported" => {
            "The check cannot reproduce this member dependency declaration."
        }
        "cargo_manifest_requirement_invalid" => {
            "The check could not interpret a manifest requirement."
        }
        "cargo_manifest_requirement_absent_from_lock" => {
            "The existing lock has no release satisfying a recorded manifest requirement."
        }
        "cargo_exact_edit_matches_locked_release" => {
            "The edit would still allow an already locked release."
        }
        "cargo_authored_edit_lock_edge_unproven" => {
            "The check could not link the member requirement to its locked release."
        }
        reason => {
            return format!(
                "{}.",
                super::super::capitalize(super::reported_reason(reason)),
            );
        }
    };
    message.into()
}

fn observation(issue: &Issue, index: usize) -> Option<&str> {
    issue.observed.as_ref()?.get(index)?.as_str()
}

fn workspace_policy(issue: &Issue) -> String {
    let setting = match observation(issue, 0) {
        Some("patch") => "source patch",
        Some("replace") => "source replacement",
        Some("resolver") => "resolver setting",
        Some("member_inputs") => "workspace member selection",
        Some("local_paths") => "workspace local paths",
        _ => "workspace settings",
    };
    format!("The service could not reproduce the {setting}.")
}
