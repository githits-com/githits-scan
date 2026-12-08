//! Exact selections and replay problems for the Go module graph.

use crate::api::audit::remediation::added::{Branch, Issue, ProjectPackage};

use super::{advisory_check, list, safe};

pub(in crate::commands::audit::presentation) fn project_branch(branch: &Branch) -> bool {
    branch.registry == "go" && branch.selection_basis == "project_resolution"
}

pub(super) fn selection(branch: &Branch) -> Option<String> {
    let version = branch.selected_version.as_ref()?;
    let non_affecting = branch.coordinates.iter().any(|checked| {
        checked.coordinate.registry == branch.registry
            && checked.coordinate.name == branch.name
            && checked.coordinate.version == *version
            && checked.advisory_status == "non_affecting"
    });
    let outcome = if non_affecting {
        " The advisory check found no matches."
    } else {
        ""
    };
    Some(format!(
        "Go selected {}@{}.{outcome}",
        safe(&branch.name),
        safe(version),
    ))
}

pub(super) fn issue_input(issue: &Issue, branch: &Branch) -> String {
    let module = match (&issue.name, &issue.package) {
        (Some(name), _) => format!("go:{}", safe(name)),
        (None, Some(ProjectPackage::Release(coordinate))) => safe(&coordinate.to_string()),
        (None, _) => format!("go:{}", safe(&branch.name)),
    };
    match &issue.path {
        Some(path) => format!("{module} in {}", safe(path)),
        None => module,
    }
}

pub(super) fn issue_details(issue: &Issue) -> impl Iterator<Item = String> + '_ {
    let selected = issue
        .selected_versions
        .as_ref()
        .filter(|versions| !versions.is_empty())
        .map(|versions| format!("The Go project selected {}.", list(versions)));
    selected
        .into_iter()
        .chain(issue.independent_checks.iter().flatten().map(|checked| {
            if checked.advisory_status == "non_affecting" {
                return format!(
                    "A separate advisory check for {} found no matches.",
                    safe(&checked.coordinate.to_string())
                );
            }
            format!(
                "Checked independently of the edit. {}",
                advisory_check(checked)
            )
        }))
}

pub(super) fn cause(reason: &str) -> Option<&'static str> {
    Some(match reason {
        "go_workspace_upgrade_requires_joint_module_edit" => {
            "the Go workspace requires a coordinated edit across its modules"
        }
        "go_upgrade_requires_replacement_binding" => {
            "the candidate could not be checked with the project's Go module replacements"
        }
        "go_upgrade_requires_exclusion_policy" => {
            "the candidate could not be checked with the project's Go module exclusions"
        }
        "go_main_module_directive_missing_or_invalid" => {
            "the main module has a missing or invalid go directive"
        }
        "go_baseline_module_graph_incomplete" => {
            "the Go module graph before the edit could not be completed"
        }
        "go_main_module_requirement_not_unique" => {
            "the input did not contain exactly one matching module requirement"
        }
        "go_project_deadline_before_edit" => "the time limit expired before checking the edit",
        "go_project_coordinated_requirement_edits" => {
            "the service could not check multiple edits to the same module file together"
        }
        "go_project_retained_affected_version" => "the edit still selects an affected release",
        "go_project_mvs_selected_different_version" => {
            "the project selects a different version of this module"
        }
        "go_directive_requires_expanded_indirect_requirements" => {
            "raising the go directive also requires checking expanded indirect requirements"
        }
        "go_dependency_manifest_unavailable" => "the dependency's go.mod could not be read",
        "go_dependency_module_path_mismatch" => {
            "the module path declared by the dependency differs from the requested module"
        }
        "go_mod_checksum_mismatch" => "the downloaded go.mod did not match its recorded checksum",
        "go_graph_timeout" => "the time limit expired while checking the Go module graph",
        "go_graph_fetch_limit" => "the service reached its limit for reading dependency manifests",
        "go_graph_node_limit" => "the service reached its limit for checking Go modules",
        "go_local_replacement_unavailable" => "the local Go module replacement was unavailable",
        "go_excluded_root_requirement" => "the main module excludes the required release",
        "go_replacement_conflict" => "the Go module replacements conflict",
        "go_workspace_ambiguous" => "the service could not identify a unique Go workspace",
        "go_workspace_duplicate_module" => "the Go workspace contains duplicate module paths",
        "go_workspace_member_missing" => "a Go workspace member was unavailable",
        "go_module_source_has_multiple_paths" => "several module paths select the same source",
        "go_project_module_selection_required" => {
            "selection requires the project's Go module graph"
        }
        _ => return None,
    })
}
