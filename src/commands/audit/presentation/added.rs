//! Plain-language evidence for added branches, shared by changes and search.
use super::{
    list,
    project_verification::{self, PYTHON_OVERRIDE, UV_UNVERIFIED},
    remediation::request_requirement,
    requirement_status, safe,
    search::{known_cause, reported_reason},
};
use crate::api::audit::remediation::{
    added::{Branch, CheckedCoordinate, Issue},
    search::AddedDependency,
};
mod cargo;
mod go;

pub(super) use cargo::project_branch as cargo_project_branch;
pub(super) use cargo::summary as cargo_summary;
pub(super) use go::changes as go_changes;
pub(super) use go::project_branch as go_project_branch;

pub(super) fn project_replay_branch(branch: &Branch) -> bool {
    cargo_project_branch(branch) || go_project_branch(branch)
}

pub(super) fn change_lines(branches: &[Branch]) -> impl Iterator<Item = String> + '_ {
    branches
        .iter()
        .filter(|branch| !project_replay_branch(branch))
        .flat_map(|branch| {
            let request = request(branch);
            std::iter::once(format!("This release {request}{}.", role(branch))).chain(lines(branch))
        })
}

pub(super) fn cargo_changes<'a>(
    branches: &'a [Branch],
    path: &'a str,
) -> impl Iterator<Item = String> + 'a {
    branches
        .iter()
        .filter(|branch| cargo_project_branch(branch))
        .flat_map(move |branch| cargo_lines(branch, path, false))
}

fn cargo_lines<'a>(
    branch: &'a Branch,
    path: &str,
    candidate: bool,
) -> impl Iterator<Item = String> + 'a {
    cargo::addition(branch, path, candidate)
        .into_iter()
        .chain(
            branch
                .coordinates
                .iter()
                .filter(|checked| checked.advisory_status == "non_affecting")
                .map(cargo::check),
        )
        .chain(problem_lines(branch))
        .chain(
            branch
                .selected_version
                .is_some()
                .then(|| cargo::declaration(branch)),
        )
}

/// A project selection may be a release the project already has, so only a
/// registry selection is called new.
fn role(branch: &Branch) -> String {
    match peer_role(branch) {
        Some(role) => format!(" {role}"),
        None if project_resolution(branch) => String::new(),
        None => " as a new dependency".into(),
    }
}

fn peer_role(branch: &Branch) -> Option<&'static str> {
    match branch.scope.as_str() {
        "peer" => Some("as a peer dependency"),
        "optional_peer" => Some("as an optional peer dependency"),
        _ => None,
    }
}

pub(super) enum CompactAddition {
    Advisory(String),
    Problem(String),
    Description(String),
}

impl CompactAddition {
    pub(super) const fn is_problem(&self) -> bool {
        matches!(self, Self::Advisory(_) | Self::Problem(_))
    }
}

pub(super) fn compact_changes<'a>(
    branches: impl Iterator<Item = &'a Branch>,
) -> Option<CompactAddition> {
    let mut count = 0;
    let mut any_project = false;
    let (branch, problem) = branches
        .filter(|branch| !project_replay_branch(branch))
        .inspect(|branch| {
            count += 1;
            any_project |= project_resolution(branch);
        })
        .map(|branch| (branch, search_problem(branch)))
        .min_by_key(|(_, problem)| match problem {
            Some(SearchProblem::Affected(_)) => 0,
            Some(_) => 1,
            None => 2,
        })?;
    if let Some(role) = peer_role(branch) {
        let summary = format!("The release {} {role}", request(branch));
        return Some(match problem {
            Some(problem) => {
                CompactAddition::Problem(format!("{summary}. {}", problem.explain(branch)))
            }
            None => CompactAddition::Description(summary),
        });
    }
    if let Some(SearchProblem::Affected(checked)) = &problem
        && registry_resolution(branch)
    {
        let coordinate = safe(&checked.coordinate.to_string());
        let advisory = if checked.advisory_ids.is_empty() {
            "with an advisory the report did not identify".into()
        } else {
            format!("affected by {}", list(&checked.advisory_ids))
        };
        return Some(CompactAddition::Advisory(format!(
            "a new dependency, {coordinate}, {advisory}"
        )));
    }
    let scope = match (count, any_project) {
        (1, _) => "a new dependency".into(),
        (_, true) => format!("one of {count} dependency requests"),
        (_, false) => format!("one of {count} new dependency requests"),
    };
    let summary =
        if let (true, Some(version)) = (registry_resolution(branch), &branch.selected_version) {
            format!(
                "Registry checks selected {}@{} for {scope}",
                package(branch),
                safe(version)
            )
        } else if any_project && count == 1 {
            format!("The release {}", request(branch))
        } else {
            format!("The release {} as {scope}", request(branch))
        };
    Some(match problem {
        Some(problem) => {
            CompactAddition::Problem(format!("{summary}. {}", problem.explain(branch)))
        }
        None => CompactAddition::Description(summary),
    })
}

pub(super) fn search(detail: &AddedDependency) -> (String, Vec<String>) {
    let path = safe(&detail.witness.source.path);
    let candidate = candidate(detail);
    if cargo_project_branch(&detail.branch) {
        let branch = &detail.branch;
        let summary = format!("{candidate} [{path}] was checked for a Cargo workspace edit.");
        let lines = cargo_lines(branch, &detail.witness.source.path, true).collect();
        return (summary, lines);
    }
    if go_project_branch(&detail.branch) {
        let summary = format!("{candidate} was checked against the Go module graph in {path}.");
        return (
            summary,
            go_changes(std::slice::from_ref(&detail.branch), &[]),
        );
    }
    let request = request(&detail.branch);
    let result = match search_problem(&detail.branch) {
        Some(SearchProblem::Affected(_)) => " An advisory affects a selected version.",
        Some(SearchProblem::Issue(issue))
            if issue.reason == "single_version_requirements_conflict" =>
        {
            " The checked versions conflict with dependency requirements."
        }
        Some(_) => " The service could not complete the checks for this request.",
        None => "",
    };
    let summary = format!(
        "{candidate} [{path}] {request}{}.{result}",
        role(&detail.branch)
    );
    (summary, lines(&detail.branch).collect())
}

pub(super) fn compact_search(detail: &AddedDependency) -> Option<String> {
    let branch = &detail.branch;
    if go_project_branch(branch) {
        let problems = problem_lines(branch).collect::<Vec<_>>();
        let source = safe(&detail.witness.source.path);
        return (!problems.is_empty())
            .then(|| format!("{} in {source}. {}", candidate(detail), problems.join(" ")));
    }
    let problem = search_problem(branch)?;
    if cargo_project_branch(branch) {
        let path = safe(&detail.witness.source.path);
        let evidence = match problem {
            SearchProblem::Issue(issue) if issue.operation == "cargo_project" => {
                cargo::issue_lines(issue).join(" ")
            }
            _ => cargo::addition(branch, &detail.witness.source.path, true)
                .into_iter()
                .chain(std::iter::once(problem.explain(branch)))
                .collect::<Vec<_>>()
                .join(" "),
        };
        return Some(format!("{} [{path}]. {evidence}", candidate(detail)));
    }
    let obstacle = problem.explain(branch);
    Some(format!(
        "{} {}{}. {obstacle}",
        candidate(detail),
        request(branch),
        role(branch),
    ))
}

fn candidate(detail: &AddedDependency) -> String {
    detail.witness.coordinate.as_ref().map_or_else(
        || "A candidate whose release was not supplied".into(),
        |c| format!("Candidate {}", safe(&c.to_string())),
    )
}

enum SearchProblem<'a> {
    Affected(&'a CheckedCoordinate),
    Issue(&'a Issue),
    Unchecked(&'a CheckedCoordinate),
}

impl SearchProblem<'_> {
    fn explain(&self, branch: &Branch) -> String {
        match self {
            Self::Affected(checked) | Self::Unchecked(checked) => advisory_check(checked),
            Self::Issue(issue) if issue.reason == PYTHON_OVERRIDE => {
                issue_lines(issue, branch.into()).join(" ")
            }
            Self::Issue(issue) => issue_summary(issue, branch.into()),
        }
    }
}

fn search_problem(branch: &Branch) -> Option<SearchProblem<'_>> {
    branch
        .coordinates
        .iter()
        .find(|c| c.advisory_status == "affected")
        .map(SearchProblem::Affected)
        .or_else(|| {
            branch
                .issues
                .iter()
                .find(|i| i.reason == "single_version_requirements_conflict")
                .or_else(|| branch.issues.first())
                .map(SearchProblem::Issue)
        })
        .or_else(|| {
            branch
                .coordinates
                .iter()
                .find(|c| c.advisory_status != "non_affecting")
                .map(SearchProblem::Unchecked)
        })
}

pub(super) fn has_problem(branch: &Branch) -> bool {
    search_problem(branch).is_some()
}

fn request(branch: &Branch) -> String {
    request_requirement(
        Some(&branch.authored_name),
        branch.requested_requirement.as_deref(),
        &branch.requirement_status,
    )
}

fn registry_resolution(branch: &Branch) -> bool {
    branch.selection_basis == "registry_resolution"
}

fn project_resolution(branch: &Branch) -> bool {
    branch.selection_basis == "project_resolution"
}

pub(super) fn installer_note(branches: &[Branch], pending: &mut bool) -> Option<String> {
    if !*pending || !branches.iter().any(registry_resolution) {
        return None;
    }
    *pending = false;
    Some("The project installer may select different package copies or apply different policy than these registry checks.".into())
}

fn selection(branch: &Branch) -> String {
    let package = package(branch);
    if project_resolution(branch) {
        return branch.selected_version.as_ref().map_or_else(
            || format!("The project check did not select a version for {package}."),
            |version| format!("The project check used {package}@{}.", safe(version)),
        );
    }
    match (registry_resolution(branch), &branch.selected_version) {
        (true, Some(version)) => {
            format!("The registry checks selected {package}@{}.", safe(version))
        }
        (true, None) => format!("The registry checks did not select a version for {package}."),
        (false, Some(version)) => format!(
            "The selected version is {package}@{}. Scan cannot explain the selection basis.",
            safe(version)
        ),
        (false, None) => format!(
            "No version was selected for {package}. Scan cannot explain the selection basis."
        ),
    }
}

fn lines(branch: &Branch) -> impl Iterator<Item = String> + '_ {
    std::iter::once(selection(branch))
        .chain(non_affecting(&branch.coordinates))
        .chain(problem_lines(branch))
}

pub(super) fn problem_lines(branch: &Branch) -> impl Iterator<Item = String> + '_ {
    branch
        .coordinates
        .iter()
        .filter(move |checked| needs_advisory_line(checked, &branch.issues))
        .map(advisory_check)
        .chain(
            branch
                .issues
                .iter()
                .filter(move |issue| !reported_by_advisory_check(issue, &branch.coordinates))
                .flat_map(move |issue| issue_lines(issue, branch.into())),
        )
}

pub(super) fn branch_issues<'a>(
    branch: &'a Branch,
    causes: &'a [crate::api::audit::remediation::decisions::Cause],
) -> impl Iterator<Item = String> + 'a {
    branch
        .issues
        .iter()
        .filter(move |issue| {
            let advisory = issue.reason == "added_coordinate_affected"
                && reported_by_advisory_check(issue, &branch.coordinates);
            !(advisory
                || causes.iter().any(|cause| {
                    cause
                        .witness
                        .get("issue")
                        .and_then(|value| serde_json::from_value::<Issue>(value.clone()).ok())
                        .as_ref()
                        == Some(issue)
                }))
        })
        .flat_map(move |issue| {
            let repeated_summary = issue.operation == "advisories"
                && issue.reason == "source_incomplete"
                && issue.http_status.is_none()
                && issue
                    .requested_requirement
                    .iter()
                    .flatten()
                    .next()
                    .is_none()
                && issue.requirement_status.is_none()
                && causes.iter().any(|cause| same_advisory_cause(issue, cause));
            issue_lines(issue, branch.into())
                .into_iter()
                .skip(usize::from(repeated_summary))
        })
}

fn same_advisory_cause(
    issue: &Issue,
    cause: &crate::api::audit::remediation::decisions::Cause,
) -> bool {
    use crate::api::audit::wire::Coordinate;
    cause.operation == issue.operation
        && cause.reason == issue.reason
        && cause
            .witness
            .get("coordinate")
            .and_then(|value| serde_json::from_value::<Coordinate>(value.clone()).ok())
            .is_some_and(|coordinate| issue.coordinate.as_ref() == Some(&coordinate))
}

fn needs_advisory_line(checked: &CheckedCoordinate, issues: &[Issue]) -> bool {
    match checked.advisory_status.as_str() {
        "non_affecting" => false,
        "unknown" => !issues.iter().any(|issue| {
            issue.operation == "advisories"
                && issue.coordinate.as_ref() == Some(&checked.coordinate)
        }),
        _ => true,
    }
}

fn non_affecting(coordinates: &[CheckedCoordinate]) -> Option<String> {
    let checked = coordinates
        .iter()
        .filter(|checked| checked.advisory_status == "non_affecting")
        .map(|checked| safe(&checked.coordinate.to_string()))
        .collect::<Vec<_>>();
    (!checked.is_empty())
        .then(|| format!("No affecting advisories found for {}.", checked.join(", ")))
}

fn advisory_check(checked: &CheckedCoordinate) -> String {
    let coordinate = safe(&checked.coordinate.to_string());
    let result = match checked.advisory_status.as_str() {
        "affected" if !checked.advisory_ids.is_empty() => {
            format!(
                "found applicable advisories ({})",
                list(&checked.advisory_ids)
            )
        }
        "affected" => "found an affecting advisory. The service supplied no advisory ID".into(),
        "unknown" => "could not determine which advisories apply".into(),
        "unsupported" => "could not run because advisory checks do not cover this registry".into(),
        _ => "returned a result Scan cannot interpret. See JSON for the reported result".into(),
    };
    format!("Advisory check for {coordinate} {result}.")
}

fn reported_by_advisory_check(issue: &Issue, coordinates: &[CheckedCoordinate]) -> bool {
    let status = match issue.reason.as_str() {
        "added_coordinate_affected" => "affected",
        "advisory_registry_not_covered" => "unsupported",
        _ => return false,
    };
    issue.coordinate.as_ref().is_some_and(|coordinate| {
        coordinates
            .iter()
            .any(|checked| &checked.coordinate == coordinate && checked.advisory_status == status)
    })
}

#[derive(Clone, Copy)]
pub(super) struct IssueSubject<'a> {
    pub registry: Option<&'a str>,
    pub name: &'a str,
    pub selected_version: Option<&'a str>,
}

impl<'a> From<&'a Branch> for IssueSubject<'a> {
    fn from(branch: &'a Branch) -> Self {
        Self {
            registry: Some(&branch.registry),
            name: &branch.name,
            selected_version: branch.selected_version.as_deref(),
        }
    }
}

pub(super) fn issue_lines(issue: &Issue, branch: IssueSubject<'_>) -> Vec<String> {
    if issue.operation == "cargo_project" {
        return cargo::issue_lines(issue);
    }
    let mut lines = vec![issue_summary(issue, branch)];
    if issue.operation == "go_project" {
        lines.extend(go::issue_details(issue));
        return lines;
    }
    if issue.reason != UV_UNVERIFIED {
        version_conflict(issue, &mut lines);
    }
    if issue.reason == PYTHON_OVERRIDE {
        lines.extend(partial_override_input(issue));
    }
    activation_input(issue, &mut lines);
    lines
}

fn issue_summary(issue: &Issue, branch: IssueSubject<'_>) -> String {
    match issue.reason.as_str() {
        UV_UNVERIFIED => return project_verification::uv_note(issue.path.as_deref()),
        PYTHON_OVERRIDE => return python_override(issue),
        _ => {}
    }
    let operation = match issue.operation.as_str() {
        "catalog" => "Registry version catalog lookup",
        "selection" => "Registry version selection",
        "release" => "Release metadata lookup",
        "closure" => "Dependency check",
        "advisories" => "Advisory check",
        "go_project" => "Go module graph check",
        "python_project" => "Python project dependency check",
        _ => "Check the service did not identify in terms Scan recognizes",
    };
    let input = issue_input(issue, branch);
    issue_message(operation, &input, &cause(issue), issue.http_status)
}

fn python_override(issue: &Issue) -> String {
    let candidate = issue.coordinate.as_ref().map_or_else(
        || {
            issue
                .name
                .as_deref()
                .map_or_else(|| "A package".into(), safe)
        },
        |candidate| format!("{} {}", safe(&candidate.name), safe(&candidate.version)),
    );
    let owner = issue.owner.as_ref().and_then(Option::as_deref);
    let requirement = issue
        .requested_requirement
        .as_ref()
        .and_then(Option::as_deref);
    let request = match (owner, requirement) {
        (Some(owner), Some(requirement)) => {
            format!("{}'s requirement {}", safe(owner), safe(requirement))
        }
        _ => "a requirement".into(),
    };
    format!(
        "{candidate} does not meet {request} in the combination GitHits checked, and GitHits found no override that allows it."
    )
}

fn partial_override_input(issue: &Issue) -> Option<String> {
    match (
        issue.owner.as_ref().and_then(Option::as_deref),
        issue
            .requested_requirement
            .as_ref()
            .and_then(Option::as_deref),
    ) {
        (None, Some(requirement)) => Some(format!("Recorded requirement: {}.", safe(requirement))),
        (Some(owner), None) => Some(format!("Recorded requester: {}.", safe(owner))),
        _ => None,
    }
}

fn issue_message(operation: &str, input: &str, cause: &str, http_status: Option<u16>) -> String {
    http_status.map_or_else(
        || format!("{operation} for {input} — {cause}."),
        |status| format!("{operation} for {input} — {cause} (HTTP {status})."),
    )
}

fn issue_input(issue: &Issue, branch: IssueSubject<'_>) -> String {
    if issue.operation == "go_project" {
        return go::issue_input(issue, branch.name);
    }
    let declaring_release = issue.owner.as_ref().and_then(Option::as_deref);
    let input = match (&issue.coordinate, declaring_release, &issue.name) {
        (Some(coordinate), _, _) => safe(&coordinate.to_string()),
        (None, Some(owner), Some(name)) => format!("{} requesting {}", safe(owner), safe(name)),
        (None, Some(owner), None) => safe(owner),
        (None, None, Some(name)) => {
            issue_package(issue.registry.as_deref().or(branch.registry), name)
        }
        (None, None, None) => branch_input(branch, &issue.operation),
    };
    let requirement = issue
        .requested_requirement
        .as_ref()
        .and_then(Option::as_deref);
    match (requirement, issue.requirement_status.as_deref()) {
        (Some(text), None | Some("recorded")) => format!("{input} {}", safe(text)),
        (Some(text), Some(status)) => {
            format!(
                "{input} {} (requirement {})",
                safe(text),
                requirement_status(status)
            )
        }
        (None, Some(status)) => format!("{input} (requirement {})", requirement_status(status)),
        (None, None) => input,
    }
}

fn branch_input(branch: IssueSubject<'_>, operation: &str) -> String {
    let package = issue_package(branch.registry, branch.name);
    if matches!(operation, "release" | "advisories")
        && let Some(version) = branch.selected_version
    {
        return format!("{package}@{}", safe(version));
    }
    package
}

fn issue_package(registry: Option<&str>, name: &str) -> String {
    registry.map_or_else(
        || safe(name),
        |registry| format!("{}:{}", safe(registry), safe(name)),
    )
}

fn package(branch: &Branch) -> String {
    format!("{}:{}", safe(&branch.registry), safe(&branch.name))
}

fn version_conflict(issue: &Issue, lines: &mut Vec<String>) {
    let package = issue
        .name
        .as_deref()
        .map_or_else(String::new, |name| format!("{} ", safe(name)));
    for (label, versions) in [
        ("The upgrade check selected", &issue.selected_versions),
        ("The project keeps", &issue.represented_versions),
    ] {
        if let Some(versions) = versions.as_ref().filter(|v| !v.is_empty()) {
            lines.push(format!("{label} {package}{}.", list(versions)));
        }
    }
    if let Some(requirements) = issue.requirements.as_ref().filter(|r| !r.is_empty()) {
        let requirements = requirements
            .iter()
            .map(|r| r.as_deref().map_or_else(|| "text unavailable".into(), safe))
            .collect::<Vec<_>>()
            .join(", ");
        lines.push(format!("The conflicting requirements were {requirements}."));
    }
}

fn activation_input(issue: &Issue, lines: &mut Vec<String>) {
    if let Some(group) = &issue.feature {
        lines.push(format!(
            "The declaring crate's Cargo feature group {} affects whether this dependency is enabled.",
            safe(group)
        ));
    }
    if let Some(features) = &issue.requested_features {
        lines.push(if features.is_empty() {
            "The declaration requested no explicit Cargo features.".into()
        } else {
            format!(
                "The declaration requested Cargo features {}.",
                list(features)
            )
        });
    }
    if let Some(defaults) = issue.default_features {
        let setting = if defaults { "enabled" } else { "disabled" };
        lines.push(format!("The declaration {setting} Cargo default features."));
    }
    if let Some(marker) = &issue.marker {
        lines.push(format!("The declared Python marker is {}.", safe(marker)));
    }
    if let Some(extras) = issue.requested_extras.as_ref().filter(|e| !e.is_empty()) {
        lines.push(format!(
            "The declaration requested Python extras {}.",
            list(extras)
        ));
    }
}

fn cause(issue: &Issue) -> String {
    match issue.reason.as_str() {
        "package_not_found" => "the registry did not find the package",
        "not_found" => "the registry did not find the requested metadata",
        "registry_http_error" => "the registry returned an HTTP error",
        "registry_returned_unclassified_error" => "the registry returned an unclassified error",
        "transport_error" => "the registry connection failed",
        "timeout" | "page_timeout" | "cumulative_timeout" => "the registry lookup timed out",
        "rate_limited" => "the registry rate limit was reached",
        "rate_limit_rejected" => "the registry lookup was rejected because of a rate limit",
        "rate_limit_timeout" => "the registry lookup timed out while waiting for the rate limit",
        "invalid_response" => "the registry response could not be used",
        "no_matching_version" => "no published version matched the requirement",
        "invalid_constraint" => "the registry could not interpret the requirement",
        "unknown_dist_tag" => "the registry did not have the requested distribution tag",
        "no_versions_found" => "the registry supplied no versions",
        "no_supported_versions" => "the registry supplied no supported versions",
        "selected_release_row_missing" => "no metadata was returned for the selected release",
        "dependency_list_unavailable" => {
            "the dependency list was unavailable, so its dependencies could not be fully checked"
        }
        "single_version_requirements_conflict"
            if issue
                .represented_versions
                .as_ref()
                .is_some_and(|v| !v.is_empty()) =>
        {
            "none of the versions retained for the project satisfied all of the requirements"
        }
        "single_version_requirements_conflict" => {
            "none of the registry-selected versions satisfied all of the requirements"
        }
        "added_coordinate_affected" => "an advisory affects this version",
        "advisory_registry_not_covered" => "advisory checks do not cover this registry",
        "closure_deadline" => "the transitive request was pending when the time limit was reached",
        "added_dependency_deadline_before_start" => {
            "the time limit was reached before the check started"
        }
        "added_dependency_operation_timed_out" => "the check timed out",
        "added_dependency_operation_exited" => "the check stopped without returning a result",
        "pub_workspace_selection_required" => "selection requires the project's Pub workspace",
        "maven_project_mediation_required" => {
            "selection requires Maven's project-level version rules"
        }
        "no_registry_consumer_projection" => {
            "the service could not determine dependencies for this registry"
        }
        "cargo_feature_graph_missing" => "the Cargo feature graph was unavailable",
        "cargo_feature_graph_lookup_failed" => "the Cargo feature graph lookup failed",
        "cargo_feature_graph_lookup_deadline" => {
            "the Cargo feature graph was not retrieved before the time limit"
        }
        "cargo_feature_name_filtered" => {
            "the manifest capture omitted a requested Cargo feature name"
        }
        "python_transitive_extras_not_applied" => {
            "the transitive Python extras were not applied to this branch"
        }
        "python_extra_name_filtered" => {
            "the manifest capture omitted a requested Python extra name"
        }
        "python_extra_request_unrecorded" => {
            "the lockfile did not record which Python extras the incoming request enables"
        }
        reason => {
            return go::cause(reason)
                .or_else(|| known_cause(reason))
                .map_or_else(|| reported_reason(reason), str::to_owned);
        }
    }
    .into()
}

#[cfg(test)]
mod tests;
