//! Explanations of whole-search obstacles, never selected-action verdicts.
use super::{
    remediation::{owner, request_requirement},
    safe,
};
use crate::api::audit::remediation::{
    reasons::Request,
    request_checks::Clause,
    search::{
        Detail, Unavailable,
        witness::{SearchWitness, Source},
    },
};
use crate::commands::audit::view::remediation::Record;
use serde::Serialize;
use std::cmp::Reverse;
use std::collections::BTreeSet;
use std::fmt::Write as _;

mod decision;
pub(in crate::commands::audit) use decision::{Decision, Section, compact_sections, sections};
pub(in crate::commands::audit) use decision::{
    Requirement, actionable_candidates, candidate_advisories, candidate_advisory_ids,
    failed_joint_check, failed_joint_recovery, no_candidate_reason, requirement_key,
    unchecked_candidate_dependencies, unresolved_transitive,
};
pub(super) use decision::{has_action, native_checks, recommendation_checks, request_witness};

pub(super) const UNBOUND_REQUEST: &str =
    "a recorded requirement could not be linked to a locked copy";
pub(super) const INTRODUCTION_NOT_RECORDED: &str =
    "how the dependency was introduced is not recorded";

/// Use a source observation to name the requirement without attributing it to an owner.
/// When `combine_metadata` is true, present the missing link as an example of the broader
/// metadata gap that limited the upgrade search.
pub(super) fn unbound_request(record: &Record, combine_metadata: bool) -> Option<String> {
    let observation = record.search_details.iter().flatten().find_map(|detail| {
        let Detail::Unavailable(detail) = detail else {
            return None;
        };
        let observation = detail.witness.observation.as_ref()?;
        (detail.operation == "source"
            && observation.status == "unbound_request"
            && detail
                .reasons
                .iter()
                .any(|reason| reason == "unbound_request"))
        .then_some(observation)
    })?;
    let request = request_requirement(
        Some(&observation.name),
        observation.requested_requirement.as_deref(),
        &observation.requirement_status,
    );
    let path = safe(&observation.path);
    Some(if combine_metadata {
        format!(
            "Missing dependency information limited the upgrade search, including a declaration in {path} that {request} and could not be linked to a locked copy."
        )
    } else {
        format!("A declaration in {path} {request}. The report could not link it to a locked copy.")
    })
}

/// An explanation associated with one detail in the matching fact record.
#[derive(Serialize)]
pub(in crate::commands::audit) struct Explanation {
    /// Position in that fact record's `search_details` array.
    pub search_detail_index: usize,
    /// The unavailable answer or observed work stop and its reported cause.
    pub summary: String,
    /// Supporting request, source and condition evidence, as plain text.
    pub details: Vec<String>,
}

pub(super) fn explain(record: &Record, installer_note_pending: &mut bool) -> Vec<Explanation> {
    record
        .search_details
        .iter()
        .flatten()
        .enumerate()
        .map(|(index, detail)| explanation(index, detail, installer_note_pending))
        .collect()
}

pub(super) fn compact_obstacle(record: &Record, explanations: &[Explanation]) -> Option<String> {
    let details = record.search_details.iter().flatten();
    if let Some(example) = details
        .clone()
        .find_map(|detail| candidate_request_example(record, detail))
    {
        return Some(example);
    }

    explanations
        .iter()
        .zip(details)
        .filter_map(|(explanation, detail)| {
            let (explained, scoped) = match detail {
                Detail::Unavailable(d) => (
                    operation_label(&d.operation).is_some()
                        && d.reasons.iter().any(|reason| known_cause(reason).is_some()),
                    !matches!(subject(&d.witness, Some(&d.operation)), Subject::None),
                ),
                Detail::Stopped(d)
                    if super::remediation::search_only_limit(&d.reason)
                        && record.limitations.contains(&d.reason) =>
                {
                    return None;
                }
                Detail::Stopped(d) => (
                    stage_label(&d.stage).is_some() && known_cause(&d.reason).is_some(),
                    !matches!(subject(&d.witness, None), Subject::None),
                ),
                Detail::AddedDependency(d) => {
                    let text = super::added::compact_search(d)?;
                    return Some((
                        (true, true, Reverse(explanation.search_detail_index)),
                        text.into(),
                    ));
                }
                // Exact rejected actions are shown separately with their full scopes.
                Detail::ProjectVerification(_) => return None,
                Detail::Unrecognized { .. } => (false, false),
            };
            Some((
                (explained, scoped, Reverse(explanation.search_detail_index)),
                std::borrow::Cow::Borrowed(explanation.summary.as_str()),
            ))
        })
        .max_by_key(|(priority, _)| *priority)
        .map(|(_, text)| text.into_owned())
}

// A Go candidate search can remain incomplete alongside a fully checked edit.
pub(super) fn go_obstacles(record: &Record, explanations: &[Explanation]) -> Vec<String> {
    if !record.subject.starts_with("go:") {
        return Vec::new();
    }
    let mut seen = BTreeSet::new();
    record
        .search_details
        .iter()
        .flatten()
        .zip(explanations)
        .filter_map(|(detail, explanation)| match detail {
            Detail::AddedDependency(detail) => super::added::compact_search(detail),
            Detail::Stopped(_) | Detail::Unavailable(_) => Some(
                std::iter::once(explanation.summary.as_str())
                    .chain(explanation.details.iter().map(String::as_str))
                    .collect::<Vec<_>>()
                    .join(" "),
            ),
            Detail::ProjectVerification(_) | Detail::Unrecognized { .. } => None,
        })
        .filter(|text| seen.insert(text.clone()))
        .map(|text| format!("Upgrade search — {text}"))
        .collect()
}

/// Retain a legacy Cargo diagnostic associated with the exact displayed release.
pub(super) fn cargo_search_diagnostic(record: &Record) -> Option<String> {
    record.search_details.iter().flatten().find_map(|detail| {
        let Detail::AddedDependency(detail) = detail else {
            return None;
        };
        let candidate = detail.witness.coordinate.as_ref()?;
        (super::added::cargo_project_branch(&detail.branch)
            && detail
                .branch
                .issues
                .iter()
                .any(|issue| issue.operation == "cargo_project")
            && record.changes.iter().any(|change| {
                let change = &change.data;
                change.matches_target(candidate)
                    && change.paths.contains(&detail.witness.source.path)
            }))
        .then(|| super::added::compact_search(detail))
        .flatten()
    })
}

// Prefer a check of the displayed release and the same recorded blocker. A
// package name alone could match a different version, requester or lockfile.
fn candidate_request_example(record: &Record, detail: &Detail) -> Option<String> {
    let Detail::Unavailable(detail) = detail else {
        return None;
    };
    if detail.operation != "membership" {
        return None;
    }
    detail
        .witness
        .request_checks
        .iter()
        .flatten()
        .filter(|check| {
            record
                .changes
                .iter()
                .any(|change| change.data.matches_target(&check.target))
        })
        .flat_map(|check| check.clauses.iter().map(|clause| (&check.target, clause)))
        .filter(|(_, clause)| identifies_blocker(record, &clause.request))
        .find_map(|(target, clause)| candidate_clause_example(detail, target, clause))
}

fn identifies_blocker(record: &Record, request: &Request) -> bool {
    request.dependency_name.is_some()
        && record.blockers().iter().any(|blocker| {
            blocker.owner.name == request.owner.name
                && blocker.owner.version == request.owner.version
                && blocker.path == request.path
                && blocker.dependency_name == request.dependency_name
                && blocker.requested_requirement == request.requested_requirement
                && blocker.kind == request.kind
                && blocker.basis == request.basis
        })
}

fn candidate_clause_example(
    detail: &Unavailable,
    target: &crate::api::audit::wire::Coordinate,
    clause: &Clause,
) -> Option<String> {
    let membership = &clause.effective_membership;
    let reason = membership.reason.as_ref()?;
    if membership.status != "unchecked" || !detail.reasons.contains(reason) {
        return None;
    }
    known_cause(reason)?;
    if reason == "native_applicability_not_checked" && clause.participation.status == "conditional"
    {
        return Some(format!(
            "While checking {}, the service could not verify whether this conditional requirement applies. {}.",
            safe(&target.to_string()),
            request_text(&clause.request),
        ));
    }
    Some(request_clause(clause, target))
}

fn explanation(index: usize, detail: &Detail, installer_note_pending: &mut bool) -> Explanation {
    let (summary, details) = match detail {
        Detail::Unavailable(d) => unavailable(&d.operation, &d.reasons, &d.witness, None),
        Detail::Stopped(d) => (
            stopped(&d.stage, &d.reason, &d.witness),
            context(&d.witness, subject(&d.witness, None)),
        ),
        Detail::AddedDependency(d) => {
            let (summary, mut details) = super::added::search(d);
            details.extend(super::added::installer_note(
                std::slice::from_ref(&d.branch),
                installer_note_pending,
            ));
            (summary, details)
        }
        Detail::ProjectVerification(d) => super::project_verification::rejected(d),
        Detail::Unrecognized { .. } => (
            "Scan cannot interpret this search detail; its kind is not supported by this version."
                .into(),
            Vec::new(),
        ),
    };
    Explanation {
        search_detail_index: index,
        summary,
        details,
    }
}

pub(super) fn retention(record: &Record) -> Option<String> {
    match record.search_detail_status.as_deref() {
        None if record.checks.parent_search == "limited" => Some("This report does not include detailed search explanations for the incomplete upgrade search.".into()),
        None | Some("retained") => None,
        Some("not_retained") => Some("Search explanations were omitted from this report.".into()),
        Some(_) => Some("Scan cannot interpret whether this report retained its search explanations; see JSON for the supplied status.".into()),
    }
}

fn operation_label(operation: &str) -> Option<&'static str> {
    Some(match operation {
        "source" => "Dependency source",
        "catalog" => "Available package versions",
        "release" => "Release metadata",
        "inventory" => "Dependency list",
        "boundary" => "Dependency relationship",
        "request" => "Dependency requirement",
        "membership" => "Requirement comparison",
        "advisories" => "Advisory applicability",
        "ordering" => "Version comparison",
        "maven_policy" => "Maven dependency requirement",
        "go_project" => "Go module graph check",
        "python_project" => "Python project dependency check",
        "composer_advisory" => "Composer advisory policy",
        "composer_platform" => "Composer platform requirements",
        _ => return None,
    })
}

fn unavailable(
    operation: &str,
    reasons: &[String],
    w: &SearchWitness,
    cve: Option<&str>,
) -> (String, Vec<String>) {
    if let [reason] = reasons
        && reason == super::project_verification::UV_UNVERIFIED
    {
        let paths = w
            .source
            .iter()
            .map(|source| source.path.as_str())
            .chain(w.paths.iter().flatten().map(String::as_str));
        return (
            super::project_verification::uv_note(paths),
            context(w, Subject::None),
        );
    }
    if let [reason] = reasons
        && let Some(mut message) = unavailable_sentence(reason, w, cve)
    {
        if operation == "release"
            && let Some(acquisition) = w.acquisition.as_deref()
            && acquisition != reason
            && !(reason == "target_release_identity_mismatch"
                && acquisition == "release_row_unsuitable")
        {
            let _ = write!(message, " Release lookup: {}.", cause(acquisition));
        }
        let scope = match (reason.as_str(), subject(w, Some(operation))) {
            ("target_release_identity_mismatch", scope @ Subject::Source(input)) => {
                let _ = write!(message, " Source: {}.", source(input));
                scope
            }
            _ => Subject::None,
        };
        return (message, context(w, scope));
    }
    let scope = subject(w, Some(operation));
    let details = context(w, scope);
    let Some(check) = operation_label(operation) else {
        let summary = format!(
            "Scan cannot identify which check failed{}: {}. See JSON for the operation and reasons.",
            subject(w, None).text(),
            reasons
                .iter()
                .map(|r| cause(r))
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect::<Vec<_>>()
                .join("; ")
        );
        return (summary, details);
    };
    let causes = reasons
        .iter()
        .map(|r| incomplete_cause(r))
        .chain(
            w.acquisition
                .iter()
                .filter(|_| operation == "release")
                .map(|r| incomplete_cause(r)),
        )
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>()
        .join("; ");
    (format!("{check}{}: {causes}.", scope.text()), details)
}

fn stage_label(stage: &str) -> Option<&'static str> {
    Some(match stage {
        "inventory" => "Checking dependency metadata",
        "candidate_search" => "Checking upgrade candidates",
        "leaf_evaluation" => "Checking candidate versions",
        "domain_construction" => "Collecting upgrade versions",
        "domain_sampling" => "Selecting upgrade versions",
        "domain_reservation" => "Allocating upgrade checks",
        "seed_admission" => "Starting upgrade combinations",
        "frontier_admission" => "Exploring upgrade combinations",
        "parent_evaluation" => "Checking upgrades",
        "remediation" => "Checking fix options",
        _ => return None,
    })
}

fn stopped(stage: &str, reason: &str, w: &SearchWitness) -> String {
    let Some(work) = stage_label(stage) else {
        return format!(
            "Scan cannot identify which part of the upgrade search stopped{}: {}. See JSON for the stage and reason.",
            subject(w, None).text(),
            cause(reason)
        );
    };
    let scope = match w.budget_scope.as_deref() {
        None | Some("shared" | "local") => "",
        _ => " Scan cannot interpret which searches the limit applies to; see JSON.",
    };
    format!(
        "{work}{}: {}.{scope}",
        subject(w, None).text(),
        incomplete_cause(reason)
    )
}

// Keep the selected subject with its context so renderers do not repeat it.
#[derive(Clone, Copy)]
enum Subject<'a> {
    Coordinate(&'a crate::api::audit::wire::Coordinate),
    Package(&'a crate::api::audit::remediation::search::witness::WitnessPackage),
    Versions(
        &'a crate::api::audit::wire::Coordinate,
        &'a crate::api::audit::wire::Coordinate,
    ),
    Request(&'a Request),
    Boundary(&'a crate::api::audit::remediation::search::witness::Boundary),
    Source(&'a Source),
    None,
}
impl Subject<'_> {
    fn text(self) -> String {
        match self {
            Self::Coordinate(c) => format!(" for {}", safe(&c.to_string())),
            Self::Package(p) => format!(" for {}:{}", safe(&p.registry), safe(&p.name)),
            Self::Versions(a, b) => {
                format!(" from {} to {}", safe(&a.to_string()), safe(&b.to_string()))
            }
            Self::Request(r) => format!(" for {}", request_text(r)),
            Self::Boundary(b) => format!(" from {} to {}", source(&b.from), source(&b.to)),
            Self::Source(s) => format!(" for {}", source(s)),
            Self::None => String::new(),
        }
    }
}
fn subject<'a>(w: &'a SearchWitness, operation: Option<&str>) -> Subject<'a> {
    if operation == Some("request")
        && let Some(r) = &w.request
    {
        return Subject::Request(r);
    }
    if operation == Some("ordering")
        && let (Some(a), Some(b)) = (&w.current, &w.target)
    {
        return Subject::Versions(a, b);
    }
    if let Some(Some(c)) = &w.coordinate {
        return Subject::Coordinate(c);
    }
    if let Some(p) = &w.package {
        return Subject::Package(p);
    }
    if let (Some(a), Some(b)) = (&w.current, &w.target) {
        return Subject::Versions(a, b);
    }
    if let Some(c) = &w.target {
        return Subject::Coordinate(c);
    }
    if let Some(r) = &w.request {
        return Subject::Request(r);
    }
    if let Some(b) = &w.boundary {
        return Subject::Boundary(b);
    }
    w.source.as_ref().map_or(Subject::None, Subject::Source)
}

fn unavailable_sentence(reason: &str, w: &SearchWitness, cve: Option<&str>) -> Option<String> {
    let package = || {
        w.coordinate
            .as_ref()
            .and_then(Option::as_ref)
            .or(w.target.as_ref())
            .map_or_else(
                || {
                    w.package.as_ref().map_or_else(
                        || "the candidate release".into(),
                        |package| safe(&package.name),
                    )
                },
                |release| format!("{} {}", safe(&release.name), safe(&release.version)),
            )
    };
    let record = || {
        cve.map_or_else(
            || "a CVE record".into(),
            |id| format!("the CVE record for {}", safe(id)),
        )
    };
    Some(match reason {
        "replacement_dependency_list_unknown" => format!(
            "GitHits could not read the complete dependency list of {}, so it could not check what that update would add or change.",
            package()
        ),
        "cve_status_unknown" => format!(
            "{} does not say clearly whether {} is affected.",
            super::capitalize(record()),
            package()
        ),
        "cve_outside_custom_rules" => format!(
            "The version rules in {} do not cover {}, so GitHits could not decide whether it is affected.",
            record(),
            package()
        ),
        "target_release_identity_mismatch" => format!(
            "The registry's data for {} did not match the requested release, so GitHits did not use it.",
            package()
        ),
        _ => return None,
    })
}

pub(super) fn reported_reason(value: &str) -> String {
    format!(
        "the service reported {}",
        safe(&value.replace(['_', '-'], " "))
    )
}

fn cause(value: &str) -> String {
    known_cause(value).map_or_else(|| reported_reason(value), str::to_owned)
}

fn incomplete_cause(value: &str) -> String {
    known_cause(value).map_or_else(
        || {
            format!(
                "the check could not be completed; {}",
                reported_reason(value)
            )
        },
        str::to_owned,
    )
}

pub(super) fn request_cause(value: &str) -> Option<&'static str> {
    match value {
        "request_binding_not_established" => {
            Some("the service could not establish which dependency this requirement applies to")
        }
        "source_selector" => {
            Some("the service could not verify this requirement from package versions alone")
        }
        _ => None,
    }
}

/// Limitations shared by upgrade planning, individual checks and added dependencies.
pub(super) fn planning_cause(value: &str) -> Option<&'static str> {
    Some(match value {
        "invalid_range" => {
            "the service could not evaluate an advisory’s range of affected versions"
        }
        "lookup_limit" => "metadata lookup limit reached",
        "not_expanded" => "transitive dependencies were not included",
        "cargo_virtual_workspace_policy_missing" => {
            "the required Cargo virtual workspace settings were unavailable"
        }
        "added_requirement_limit" => "the limit for selecting added dependencies was reached",
        "closure_request_limit" => {
            "the transitive request was pending when the request limit was reached"
        }
        "cargo_transitive_features_not_applied" => {
            "the transitive Cargo feature settings were not applied to this branch"
        }
        "cargo_feature_request_unrecorded" => {
            "the lockfile did not record which Cargo features the incoming request enables"
        }
        _ => return None,
    })
}

/// Both missing catalog observations and unavailable catalogs prevent version selection.
pub(super) fn catalog_unavailable(reason: &str) -> bool {
    matches!(reason, "catalog_observation_missing" | "catalog_not_held")
}

/// Keep release and workspace failures tied to their specific search witness.
/// Unlike general planning limits, these cannot be grouped by reason alone.
pub(super) fn upgrade_cause(value: &str) -> Option<&'static str> {
    Some(match value {
        reason if catalog_unavailable(reason) => "no version catalog was available",
        "source_not_assessed" => return crate::commands::evidence::reason(value),
        "cve_status_unknown" | "cve_outside_custom_rules" => {
            return crate::commands::evidence::cve_reason(value);
        }
        "cargo_workspace_policy_unsupported" => {
            "the service could not reproduce the Cargo workspace settings"
        }
        "selected_release_not_found" | "version_not_found" => {
            "the requested release could not be found"
        }
        "security_removed" => {
            "the registry withdrew the requested package or release for security reasons"
        }
        "registry_removed" => "the registry withdrew the requested package or release",
        "replacement_dependency_list_unknown" => {
            "GitHits could not read the complete dependency list of the candidate release"
        }
        "target_release_identity_mismatch" => {
            "the registry's data did not match the requested release"
        }
        "uv_recorded_project_unverified" => {
            "GitHits could not match the uv lockfile to its project file"
        }
        "python_override_policy_not_in_manifest" => {
            "a version did not meet a requirement in the combination GitHits checked, and GitHits found no override that allows it"
        }
        _ => return planning_cause(value),
    })
}

pub(super) fn known_cause(value: &str) -> Option<&'static str> {
    if let Some(reason) = upgrade_cause(value) {
        return Some(reason);
    }
    if let Some(reason) = crate::commands::evidence::reason(value) {
        return Some(reason);
    }
    if let Some(reason) = request_cause(value) {
        return Some(reason);
    }
    Some(match value {
        "unbound_request" => UNBOUND_REQUEST,
        "introduction_not_recorded" => INTRODUCTION_NOT_RECORDED,
        "new_dependency_not_checked" => "the service did not check a new dependency",
        "lookup_failed" => "lookup failed",
        "release_row_unavailable" => "no release metadata was available",
        "release_row_unsuitable" => "the available release metadata could not be used",
        "exact_release_lookup_timed_out" => "the registry lookup timed out",
        "exact_release_lookup_not_started" => {
            "the time limit expired before the registry lookup started"
        }
        "exact_metadata_authorization_deadline" => {
            "the time limit expired while checking access to release metadata"
        }
        "exact_stored_metadata_read_deadline" => {
            "the time limit expired while reading stored release metadata"
        }
        "exact_metadata_deadline_before_start" => {
            "the time limit expired before release metadata checking started"
        }
        "chunk_task_timeout" => "lookup timed out",
        "phase_deadline" | "planning_deadline" => "time limit reached",
        "parent_exact_lookup_limit" => "metadata lookup limit reached",
        "parent_candidate_limit" => "dependency upgrade check limit reached",
        "assignment_limit" => "upgrade combination check limit reached",
        "candidate_limit" | "candidate_check_limit" => "upgrade candidate check limit reached",
        "membership_limit" => "dependency requirement check limit reached",
        "output_limit" => "report size limit reached",
        "unsupported_selector" => "the requirement uses a selector this check cannot evaluate",
        "request_unavailable" => "the service did not provide a requirement assessment",
        "membership_unavailable" => "the service did not provide a requirement comparison",
        "native_applicability_not_checked" => {
            "whether the dependency requirement applies to this project was not checked"
        }
        _ => return None,
    })
}

fn source(source: &Source) -> String {
    source.coordinate.as_ref().map_or_else(
        || safe(&source.path),
        |c| format!("{} [{}]", safe(&c.to_string()), safe(&source.path)),
    )
}
fn request_text(r: &Request) -> String {
    format!(
        "{} {} [{}]",
        owner(&r.owner.name, r.owner.version.as_deref()),
        request_requirement(
            r.dependency_name.as_deref(),
            r.requested_requirement.as_deref(),
            &r.requirement_status
        ),
        safe(&r.path)
    )
}

fn context(w: &SearchWitness, subject: Subject<'_>) -> Vec<String> {
    let mut lines = Vec::new();
    if !matches!(subject, Subject::Request(_))
        && let Some(request) = &w.request
    {
        lines.push(request_text(request));
    }
    lines.extend(w.requests.iter().flatten().map(request_text));
    qualification(w, &mut lines);
    request_checks(w, &mut lines);
    if let Some(coverage) = &w.coverage {
        if coverage.status == "missing" {
            lines.push("The report contains no dependency inventory for this check.".into());
        }
        if coverage.complete == Some(false) && coverage.reasons.is_empty() {
            lines.push("The dependency list used for this check is incomplete.".into());
        }
        lines.extend(
            coverage
                .reasons
                .iter()
                .map(|r| format!("Dependency list: {}.", cause(r))),
        );
    }
    if let Some(policy) = &w.policy {
        lines.push(format!(
            "{} {}.",
            safe(&policy.name),
            request_requirement(
                None,
                policy.effective_requirement.as_deref(),
                &policy.effective_requirement_status
            )
        ));
        lines.extend(
            policy
                .diagnostics
                .iter()
                .map(|d| format!("{}: {}.", safe(&d.field), cause(&d.code))),
        );
    }
    lines.extend(w.declarations.iter().flatten().map(|d| {
        format!(
            "{} {}.",
            safe(&d.name),
            request_requirement(
                None,
                d.requested_requirement.as_deref(),
                &d.requirement_status
            )
        )
    }));
    if let Some(o) = &w.observation {
        lines.push(format!(
            "{} {} [{}].",
            safe(&o.name),
            request_requirement(
                None,
                o.requested_requirement.as_deref(),
                &o.requirement_status
            ),
            safe(&o.path)
        ));
    }
    if !matches!(subject, Subject::Boundary(_))
        && let Some(boundary) = &w.boundary
    {
        lines.push(format!(
            "Dependency relationship: {} → {}.",
            source(&boundary.from),
            source(&boundary.to)
        ));
    }
    if !matches!(subject, Subject::Versions(..))
        && let (Some(current), Some(target)) = (&w.current, &w.target)
    {
        lines.push(format!(
            "Versions compared: {} → {}.",
            safe(&current.to_string()),
            safe(&target.to_string())
        ));
    }
    if !matches!(subject, Subject::Source(_))
        && let Some(s) = &w.source
    {
        lines.push(format!("Source: {}.", source(s)));
    }
    lines.extend(
        w.paths
            .iter()
            .flatten()
            .map(|p| format!("Source: {}.", safe(p))),
    );
    let mut seen = BTreeSet::new();
    lines.retain(|l| seen.insert(l.clone()));
    lines
}
fn participation(value: &str, lines: &mut Vec<String>) {
    let message = match value {
        "required" => return,
        "conditional" => "This dependency request is conditional.",
        "unestablished" => concat!(
            "The report could not establish whether this dependency request ",
            "participates in the project."
        ),
        _ => concat!(
            "Scan cannot interpret the reported dependency participation; ",
            "see JSON for the supplied value."
        ),
    };
    lines.push(message.into());
}

fn qualification(w: &SearchWitness, lines: &mut Vec<String>) {
    if let Some(q) = &w.qualification {
        participation(&q.participation, lines);
        if q.binding == "possible" {
            lines.push(
                "The report did not establish the binding of this request to the dependency."
                    .into(),
            );
        }
        if q.capture == "unavailable" {
            lines.push("Complete request evidence was unavailable to this check.".into());
        }
        if q.capture == "filtered" {
            lines.push("Request evidence was filtered from the report.".into());
        }
        if let Some(message) = declaration_capture(&q.declaration_capture) {
            lines.push(message.into());
        }
        for c in &q.conditions {
            lines.push(c.expression.as_ref().map_or_else(
                || "The report does not include the dependency condition expression.".into(),
                |expression| format!("Recorded condition: {}. Its activation was not established by this search evidence.", safe(expression))));
        }
        lines.extend(
            q.policy_reasons
                .iter()
                .map(|r| format!("Requirement policy: {}.", cause(r))),
        );
    }
}

fn request_checks(w: &SearchWitness, lines: &mut Vec<String>) {
    for check in w.request_checks.iter().flatten() {
        let result = request_check_result(&check.result);
        lines.push(format!(
            "Requirement check for {}: {result}.",
            safe(&check.target.to_string())
        ));
        lines.extend(
            check
                .clauses
                .iter()
                .map(|c| request_clause(c, &check.target)),
        );
    }
}

pub(super) fn request_check_result(value: &str) -> &'static str {
    match value {
        "matched" => "requirements match",
        "blocked" => "this version conflicts with the recorded requirements",
        "unchecked" => "requirements were not fully compared",
        "preference_differs" => "dependency preferences differ",
        _ => "Scan cannot interpret the supplied requirement check result; see JSON",
    }
}

pub(super) fn request_clause(
    clause: &Clause,
    target: &crate::api::audit::wire::Coordinate,
) -> String {
    let m = &clause.effective_membership;
    let comparison = match (m.status.as_str(), m.strength.as_deref()) {
        ("matched", Some("required")) => "requirement matches",
        ("matched", Some("preference")) => "preference matches",
        ("mismatched", Some("required")) => "requirement excludes",
        ("mismatched", Some("preference")) => "preference differs from",
        ("unchecked", _) => "requirement was not compared with",
        _ => "Scan cannot interpret the supplied comparison with",
    };
    let qualifier = match clause.participation.status.as_str() {
        "required" => "",
        "conditional" => "; conditional request",
        "unestablished" => "; whether this request participates in the project was not established",
        _ => "; Scan cannot interpret the supplied request participation; see JSON",
    };
    let reason = m
        .reason
        .as_ref()
        .map(|r| format!(": {}", cause(r)))
        .unwrap_or_default();
    format!(
        "{}; {comparison} {}{reason}{qualifier}.",
        request_text(&clause.request),
        safe(&target.to_string())
    )
}

pub(super) fn declaration_capture(value: &str) -> Option<&'static str> {
    match value {
        "complete" => None,
        "incomplete" => Some("The dependency declarations for this request are incomplete."),
        "unavailable" => {
            Some("Dependency declarations for this request were unavailable to this check.")
        }
        _ => Some(concat!(
            "Scan cannot interpret whether dependency declarations were captured ",
            "for this request; see JSON."
        )),
    }
}
