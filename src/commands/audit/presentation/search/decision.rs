//! Compact report causes reuse the exact search witness and Go issue wording.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use serde_json::Value;

use super::super::project_verification::{self, PYTHON_OVERRIDE};
use crate::api::audit::remediation::{
    added::Issue, decisions::Cause, project_verification::Verification, reasons::Request,
};
use crate::api::audit::wire::Coordinate;
use crate::commands::audit::presentation::added::{IssueSubject, issue_lines};
use crate::commands::audit::view::View;
use crate::commands::audit::view::remediation::{
    Change, Finding, PathExplanation, Record, Remediation,
};

use super::{SearchWitness, context, owner, request_text, safe, stopped, subject, unavailable};

/// One observed check and the supplied evidence that supports it.
#[derive(Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::commands::audit) struct Decision {
    /// The check, its subject, and result.
    pub summary: String,
    /// Supporting inputs and any supplied next action.
    pub details: Vec<String>,
}

/// An unselected candidate or a scoped search limitation.
#[derive(Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::commands::audit) struct Section {
    /// Scope of this evidence.
    pub summary: String,
    /// Candidate edits, when the producer had a specific path.
    pub changes: Vec<String>,
    /// Decisive evidence in producer order.
    pub checks: Vec<Decision>,
    /// Project replay of the exact candidate changes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project_verification: Option<super::super::project_verification::Explanation>,
}

fn append_check(checks: &mut Vec<Decision>, cause: &Cause, check: Decision) {
    if cause.reason == PYTHON_OVERRIDE
        && let Some(existing) = checks
            .iter_mut()
            .find(|existing| existing.summary == check.summary)
    {
        let mut details = check.details;
        details.retain(|detail| !existing.details.contains(detail));
        existing.details.extend(details);
        return;
    }
    checks.push(check);
}

fn explain_check(cause: &Cause, concise: bool) -> Decision {
    let facts = Value::Object(cause.witness.clone());
    let witness = serde_json::from_value::<SearchWitness>(facts).unwrap_or_default();
    let (summary, mut details) = message(cause, &witness);
    if let Some(action) = next_action(&cause.next_action)
        && !(concise
            && matches!(
                cause.next_action.as_str(),
                "review_requirement" | "consider_another_release"
            ))
    {
        details.push(action.into());
    }
    Decision { summary, details }
}

fn message(cause: &Cause, witness: &SearchWitness) -> (String, Vec<String>) {
    if let Some(note) = project_verification::uv_cause_note(cause) {
        let subject = subject(witness, Some("python_project"));
        let mut details = vec![note];
        details.extend(context(witness, subject));
        return (
            format!(
                "The Python project check{} could not be completed.",
                subject.text()
            ),
            details,
        );
    }
    if let Some(message) = advisory_blocker(cause) {
        return (
            message,
            context(witness, subject(witness, Some("advisories"))),
        );
    }
    if let Some(issue) = cause.witness.get("issue")
        && let Ok(issue) = serde_json::from_value::<Issue>(issue.clone())
    {
        let mut lines = issue_lines(&issue, issue_subject(cause, witness)).into_iter();
        if let Some(summary) = lines.next() {
            return (summary, lines.collect());
        }
    }
    if cause.kind == "stopped" {
        return (
            stopped(&cause.operation, &cause.reason, witness),
            context(witness, subject(witness, None)),
        );
    }
    if cause.operation == "request"
        && let Some(message) = direct_request(cause)
    {
        return (message, Vec::new());
    }
    unavailable(
        &cause.operation,
        std::slice::from_ref(&cause.reason),
        witness,
        reported_cve(cause),
    )
}

fn reported_cve(cause: &Cause) -> Option<&str> {
    let id = cause.witness.get("advisory_id").or_else(|| {
        let [id] = cause.witness.get("advisory_ids")?.as_array()?.as_slice() else {
            return None;
        };
        Some(id)
    })?;
    id.as_str().filter(|id| id.starts_with("CVE-"))
}

fn issue_subject<'a>(cause: &'a Cause, witness: &'a SearchWitness) -> IssueSubject<'a> {
    let dependency = cause.witness.get("dependency");
    let field = |key| {
        dependency
            .and_then(|value| value.get(key))
            .and_then(Value::as_str)
    };
    let coordinate = witness.coordinate.as_ref().and_then(Option::as_ref);
    let package = witness
        .package
        .as_ref()
        .map(|p| (p.registry.as_str(), p.name.as_str()))
        .or_else(|| coordinate.map(|c| (c.registry.as_str(), c.name.as_str())));
    IssueSubject {
        registry: field("registry").or_else(|| package.map(|(registry, _)| registry)),
        name: field("name")
            .or_else(|| package.map(|(_, name)| name))
            .unwrap_or("the candidate dependency"),
        selected_version: field("selected_version"),
    }
}

fn direct_request(cause: &Cause) -> Option<String> {
    let result = match cause.reason.as_str() {
        "required_request_excludes_target" => "This requirement excludes the candidate.",
        "project_request_change" => "This project requirement needs an edit.",
        "checked_occurrence_changed_by_other_recommendation" => {
            "Another recommendation changes a dependency used by this check."
        }
        _ => return None,
    };
    let request = request_witness(cause)?;
    Some(format!("{result} {}.", request_text(&request)))
}

/// Read the exact requirement from the same witness used in decision text.
pub(in crate::commands::audit::presentation) fn request_witness(cause: &Cause) -> Option<Request> {
    serde_json::from_value(Value::Object(cause.witness.clone())).ok()
}

fn candidate_advisory(cause: &Cause) -> Option<(Coordinate, Vec<&str>)> {
    if !matches!(
        cause.reason.as_str(),
        "introduced_affected_release" | "added_coordinate_affected"
    ) {
        return None;
    }
    let evidence = cause
        .witness
        .get("issue")
        .and_then(Value::as_object)
        .unwrap_or(&cause.witness);
    let mut release: Coordinate =
        serde_json::from_value(evidence.get("coordinate")?.clone()).ok()?;
    if cause.reason == "introduced_affected_release"
        && let Some(version) = cause.witness.get("target_version").and_then(Value::as_str)
    {
        release.version = version.into();
    }
    let ids = evidence
        .get("advisory_ids")
        .and_then(Value::as_array)
        .and_then(|ids| ids.iter().map(Value::as_str).collect::<Option<_>>())
        .unwrap_or_default();
    Some((release, ids))
}

fn advisory_blocker(cause: &Cause) -> Option<String> {
    let (release, ids) = candidate_advisory(cause)?;
    let release = safe(&release.to_string());
    Some(if ids.is_empty() {
        format!("An advisory affects {release}. The service supplied no advisory ID.")
    } else {
        format!(
            "The advisory check for {release} found {}.",
            ids.into_iter().map(safe).collect::<Vec<_>>().join(", ")
        )
    })
}

fn blocking_request(cause: &Cause) -> Option<Request> {
    (cause.reason == "required_request_excludes_target")
        .then(|| request_witness(cause))
        .flatten()
}

fn candidate_owner<'a>(request: &Request, record: &'a Record) -> Option<&'a Change> {
    record.changes.iter().find(|c| {
        request.basis == "exact_parent"
            && c.data.name == request.owner.name
            && request.owner.version.as_deref() == Some(&c.data.target_version)
            && c.data.paths.contains(&request.path)
    })
}

/// A checked requirement excludes another release in the same assignment.
pub(in crate::commands::audit) fn failed_joint_check(record: &Record) -> Option<Decision> {
    if record.checks.requirements != "blocked" || record.changes.len() < 2 {
        return None;
    }
    let summary = record
        .request_checks
        .iter()
        .flatten()
        .filter(|check| {
            check.result == "blocked"
                && record.changes.iter().any(|change| {
                    change.data.matches_target(&check.target)
                        && change.data.paths.contains(&check.path)
                })
        })
        .flat_map(|check| check.clauses.iter().map(move |clause| (check, clause)))
        .find_map(|(check, clause)| {
            let request = &clause.request;
            if clause.participation.status != "required"
                || clause.effective_membership.status != "mismatched"
                || clause.effective_membership.strength.as_deref() != Some("required")
                || request.owner_role != "third_party"
                || request.path != check.path
            {
                return None;
            }
            let parent = &candidate_owner(request, record)?.data;
            if parent.registry != check.target.registry || parent.name == check.target.name {
                return None;
            }
            let range = safe(request.requested_requirement.as_deref()?);
            Some(format!(
                "Failed check: {} {} requires {} {range}, which excludes {} [{}].",
                safe(&parent.name),
                safe(&parent.target_version),
                safe(&check.target.name),
                safe(&check.target.version),
                safe(&check.path)
            ))
        })?;
    let details = record
        .causes
        .iter()
        .flatten()
        .filter(|cause| recovery_action(cause).is_some())
        .flat_map(|cause| {
            let check = native_decision(cause, record, None);
            std::iter::once(check.summary).chain(check.details)
        })
        .collect();
    Some(Decision { summary, details })
}

fn candidate_request(request: &Request, record: &Record) -> Option<String> {
    let name = request.dependency_name.as_deref()?;
    let range = request.requested_requirement.as_deref()?;
    let change = candidate_owner(request, record)?;
    let mut targets = record
        .changes
        .iter()
        .filter(|c| {
            c.data.registry == change.data.registry
                && c.data.name == name
                && c.data.paths.contains(&request.path)
        })
        .map(|c| &c.data.target_version);
    let installed = || {
        let mut locked = change
            .locked_dependencies
            .iter()
            .filter(|(path, coordinate)| path == &request.path && coordinate.name == name)
            .map(|(_, coordinate)| &coordinate.version);
        locked
            .next()
            .filter(|v| locked.all(|other| other == *v))
            .map(|v| format!(". The project has {}", safe(v)))
    };
    let known = targets
        .next()
        .map_or_else(installed, |first| {
            targets
                .all(|v| v == first)
                .then(|| format!(". This candidate sets it to {}", safe(first)))
        })
        .unwrap_or_default();
    Some(format!(
        "{} {} also needs {} {}{known} [{}].",
        safe(&change.data.name),
        safe(&change.data.target_version),
        safe(name),
        safe(range),
        safe(&request.path)
    ))
}

fn transitive_npm_request(request: &Request, record: &Record) -> bool {
    request.kind.eq_ignore_ascii_case("runtime")
        && request.owner_role == "third_party"
        && candidate_owner(request, record).is_some_and(|c| c.data.registry == "npm")
        && !record
            .changes
            .iter()
            .any(|change| Some(change.data.name.as_str()) == request.dependency_name.as_deref())
}

/// Candidate-only npm requirements that had no separate edit to act on.
pub(in crate::commands::audit) fn unresolved_transitive(record: &Record) -> usize {
    record
        .causes
        .iter()
        .flatten()
        .filter_map(blocking_request)
        .filter(|request| transitive_npm_request(request, record))
        .count()
}

fn affected(check: &crate::api::audit::remediation::added::CheckedCoordinate) -> bool {
    check.comparison_side.is_none() && check.advisory_status == "affected"
}

fn release_checks(
    record: &Record,
) -> impl Iterator<Item = &crate::api::audit::remediation::added::CheckedCoordinate> {
    record.advisory_checks.iter().chain(
        record
            .changes
            .iter()
            .flat_map(|change| change.data.added_dependencies.iter().flatten())
            .flat_map(|branch| &branch.coordinates),
    )
}

/// Distinct advisory IDs from the release checks and causes for the displayed records.
pub(in crate::commands::audit) fn candidate_advisory_ids<'a>(
    records: impl Iterator<Item = &'a Record>,
) -> BTreeMap<Coordinate, BTreeSet<&'a str>> {
    let mut releases = BTreeMap::<_, BTreeSet<_>>::new();
    for record in records {
        let checks = release_checks(record).filter(|c| affected(c)).map(|c| {
            (
                c.coordinate.clone(),
                c.advisory_ids.iter().map(String::as_str).collect(),
            )
        });
        let causes = record
            .causes
            .iter()
            .flatten()
            .filter_map(candidate_advisory);
        for (release, ids) in checks.chain(causes).filter(|(_, ids)| !ids.is_empty()) {
            releases.entry(release).or_default().extend(ids);
        }
    }
    releases
}

/// Give detailed output the complete advisory list without compact cross-references.
pub(in crate::commands::audit) fn candidate_advisories(record: &Record) -> Vec<String> {
    candidate_advisory_ids(std::iter::once(record))
        .into_iter()
        .map(|(release, ids)| {
            let written = ids.into_iter().map(safe).collect::<Vec<_>>().join(", ");
            format!(
                "{} {} is still affected by {written}.",
                safe(&release.name),
                safe(&release.version)
            )
        })
        .collect()
}

/// Exact requester, dependency and input for one blocking requirement.
pub(in crate::commands::audit) type Requirement = [String; 5];

/// Match project requests by manifest whether the evidence names the manifest or its lockfile.
pub(in crate::commands::audit) fn requirement_key(
    owner: &str,
    version: &str,
    package: &str,
    range: &str,
    path: &str,
) -> Requirement {
    use crate::catalog::{Owner, Role, classify, sibling_path};
    use std::path::Path;

    let mut key = [owner, version, package, range, path].map(str::to_owned);
    if owner.is_empty()
        && let Some(Role::Lockfile(Owner::Named(manifest))) =
            classify(Path::new(path)).map(|file| file.role)
    {
        key[4] = sibling_path(path, manifest);
    }
    key
}

fn requirement(request: &Request) -> Option<Requirement> {
    let owner = if request.owner_role == "project" {
        ""
    } else {
        &request.owner.name
    };
    let version = if owner.is_empty() {
        ""
    } else {
        request.owner.version.as_deref()?
    };
    Some(requirement_key(
        owner,
        version,
        request.dependency_name.as_deref()?,
        request.requested_requirement.as_deref()?,
        &request.path,
    ))
}

fn same_override(cause: &Cause, key: &Requirement) -> bool {
    let [owner, _, dependency, range, path] = key;
    let issue = cause.witness.get("issue");
    let field = |field| issue?.pointer(field)?.as_str();
    cause.reason == PYTHON_OVERRIDE
        && field("/owner") == Some(owner.as_str())
        && field("/coordinate/name") == Some(dependency.as_str())
        && field("/requested_requirement") == Some(range.as_str())
        && cause
            .witness
            .get("source")
            .and_then(|v| v.get("path"))
            .and_then(Value::as_str)
            == Some(path.as_str())
}

/// Compact checks retain distinct blocking requirements and group selector failures.
pub(in crate::commands::audit::presentation) fn native_checks(
    record: &Record,
    shared_uv: &BTreeMap<String, usize>,
    shown: &mut BTreeSet<Requirement>,
) -> (Vec<Decision>, bool) {
    let mut checks = Vec::new();
    let mut known_advisories =
        release_checks(record).any(|c| affected(c) && !c.advisory_ids.is_empty());
    let mut unchecked = Vec::new();
    let mut selectors = BTreeMap::<_, BTreeSet<_>>::new();
    let mut exclusions = Exclusions::new();
    let causes = record.causes.iter().flatten();
    let evidence: Vec<_> = causes
        .clone()
        .map(|cause| {
            let request = blocking_request(cause);
            let edit = (cause.reason == "project_request_change")
                .then(|| request_witness(cause))
                .flatten();
            let key = request.as_ref().or(edit.as_ref()).and_then(requirement);
            (cause, request, key)
        })
        .collect();
    let requirements: BTreeSet<_> = evidence
        .iter()
        .filter_map(|(_, _, key)| key.as_ref())
        .collect();
    for (cause, request, key) in &evidence {
        let affected = candidate_advisory(cause).is_some_and(|(_, ids)| !ids.is_empty());
        known_advisories |= affected;
        let recovery = recovery_action(cause).is_some();
        let shown_elsewhere = affected
            || cause.reason == "checked_occurrence_changed_by_other_recommendation"
            || requirements
                .iter()
                .filter(|key| same_override(cause, key))
                .count()
                == 1
            || project_verification::uv_cause_note(cause)
                .is_some_and(|note| shared_uv.contains_key(&note))
            || shared_uv_request(cause, shared_uv);
        if shown_elsewhere && !recovery {
            continue;
        }
        if let Some((dependency, path, owner)) = unrecorded_selector(cause) {
            selectors
                .entry((dependency, path))
                .or_default()
                .insert(owner);
            continue;
        }
        let repeated_request = key.as_ref().is_some_and(|key| shown.contains(key))
            || repeated_request_check(cause, record, shown)
            || cause.reason == "project_request_change"
                && request_witness(cause).is_some_and(|r| has_edit(record, &r));
        if repeated_request && !recovery {
            continue;
        }
        if !recovery
            && request
                .as_ref()
                .is_some_and(|r| transitive_npm_request(r, record))
        {
            shown.extend(key.iter().cloned());
            continue;
        }
        if let Some(requests) = unchecked_requests(cause) {
            unchecked.extend(requests);
            continue;
        }
        shown.extend(key.iter().cloned());
        if let Some((group, requester)) = request
            .as_ref()
            .and_then(|request| exclusion_group(record, cause, request))
        {
            exclusions
                .entry(group)
                .or_default()
                .push((checks.len(), requester));
        }
        append_check(
            &mut checks,
            cause,
            native_decision(cause, record, request.as_ref()),
        );
    }
    condense_exclusions(&mut checks, exclusions);
    checks.extend(
        selectors
            .into_iter()
            .map(|((dependency, path), owners)| Decision {
                summary: format!(
                    "GitHits could not evaluate the {} requirement of {} [{}].",
                    safe(&dependency),
                    super::super::list(&owners),
                    safe(&path)
                ),
                details: Vec::new(),
            }),
    );
    checks.extend(unchecked_decisions(unchecked));
    (checks, known_advisories)
}

fn repeated_request_check(cause: &Cause, record: &Record, shown: &BTreeSet<Requirement>) -> bool {
    use crate::api::audit::remediation::request_checks::RequestCheck;
    if cause.reason != "required_request_excludes_target" {
        return false;
    }
    let Some(checks) = cause
        .witness
        .get("request_checks")
        .and_then(|value| serde_json::from_value::<Vec<RequestCheck>>(value.clone()).ok())
    else {
        return false;
    };
    !checks.is_empty()
        && checks.iter().all(|check| {
            check.result == "blocked"
                && record.changes.iter().any(|change| {
                    change.data.matches_target(&check.target)
                        && change.data.paths.contains(&check.path)
                })
                && !check.clauses.is_empty()
                && check.clauses.iter().all(|clause| {
                    clause.participation.status == "required"
                        && clause.effective_membership.status == "mismatched"
                        && requirement(&clause.request).is_some_and(|key| shown.contains(&key))
                })
        })
}

fn unchecked_decisions(requests: Vec<UncheckedRequest>) -> impl Iterator<Item = Decision> {
    let mut grouped = BTreeMap::<_, BTreeSet<_>>::new();
    for (target, requester) in requests {
        grouped.entry(target).or_default().insert(requester);
    }
    grouped.into_iter().map(|((target, dependency, previous), requests)| {
        let current = previous.map_or_else(String::new, |coordinate| {
            format!(" (comparison from {})", safe(&coordinate.to_string()))
        });
        let subject = if requests.len() == 1 {
            format!("this {} requirement", safe(&dependency))
        } else {
            format!("these {} requirements", safe(&dependency))
        };
        let applies = if requests.len() == 1 { "applies" } else { "apply" };
        Decision {
            summary: format!(
                "GitHits did not check whether {subject} for {}{current} {applies} to your project: {}.",
                safe(&target.to_string()), requests.into_iter().collect::<Vec<_>>().join(", ")
            ),
            details: Vec::new(),
        }
    })
}

type ExclusionGroup<'a> = (&'a str, &'a str, &'a str, &'a str);
type Exclusions<'a> = BTreeMap<ExclusionGroup<'a>, Vec<(usize, String)>>;

fn exclusion_group<'a>(
    record: &'a Record,
    cause: &Cause,
    request: &'a Request,
) -> Option<(ExclusionGroup<'a>, String)> {
    if cause.next_action != "review_requirement"
        || request.owner_role != "third_party"
        || candidate_owner(request, record).is_some()
    {
        return None;
    }
    let name = request.dependency_name.as_deref()?;
    let range = request.requested_requirement.as_deref()?;
    let version = target(
        request,
        record
            .changes
            .iter()
            .filter(|change| change.data.paths.contains(&request.path))
            .map(|change| (&change.data.name, &change.data.target_version)),
    )?;
    let requester = owner(&request.owner.name, Some(request.owner.version.as_deref()?));
    Some(((name, range, version, &request.path), requester))
}

fn condense_exclusions(checks: &mut Vec<Decision>, groups: Exclusions<'_>) {
    let mut omitted = BTreeSet::new();
    for ((name, range, target, path), rows) in groups {
        let owners: BTreeSet<_> = rows.iter().map(|(_, owner)| owner).collect();
        let count = owners.len();
        if count <= 3 {
            continue;
        }
        let examples = owners
            .into_iter()
            .take(2)
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(" and ");
        let mut positions = rows.into_iter().map(|(position, _)| position);
        let Some(first) = positions.next() else {
            continue;
        };
        checks[first].summary = format!(
            "{count} packages, including {examples}, require {} {}, which excludes {} [{}]. \
             See --details for all requirements.",
            safe(name),
            safe(range),
            safe(target),
            safe(path)
        );
        omitted.extend(positions);
    }
    let mut index = 0;
    checks.retain(|_| {
        let keep = !omitted.contains(&index);
        index += 1;
        keep
    });
}

type UncheckedRequest = ((Coordinate, String, Option<Coordinate>), String);

fn unchecked_requests(cause: &Cause) -> Option<Vec<UncheckedRequest>> {
    use crate::api::audit::remediation::request_checks::{Clause, RequestCheck};

    fn request(
        check: &RequestCheck,
        clause: &Clause,
        witness: &SearchWitness,
    ) -> Option<UncheckedRequest> {
        if check.result != "unchecked"
            || clause.effective_membership.status != "unchecked"
            || clause.effective_membership.reason.as_deref()
                != Some("native_applicability_not_checked")
        {
            return None;
        }
        let boundary = witness.boundary.as_ref();
        let compared = witness.current.as_ref().zip(witness.target.as_ref());
        let bound_previous = boundary.and_then(|b| b.to.coordinate.as_ref());
        if compared.is_some_and(|(current, target)| {
            *target != check.target || bound_previous.is_some_and(|old| old != current)
        }) {
            return None;
        }
        let condition = unchecked_condition(clause)?;
        let value = &clause.request;
        let owner = owner(&value.owner.name, value.owner.version.as_deref());
        let recorded_owner = boundary
            .and_then(|b| b.from.coordinate.as_ref())
            .filter(|from| {
                from.name != value.owner.name
                    || Some(from.version.as_str()) != value.owner.version.as_deref()
            })
            .map_or_else(String::new, |from| {
                format!(" (recorded from {})", safe(&from.to_string()))
            });
        let previous = bound_previous
            .or_else(|| compared.map(|(current, _)| current))
            .filter(|old| **old != check.target)
            .cloned();
        let path = boundary.map_or_else(
            || format!(" [{}]", safe(&value.path)),
            |b| {
                let paths =
                    BTreeSet::from([value.path.clone(), b.from.path.clone(), b.to.path.clone()]);
                format!(" [{}]", super::super::list(&paths))
            },
        );
        let label = format!(
            "{owner}{recorded_owner} needs {}{condition}{path}",
            safe(value.requested_requirement.as_deref()?),
        );
        Some((
            (
                check.target.clone(),
                value.dependency_name.as_ref()?.clone(),
                previous,
            ),
            label,
        ))
    }

    if cause.reason != "native_applicability_not_checked" || cause.next_action != "none_available" {
        return None;
    }
    let witness =
        serde_json::from_value::<SearchWitness>(Value::Object(cause.witness.clone())).ok()?;
    let checks = witness.request_checks.as_ref()?;
    let witness = &witness;
    let requests = checks
        .iter()
        .flat_map(|check| {
            check
                .clauses
                .iter()
                .map(move |clause| request(check, clause, witness))
        })
        .collect::<Option<Vec<_>>>()?;
    (!requests.is_empty()).then_some(requests)
}

fn unchecked_condition(
    clause: &crate::api::audit::remediation::request_checks::Clause,
) -> Option<String> {
    let conditions = clause.conditions.as_deref().unwrap_or_default();
    match (clause.participation.status.as_str(), conditions) {
        ("required", []) => Some(String::new()),
        ("conditional", [first, rest @ ..]) => {
            let expressions = std::iter::once(first)
                .chain(rest)
                .map(|condition| {
                    (condition.kind == "marker" && condition.status == "captured")
                        .then(|| condition.expression.as_deref().map(safe))
                        .flatten()
                })
                .collect::<Option<Vec<_>>>()?;
            if rest.is_empty() {
                Some(format!(" when {}", expressions[0]))
            } else {
                Some(format!(
                    " with recorded conditions {}",
                    expressions.join(", ")
                ))
            }
        }
        _ => None,
    }
}

fn native_decision(cause: &Cause, record: &Record, request: Option<&Request>) -> Decision {
    if let Some(decision) = specific_advisory_gap(cause) {
        return decision;
    }
    let candidate = |r: &Request| {
        target(
            r,
            record
                .changes
                .iter()
                .map(|c| (&c.data.name, &c.data.target_version)),
        )
    };
    let summary = request
        .and_then(|r| candidate_request(r, record))
        .or_else(|| request.map(|r| exclusion(r, candidate(r))))
        .or_else(|| compact_request(cause, candidate));
    let mut check = explain_check(cause, true);
    check.details.retain(|line| {
        !line.starts_with("Source: ")
            && line != "The report contains no dependency inventory for this check."
    });
    if let Some(summary) = summary {
        check.summary = summary;
        check
            .details
            .retain(|line| next_action(&cause.next_action) == Some(line.as_str()));
    }
    check
}

fn specific_advisory_gap(cause: &Cause) -> Option<Decision> {
    use crate::api::audit::wire::AdvisoryCheckGap;
    if cause.operation != "advisories" || cause.reason != "source_incomplete" {
        return None;
    }
    let [gap] = cause.witness.get("advisory_gaps")?.as_array()?.as_slice() else {
        return None;
    };
    let gap: AdvisoryCheckGap = serde_json::from_value(gap.clone()).ok()?;
    let release: Coordinate =
        serde_json::from_value(cause.witness.get("coordinate")?.clone()).ok()?;
    Some(Decision {
        summary: format!("For {}, {}", safe(&release.to_string()), safe(&gap.message)),
        details: (!gap.next_step.trim().is_empty())
            .then_some(gap.next_step.as_str())
            .into_iter()
            .chain(recovery_action(cause).filter(|&action| action != gap.next_step.trim()))
            .map(safe)
            .collect(),
    })
}

fn compact_request<'a>(
    cause: &Cause,
    target: impl Fn(&Request) -> Option<&'a str>,
) -> Option<String> {
    if cause.reason == "project_request_change" {
        let request = request_witness(cause)?;
        return Some(format!(
            "{}. Trying this update would require changing the project requirement to allow {}.",
            request_text(&request),
            safe(target(&request).unwrap_or("the proposed version"))
        ));
    }
    None
}

fn unrecorded_selector(cause: &Cause) -> Option<(String, String, String)> {
    if cause.reason != "unsupported_selector" || cause.next_action != "none_available" {
        return None;
    }
    let request: Request = serde_json::from_value(cause.witness.get("request")?.clone()).ok()?;
    if request.requirement_status != "not_recorded" {
        return None;
    }
    let owner = format!(
        "{} {}",
        safe(&request.owner.name),
        safe(request.owner.version.as_deref()?)
    );
    Some((request.dependency_name?, request.path, owner))
}

fn has_edit(record: &Record, request: &Request) -> bool {
    record
        .project_verification
        .iter()
        .flat_map(|v| &v.scopes)
        .flat_map(|s| s.edits.iter().flatten())
        .any(|edit| {
            edit.path == request.path
                && request.dependency_name.as_deref() == Some(&edit.selector)
                && request.requested_requirement.as_deref() == Some(&edit.previous)
        })
}

fn shared_uv_request(cause: &Cause, shared_uv: &BTreeMap<String, usize>) -> bool {
    if shared_uv.is_empty() || cause.reason != "unsupported_selector" {
        return false;
    }
    let value = Value::Object(cause.witness.clone());
    let source = value
        .pointer("/qualification/scope/root_project")
        .and_then(Value::as_bool);
    let path = value.pointer("/request/path").and_then(Value::as_str);
    source == Some(true)
        && value.pointer("/request/owner_role").and_then(Value::as_str) == Some("project")
        && value
            .pointer("/request/requirement_status")
            .and_then(Value::as_str)
            == Some("not_recorded")
        && path.is_some_and(|path| {
            path.rsplit('/').next() == Some("uv.lock")
                && shared_uv.contains_key(&project_verification::uv_note([path]))
        })
}

fn next_action(action: &str) -> Option<&'static str> {
    match action {
        "review_requirement" => Some("Review the recorded requirement."),
        "consider_another_release" => Some("Consider a different release for this edit."),
        "supply_project_input" => {
            Some("Supply the project input identified by the check, then run the audit again.")
        }
        "retry" => Some(super::super::RETRY_CHECK),
        "retry_after_provider_recovers" => Some("Retry the check after the provider recovers."),
        _ => None,
    }
}

pub(in crate::commands::audit) fn sections(data: &Remediation) -> Vec<Section> {
    build_sections(data, false, data.path_explanations.iter())
}

/// Keep project edits and actionable checks. Compact output shows one example per recurring conflict.
pub(in crate::commands::audit::presentation) fn recommendation_checks(
    causes: &[Cause],
    concise: bool,
) -> Vec<Decision> {
    let mut seen = BTreeSet::new();
    let mut checks = Vec::new();
    for (index, cause) in causes.iter().enumerate() {
        let recurring = concise
            && matches!(
                cause.reason.as_str(),
                "required_request_excludes_target"
                    | "native_applicability_not_checked"
                    | "checked_occurrence_changed_by_other_recommendation"
            )
            && matches!(
                cause.next_action.as_str(),
                "review_requirement" | "none_available"
            );
        if recurring && !seen.insert(&cause.reason) {
            continue;
        }
        let mut check = explain_check(cause, concise);
        if recurring
            && causes[index + 1..]
                .iter()
                .any(|other| other.reason == cause.reason)
        {
            check.summary.insert_str(0, "Example: ");
        }
        append_check(&mut checks, cause, check);
    }
    checks
}

/// Group obstacles and count attempts that move to details because explanations cover their findings.
pub(in crate::commands::audit) fn compact_sections(
    data: &Remediation,
    covered: &BTreeSet<usize>,
) -> (Vec<Section>, usize) {
    let paths = data.path_explanations.iter().filter(|path| {
        let refs = &path.finding_refs;
        !refs.iter().all(|index| covered.contains(index))
            || has_action(&path.causes, path.project_verification.as_ref())
    });
    let omitted = data.path_explanations.len() - paths.clone().count();
    (build_sections(data, true, paths), omitted)
}

/// Keep candidate-specific recovery instructions and project edits in the preview.
pub(in crate::commands::audit) fn has_action(
    causes: &[Cause],
    verification: Option<&Verification>,
) -> bool {
    let mut scopes = verification.into_iter().flat_map(|check| &check.scopes);
    causes
        .iter()
        .any(|cause| specific_action(&cause.next_action))
        || scopes.any(|scope| {
            let next = scope
                .reason
                .as_ref()
                .and_then(|reason| reason.next_action.as_deref());
            scope.edits.is_some() || next.is_some_and(specific_action)
        })
}

fn specific_action(action: &str) -> bool {
    !matches!(
        action,
        "none_available" | "review_requirement" | "consider_another_release"
    )
}

fn recovery_action(cause: &Cause) -> Option<&'static str> {
    next_action(&cause.next_action).filter(|_| specific_action(&cause.next_action))
}

fn candidate(path: &PathExplanation, checks: Vec<Decision>) -> Section {
    Section {
        summary: format!(
            "The service {} for {}.",
            if path.state == "blocked" {
                "found a blocker"
            } else {
                "could not verify an upgrade"
            },
            packages(&path.findings)
        ),
        changes: path
            .changes
            .iter()
            .map(|change| {
                let paths = if change.paths.is_empty() {
                    String::new()
                } else {
                    format!(" in {}", super::super::list(&change.paths))
                };
                format!(
                    "Candidate {} -> {}{paths}.",
                    safe(&change.coordinate.to_string()),
                    safe(&change.target_version)
                )
            })
            .collect(),
        checks,
        project_verification: path
            .project_verification
            .as_ref()
            .map(|verification| project_verification::path(verification, &path.changes)),
    }
}

// These are reasons why other upgrades failed, not verdicts on the selected actions.
// Only group checks with a known explanation and no distinct next step.
fn obstacle(cause: &Cause) -> Option<&'static str> {
    if specific_action(&cause.next_action) {
        return None;
    }
    Some(match cause.reason.as_str() {
        "required_request_excludes_target" => "Dependency requirements excluded candidate versions",
        "project_request_change" => "Candidates required changes to project requirements",
        "introduced_affected_release" => "Advisories affected candidate releases",
        "added_coordinate_affected" => "Advisories affected dependencies added by candidates",
        "native_applicability_not_checked" => {
            "the service did not check which requirements apply to the project"
        }
        "parent_candidate_limit" => {
            "The service reached its limit for checking upgrades of dependent packages"
        }
        "assignment_limit" => "The service reached its limit for checking upgrade combinations",
        reason => return super::planning_cause(reason),
    })
}

/// Retain a candidate with a concrete next step under its first active package.
pub(in crate::commands::audit) fn actionable_candidates<'a>(
    data: &'a Remediation,
    view: &'a super::super::View,
    refs: &'a [usize],
) -> impl Iterator<Item = Section> + 'a {
    data.path_explanations
        .iter()
        .filter(move |path| {
            path.finding_refs
                .iter()
                .find(|&&i| !view.vulnerabilities[i].ignored)
                .is_some_and(|i| refs.contains(i))
                && has_action(&path.causes, path.project_verification.as_ref())
        })
        .map(|path| {
            candidate(
                path,
                path.causes
                    .iter()
                    .filter(|cause| cause.kind == "blocker" || specific_action(&cause.next_action))
                    .map(|cause| explain_check(cause, true))
                    .collect(),
            )
        })
}

/// Name dependencies whose checks stopped for the candidate named in the explanation.
pub(in crate::commands::audit) fn unchecked_candidate_dependencies(
    data: &Remediation,
    refs: &[usize],
    candidate: &Coordinate,
    same_input: impl Fn(&str) -> bool,
) -> Option<String> {
    let names: BTreeSet<_> = data
        .path_explanations
        .iter()
        .filter(|path| refs.iter().any(|i| path.finding_refs.contains(i)))
        .flat_map(|path| &path.causes)
        .filter(|cause| {
            cause.reason == "added_requirement_limit"
                && cause.witness.get("coordinate").is_some_and(|c| {
                    c.get("registry").and_then(Value::as_str) == Some(&candidate.registry)
                        && c.get("name").and_then(Value::as_str) == Some(&candidate.name)
                        && c.get("version").and_then(Value::as_str) == Some(&candidate.version)
                })
                && cause
                    .witness
                    .get("source")
                    .and_then(|s| s.get("path"))
                    .and_then(Value::as_str)
                    .is_some_and(&same_input)
        })
        .filter_map(|cause| cause.witness.get("dependency")?.get("name")?.as_str())
        .map(safe)
        .collect();
    (!names.is_empty()).then(|| {
        format!(
            "GitHits did not finish checking {} for candidate {}.",
            names.into_iter().collect::<Vec<_>>().join(", "),
            safe(&candidate.version)
        )
    })
}

/// The retained fix evidence for an exact set of findings.
pub(in crate::commands::audit) enum FindingFixEvidence {
    Reason {
        text: String,
        place: ReasonPlace,
        outcome: Option<String>,
    },
    OutcomeOnly(String),
    NothingRecorded,
}

/// Where a reader can see the retained reason.
pub(in crate::commands::audit) enum ReasonPlace {
    Inline,
    FindingNote,
    Details,
}

impl FindingFixEvidence {
    /// Say what the result establishes, linking only to a reason retained in details.
    pub(in crate::commands::audit) fn summary(self) -> Option<String> {
        match self {
            Self::Reason {
                text,
                place: ReasonPlace::Inline,
                ..
            } => Some(text),
            Self::Reason {
                place: ReasonPlace::FindingNote,
                outcome,
                ..
            } => outcome,
            Self::Reason {
                outcome,
                place: ReasonPlace::Details,
                ..
            } => Some(format!(
                "{} See --details.",
                outcome
                    .as_deref()
                    .unwrap_or("The report includes an explanation for this finding.")
            )),
            Self::OutcomeOnly(outcome) => {
                Some(format!("{outcome} The service supplied no reason."))
            }
            Self::NothingRecorded => {
                Some("The report records no upgrade result for this finding.".into())
            }
        }
    }

    /// In details the report prints causes separately from each recommendation outcome.
    pub(in crate::commands::audit) fn detailed_outcome(self) -> Option<String> {
        match self {
            Self::Reason { outcome, .. } => outcome,
            evidence => evidence.summary(),
        }
    }
}

/// Interpret the retained evidence. A detailed alternative can supply its own outcome.
pub(in crate::commands::audit) fn finding_fix_reason(
    view: &View,
    data: &Remediation,
    refs: &[usize],
    recorded: Option<&Record>,
) -> FindingFixEvidence {
    let matches = |indices: &[usize]| indices.iter().any(|i| refs.contains(i));
    let records = data
        .recommendations
        .iter()
        .filter(|r| refs.iter().any(|i| r.finding_indices.contains(i)));
    let outcome = recorded
        .or_else(|| records.clone().find(|r| r.outcome == "no_upgrade_path"))
        .or_else(|| records.clone().next())
        .filter(|r| !r.outcome.trim().is_empty())
        .map(|r| super::super::remediation::outcome(r, &data.status, true));
    let paths = data
        .path_explanations
        .iter()
        .filter(|path| matches(&path.finding_refs));
    let blocker = paths.clone().find_map(|path| {
        path.causes
            .iter()
            .filter_map(blocking_request)
            .find_map(|request| {
                let changes = path
                    .changes
                    .iter()
                    .map(|change| (&change.coordinate.name, &change.target_version));
                target(&request, changes).map(|version| exclusion(&request, Some(version)))
            })
    });
    let scoped = blocker.or_else(|| {
        [
            ("introduction_not_recorded", "The report does not say how this dependency was introduced."),
            ("added_dependencies_not_verified", "GitHits could not verify a new dependency during the upgrade search."),
            ("parent_candidate_limit", "GitHits reached its limit for checking upgrades to packages that request this dependency."),
        ].into_iter().find(|(code, _)| records.clone().flat_map(|r| &r.limitations).any(|limit| limit == code))
            .map(|(_, text)| text.into())
    });
    if let Some(text) = scoped {
        return FindingFixEvidence::Reason {
            text,
            place: ReasonPlace::Inline,
            outcome,
        };
    }
    if let Some(text) = refs
        .iter()
        .filter_map(|&i| view.coverage_notes.get(&view.vulnerabilities[i].package))
        .flatten()
        .flat_map(|note| &note.lines)
        .find(|line| !line.is_empty())
    {
        return FindingFixEvidence::Reason {
            text: text.clone(),
            place: ReasonPlace::FindingNote,
            outcome,
        };
    }
    let detail = view
        .fix_explanations
        .iter()
        .flatten()
        .find(|row| matches(&row.finding_refs))
        .map(|row| safe(&row.message))
        .or_else(|| paths.flat_map(|path| &path.causes).find_map(cause_reason))
        .or_else(|| {
            data.scope_causes
                .iter()
                .filter(|scope| scope.finding_refs.as_deref().is_none_or(matches))
                .find_map(|scope| cause_reason(&scope.cause))
        })
        .or_else(|| records.into_iter().find_map(record_reason));
    if let Some(text) = detail {
        return FindingFixEvidence::Reason {
            text,
            place: ReasonPlace::Details,
            outcome,
        };
    }
    outcome.map_or(
        FindingFixEvidence::NothingRecorded,
        FindingFixEvidence::OutcomeOnly,
    )
}

fn is_reason(code: &str) -> bool {
    !matches!(
        code.trim(),
        "" | "no_checked_parent_upgrade" | "no_checked_leaf" | "withdrawal_not_observed"
    )
}

fn cause_reason(cause: &Cause) -> Option<String> {
    is_reason(&cause.reason).then(|| explain_check(cause, false).summary)
}

fn record_reason(record: &Record) -> Option<String> {
    let causes = record.causes.iter().flatten().find_map(cause_reason);
    causes
        .or_else(|| {
            record
                .limitations
                .iter()
                .find(|code| is_reason(code))
                .map(|code| super::super::remediation::explanation(code))
        })
        .or_else(|| {
            record
                .request_checks
                .iter()
                .flatten()
                .filter(|check| check.result == "blocked")
                .find_map(|check| {
                    check
                        .clauses
                        .iter()
                        .find(|clause| clause.request.requested_requirement.is_some())
                        .map(|clause| super::request_clause(clause, &check.target))
                })
        })
        .or_else(|| {
            record
                .project_verification
                .as_ref()
                .filter(|v| project_verification::has_details(v))?
                .scopes
                .iter()
                .filter_map(|scope| scope.reason.as_ref())
                .find(|reason| !reason.message.trim().is_empty())
                .map(|reason| safe(&reason.message))
        })
}

fn target<'a>(
    request: &Request,
    changes: impl Iterator<Item = (&'a String, &'a String)>,
) -> Option<&'a str> {
    let mut versions = changes
        .filter(|(name, _)| Some(name.as_str()) == request.dependency_name.as_deref())
        .map(|(_, v)| v.as_str());
    versions
        .next()
        .filter(|first| versions.all(|v| v == *first))
}

fn exclusion(request: &Request, version: Option<&str>) -> String {
    let path = format!(" [{}]", safe(&request.path));
    let opaque = format!("{} — package ", request.path);
    let description = if request.owner_role == "unknown"
        && request
            .owner
            .name
            .strip_prefix(&opaque)
            .is_some_and(|suffix| {
                !suffix.is_empty() && suffix.bytes().all(|byte| byte.is_ascii_digit())
            }) {
        let version = request
            .owner
            .version
            .as_deref()
            .map_or_else(String::new, |version| {
                format!(" at version {}", safe(version))
            });
        format!(
            "An unnamed dependency{version} {}{path}",
            super::request_requirement(
                request.dependency_name.as_deref(),
                request.requested_requirement.as_deref(),
                &request.requirement_status
            )
        )
    } else {
        request_text(request)
    };
    let version = safe(version.unwrap_or("this combination"));
    format!(
        "{}, which excludes {version}{path}.",
        description.strip_suffix(&path).unwrap_or(&description)
    )
}

/// A one-off check retains its exact witness. Only repeated, understood causes
/// with no specific next step can stand for several attempts.
fn repeated<'a>(
    data: &'a Remediation,
    paths: impl Iterator<Item = &'a PathExplanation>,
) -> BTreeSet<&'a str> {
    let scoped = data
        .scope_causes
        .iter()
        .filter(|s| s.scope == "findings")
        .map(|s| &s.cause);
    let mut seen = BTreeSet::new();
    paths
        .flat_map(|p| &p.causes)
        .chain(scoped)
        .filter(|cause| obstacle(cause).is_some())
        .map(|cause| cause.reason.as_str())
        .filter(|reason| !seen.insert(*reason))
        .collect()
}

type Groups<'a> = BTreeMap<(&'static str, Option<String>), BTreeSet<&'a str>>;

fn collect<'a>(
    groups: &mut Groups<'a>,
    repeated: &BTreeSet<&str>,
    cause: &Cause,
    findings: &'a [Finding],
) -> bool {
    let Some(reason) = obstacle(cause).filter(|_| repeated.contains(cause.reason.as_str())) else {
        return false;
    };
    let advisory = if matches!(
        cause.reason.as_str(),
        "introduced_affected_release" | "added_coordinate_affected"
    ) {
        let Some(message) = advisory_blocker(cause) else {
            return false;
        };
        Some(message)
    } else {
        None
    };
    groups
        .entry((reason, advisory))
        .or_default()
        .extend(findings.iter().map(|f| f.package.as_str()));
    true
}

// A retained candidate must explain its own rejection, even in a standalone SARIF notice.
fn inline_checks(local: Groups<'_>) -> impl Iterator<Item = Decision> {
    local.into_keys().map(|(reason, advisory)| Decision {
        summary: advisory
            .unwrap_or_else(|| format!("{}.", super::super::capitalize(reason.into()))),
        details: Vec::new(),
    })
}

fn build_sections<'a>(
    data: &'a Remediation,
    concise: bool,
    paths: impl Iterator<Item = &'a PathExplanation> + Clone,
) -> Vec<Section> {
    let mut sections = Vec::new();
    let repeated = if concise {
        repeated(data, paths.clone())
    } else {
        BTreeSet::new()
    };
    let mut grouped = Groups::new();
    let mut verified = BTreeMap::<Section, BTreeSet<Decision>>::new();
    for path in paths {
        let mut local = Groups::new();
        let checks = path
            .causes
            .iter()
            .filter(|cause| !concise || !collect(&mut local, &repeated, cause, &path.findings))
            .map(|cause| explain_check(cause, concise))
            .collect::<Vec<_>>();
        if !checks.is_empty() {
            sections.push(candidate(
                path,
                inline_checks(local).chain(checks).collect(),
            ));
            continue;
        }
        if path
            .project_verification
            .as_ref()
            .is_some_and(project_verification::explains_failure)
        {
            // Keep each distinct obstacle once beside the same edits and project evidence.
            verified
                .entry(candidate(path, checks))
                .or_default()
                .extend(inline_checks(local));
            continue;
        }
        for (key, packages) in local {
            grouped.entry(key).or_default().extend(packages);
        }
    }
    sections.extend(verified.into_iter().map(|(mut section, checks)| {
        section.checks.extend(checks);
        section
    }));
    let mut positions = BTreeMap::new();

    for scoped in &data.scope_causes {
        if concise
            && scoped.scope == "findings"
            && collect(&mut grouped, &repeated, &scoped.cause, &scoped.findings)
        {
            continue;
        }
        // Group by report-local scope, since distinct advisory sets can share a package name.
        let refs: BTreeSet<_> = scoped.finding_refs.iter().flatten().collect();
        let position = *positions.entry((scoped.scope, refs)).or_insert_with(|| {
            let summary = match scoped.scope {
                "findings" => format!("Upgrade search for {}.", packages(&scoped.findings)),
                "vulnerabilities" => "Upgrade search across the reported vulnerabilities.".into(),
                _ => "Upgrade search across the report.".into(),
            };
            sections.push(Section {
                summary,
                changes: Vec::new(),
                checks: Vec::new(),
                project_verification: None,
            });
            sections.len() - 1
        });

        sections[position]
            .checks
            .push(explain_check(&scoped.cause, concise));
    }
    // Several releases can block the same set of searches. Give that set one heading.
    let mut blockers = BTreeMap::<_, Vec<Decision>>::new();
    for ((reason, advisory), packages) in grouped {
        let checks = blockers.entry((reason, packages)).or_default();
        if let Some(summary) = advisory {
            checks.push(Decision {
                summary,
                details: Vec::new(),
            });
        }
    }
    sections.extend(
        blockers
            .into_iter()
            .map(|((reason, packages), checks)| Section {
                summary: format!(
                    "{} — {}.",
                    super::super::capitalize(reason.into()),
                    packages
                        .into_iter()
                        .map(safe)
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
                changes: Vec::new(),
                checks,
                project_verification: None,
            }),
    );
    sections
}

fn packages(findings: &[Finding]) -> String {
    findings
        .iter()
        .map(|f| safe(&f.package))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>()
        .join(", ")
}
