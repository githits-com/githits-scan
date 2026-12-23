//! Group decisive evidence within one candidate or recommendation.
use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use serde_json::{Map, Value};

use super::{
    Cause, Finding, PathExplanation, Record, Remediation, ScopeCause, State, request_checks,
};
use crate::api::audit::remediation::request_checks::decode;

/// Either an exact cause or a count of recurring evidence in the same decision.
#[derive(Serialize, PartialEq, Eq)]
#[serde(untagged)]
pub(in crate::commands::audit) enum CompactCause {
    Exact(Cause),
    Summary(CauseSummary),
}

/// The first occurrence supplies the labels and, for an upstream conflict, an example.
#[derive(Serialize, PartialEq, Eq)]
pub(in crate::commands::audit) struct CauseSummary {
    kind: String,
    operation: String,
    reason: String,
    next_action: String,
    count: usize,
    /// Every dependency the grouped requests constrain, when there is more than one.
    #[serde(skip_serializing_if = "single")]
    dependency_names: BTreeSet<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    example: Option<Map<String, Value>>,
}

fn single(names: &BTreeSet<String>) -> bool {
    names.len() < 2
}

#[derive(Clone, Copy)]
enum Decision {
    Recommendation,
    RejectedCandidate,
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Group {
    // One candidate's upstream requests on one lockfile. A request qualified by
    // non-routine context groups only with requests carrying the same context.
    UpstreamConflict {
        path: String,
        next_action: String,
        context: Option<String>,
    },
    NativeApplicability,
    ClosureRequestLimit,
    InventoryLookupLimit,
    AddedRequirementLimit,
}

/// Rejected candidates retained per finding set in whole-report JSON. Focused
/// explanation JSON and the saved analysis keep every candidate.
const CANDIDATES_PER_FINDING_SET: usize = 3;

/// The same report fields with the compact treatment of recommendation and path causes.
pub(in crate::commands::audit) type CompactState =
    State<Remediation<DecisionEvidence<Record>, CandidateGroup, ScopeGroup>>;

/// Rejected candidates for one finding set, nearest first, naming the findings once.
#[derive(Serialize)]
pub(in crate::commands::audit) struct CandidateGroup {
    findings: Vec<Finding>,
    candidates: Vec<Candidate>,
    #[serde(skip_serializing_if = "Option::is_none")]
    omitted_candidates: Option<usize>,
}

/// One rejected candidate without its finding set.
#[derive(Serialize)]
struct Candidate {
    changes: Vec<crate::api::audit::remediation::project_verification::PathChange>,
    state: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    causes: Vec<CompactCause>,
    #[serde(skip_serializing_if = "Option::is_none")]
    project_verification:
        Option<crate::api::audit::remediation::project_verification::Verification>,
}

/// Search stops and checks recorded for one scope, naming its findings once.
#[derive(Serialize)]
pub(in crate::commands::audit) struct ScopeGroup {
    scope: &'static str,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    findings: Vec<Finding>,
    causes: Vec<Cause>,
}

/// Write decision fields using their original serializer, with a projected cause collection.
#[derive(Serialize)]
pub(in crate::commands::audit) struct DecisionEvidence<D> {
    #[serde(flatten)]
    decision: D,
    #[serde(skip_serializing_if = "Option::is_none")]
    causes: Option<Vec<CompactCause>>,
}

impl State {
    pub(in crate::commands::audit) fn compact(self) -> CompactState {
        match self {
            Self::Unavailable => State::Unavailable,
            Self::Unverified => State::Unverified,
            Self::Present(data) => State::Present(Box::new(Remediation {
                recommendations: data.recommendations.into_iter().map(record).collect(),
                path_explanations: candidate_groups(data.path_explanations),
                problem_indices: data.problem_indices,
                support_by_subject: data.support_by_subject,
                status: data.status,
                scope_causes: scope_groups(data.scope_causes),
                trace_status: data.trace_status,
                limits: data.limits,
            })),
        }
    }
}

fn record(mut record: Record) -> DecisionEvidence<Record> {
    record.request_checks = record
        .request_checks
        .take()
        .map(|checks| request_checks::retained(checks, &record.changes));
    DecisionEvidence {
        causes: record
            .causes
            .take()
            .map(|rows| group_causes(rows, Decision::Recommendation)),
        decision: record,
    }
}

// Group by the producer's finding set, in first-appearance order. The producer
// lists the nearest candidates first. A candidate whose checks name a next step
// goes ahead of one with none, and a candidate that is not blocked can still
// work, so it goes ahead of blocked ones.
fn candidate_groups(paths: Vec<PathExplanation>) -> Vec<CandidateGroup> {
    let mut order = Vec::<BTreeSet<usize>>::new();
    let mut groups = BTreeMap::<BTreeSet<usize>, (Vec<Finding>, Vec<PathExplanation>)>::new();
    for mut path in paths {
        let key: BTreeSet<usize> = path.finding_refs.iter().copied().collect();
        let entry = groups.entry(key.clone()).or_insert_with(|| {
            order.push(key);
            (std::mem::take(&mut path.findings), Vec::new())
        });
        entry.1.push(path);
    }
    order
        .into_iter()
        .filter_map(|refs| groups.remove(&refs))
        .map(|(findings, mut paths)| {
            paths.sort_by_key(|path| (!names_next_step(path), path.state == "blocked"));
            let omitted = paths.len().saturating_sub(CANDIDATES_PER_FINDING_SET);
            paths.truncate(CANDIDATES_PER_FINDING_SET);
            CandidateGroup {
                findings,
                candidates: paths.into_iter().map(candidate).collect(),
                omitted_candidates: (omitted > 0).then_some(omitted),
            }
        })
        .collect()
}

fn names_next_step(path: &PathExplanation) -> bool {
    path.causes
        .iter()
        .any(|cause| cause.next_action != "none_available")
}

fn candidate(path: PathExplanation) -> Candidate {
    Candidate {
        causes: group_causes(path.causes, Decision::RejectedCandidate),
        changes: path.changes,
        state: path.state,
        project_verification: path.project_verification,
    }
}

fn scope_groups(scopes: Vec<ScopeCause>) -> Vec<ScopeGroup> {
    let mut groups: Vec<(Option<BTreeSet<usize>>, ScopeGroup)> = Vec::new();
    for scoped in scopes {
        let key = scoped
            .finding_refs
            .map(|refs| refs.into_iter().collect::<BTreeSet<_>>());
        match groups
            .iter_mut()
            .find(|(refs, group)| *refs == key && group.scope == scoped.scope)
        {
            Some((_, group)) => group.causes.push(scoped.cause),
            None => groups.push((
                key,
                ScopeGroup {
                    scope: scoped.scope,
                    findings: scoped.findings,
                    causes: vec![scoped.cause],
                },
            )),
        }
    }
    groups.into_iter().map(|(_, group)| group).collect()
}

fn group_causes(causes: Vec<Cause>, decision: Decision) -> Vec<CompactCause> {
    let mut exact = Vec::new();
    let mut groups = BTreeMap::<Group, (usize, CauseSummary)>::new();
    for (index, mut cause) in causes.into_iter().enumerate() {
        let direct = curate_request(&mut cause);
        let curated = direct || curate_applicability(&mut cause);
        if let Some(key) = group(&cause, decision, direct) {
            let include_example = matches!(key, Group::UpstreamConflict { .. });
            let dependency_name = cause
                .witness
                .get("dependency_name")
                .and_then(Value::as_str)
                .filter(|_| include_example)
                .map(str::to_owned);
            let (_, summary) = groups
                .entry(key)
                .or_insert_with(|| (index, CauseSummary::new(cause, include_example)));
            summary.count += 1;
            summary.dependency_names.extend(dependency_name);
            continue;
        }
        let cause = CompactCause::Exact(cause);
        if !curated || !exact.iter().any(|(_, existing)| existing == &cause) {
            exact.push((index, cause));
        }
    }
    exact.extend(
        groups
            .into_values()
            .map(|(index, summary)| (index, CompactCause::Summary(summary))),
    );
    exact.sort_unstable_by_key(|(index, _)| *index);
    exact.into_iter().map(|(_, cause)| cause).collect()
}

impl CauseSummary {
    fn new(cause: Cause, include_example: bool) -> Self {
        Self {
            kind: cause.kind,
            operation: cause.operation,
            reason: cause.reason,
            next_action: cause.next_action,
            count: 0,
            dependency_names: BTreeSet::new(),
            example: include_example.then_some(cause.witness),
        }
    }
}

fn group(cause: &Cause, decision: Decision, direct: bool) -> Option<Group> {
    let next_action = cause.next_action.as_str();
    match (
        cause.kind.as_str(),
        cause.operation.as_str(),
        cause.reason.as_str(),
        next_action,
    ) {
        ("unavailable", "membership", "native_applicability_not_checked", "none_available")
            if cause.witness.is_empty() =>
        {
            Some(Group::NativeApplicability)
        }
        ("stopped", "closure", "closure_request_limit", "none_available") => {
            Some(Group::ClosureRequestLimit)
        }
        ("stopped", "inventory", "lookup_limit", "none_available") => {
            Some(Group::InventoryLookupLimit)
        }
        ("stopped", "selection", "added_requirement_limit", "none_available") => {
            Some(Group::AddedRequirementLimit)
        }
        (
            "blocker",
            "request",
            "required_request_excludes_target",
            "review_requirement" | "consider_another_release" | "none_available",
        ) if matches!(decision, Decision::RejectedCandidate)
            && direct
            && cause.witness.get("owner_role").and_then(Value::as_str) == Some("third_party") =>
        {
            upstream_conflict(cause)
        }
        _ => None,
    }
}

fn upstream_conflict(cause: &Cause) -> Option<Group> {
    let path = cause.witness.get("path")?.as_str()?;
    cause.witness.get("dependency_name")?.as_str()?;
    if cause.witness.contains_key("other_target_versions") {
        return None;
    }
    Some(Group::UpstreamConflict {
        path: path.into(),
        next_action: cause.next_action.clone(),
        context: cause.witness.get("context").map(Value::to_string),
    })
}

// Request witnesses can carry declaration indices and duplicate context. Keep any
// additional evidence when its role cannot be established from the request fields.
fn curate_request(cause: &mut Cause) -> bool {
    if !matches!(
        (
            cause.kind.as_str(),
            cause.operation.as_str(),
            cause.reason.as_str(),
            cause.next_action.as_str()
        ),
        (
            "blocker",
            "request",
            "required_request_excludes_target",
            "review_requirement" | "consider_another_release" | "none_available"
        ) | (
            "blocker",
            "request",
            "project_request_change",
            "review_requirement"
        ) | (
            "unavailable",
            "request",
            "checked_occurrence_changed_by_other_recommendation",
            "none_available"
        )
    ) {
        return false;
    }
    let evidence = &mut cause.witness;
    if evidence
        .get("declaration_ref")
        .is_some_and(|reference| routine_reference(reference, evidence.get("path")))
    {
        evidence.remove("declaration_ref");
    }
    if evidence
        .get("occurrence_refs")
        .and_then(Value::as_array)
        .is_some_and(|refs| refs.iter().all(|index| index.as_u64().is_some()))
    {
        evidence.remove("occurrence_refs");
    }
    if evidence.get("context").is_some_and(routine_context) {
        evidence.remove("context");
    }
    // A qualifying condition or new witness field must not disappear behind
    // an example from another request.
    evidence
        .get("owner")
        .and_then(|owner| owner.get("name"))
        .and_then(Value::as_str)
        .is_some_and(|name| !name.trim().is_empty())
        && evidence
            .get("requested_requirement")
            .and_then(Value::as_str)
            .is_some()
        && evidence.get("path").and_then(Value::as_str).is_some()
        && evidence.keys().all(|key| {
            matches!(
                key.as_str(),
                "owner"
                    | "owner_role"
                    | "path"
                    | "dependency_name"
                    | "kind"
                    | "requested_requirement"
                    | "requirement_status"
                    | "basis"
                    | "other_target_versions"
                    // Non-routine context stays with the request and keys its group.
                    | "context"
            )
        })
}

// The verdict alone does not identify a conditional requirement. Use the same
// request-check facts as the rest of the report and retain its enclosing scope.
fn curate_applicability(cause: &mut Cause) -> bool {
    if (
        cause.kind.as_str(),
        cause.operation.as_str(),
        cause.reason.as_str(),
        cause.next_action.as_str(),
    ) != (
        "unavailable",
        "membership",
        "native_applicability_not_checked",
        "none_available",
    ) {
        return false;
    }
    let Some(raw) = cause.witness.get("request_checks") else {
        return false;
    };
    let Ok(Some(checks)) = decode(raw) else {
        return false;
    };
    let Ok(projected) = serde_json::to_value(checks) else {
        return false;
    };
    cause.witness.insert("request_checks".into(), projected);
    true
}

fn routine_reference(reference: &Value, path: Option<&Value>) -> bool {
    reference.is_null()
        || reference.as_object().is_some_and(|fields| {
            fields.len() == 3
                && fields.get("kind").and_then(Value::as_str) == Some("legacy")
                && fields.get("index").and_then(Value::as_u64).is_some()
                && fields
                    .get("path")
                    .is_some_and(|ref_path| Some(ref_path) == path)
        })
}

fn routine_context(context: &Value) -> bool {
    context.as_object().is_some_and(|sections| {
        sections
            .iter()
            .all(|(name, section)| routine_section(name, section))
    })
}

fn routine_section(name: &str, section: &Value) -> bool {
    matches!(name, "relationship" | "request")
        && section.as_object().is_some_and(|fields| {
            fields
                .iter()
                .all(|(key, value)| routine_field(name, key, value))
        })
}

fn routine_field(section: &str, key: &str, value: &Value) -> bool {
    match (section, key) {
        ("relationship", "coverage") => {
            value.as_str()
                == Some("LOCKFILE_COMPLETENESS_PACKAGE_ENTRIES_AND_RECORDED_RELATIONSHIPS")
        }
        ("relationship", "target_status") => {
            value.as_str() == Some("LOCKED_DEPENDENCY_TARGET_STATUS_PRESENT")
        }
        ("relationship", "declaration_basis") => value.as_str() == Some("manifest_lock_agreement"),
        ("relationship", "disposition") => value.as_str() == Some("standard_dependency"),
        ("request", "condition_type") => value.as_str() == Some("always"),
        ("request", "default_enabled") => value.as_bool() == Some(true),
        ("request", "lifecycle" | "name") => matches!(value.as_str(), Some("runtime" | "peer")),
        ("request", "selection_mode") => value.as_str() == Some("required"),
        _ => false,
    }
}
