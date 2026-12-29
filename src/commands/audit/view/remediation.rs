//! Curated action records with finding identities and action-local change references.
use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

pub(in crate::commands::audit) mod reasons;
use reasons::Reason;

use super::coordinate;
use crate::api::audit::{Report, remediation as wire, report::Vulnerability};
use crate::audit::explain::{RecordedRequest, Requesters};
use crate::audit::{Assessment, remediation::UNVERIFIED};
use wire::decisions::Cause;

mod compact;
pub(in crate::commands::audit) use compact::CompactState;
pub(in crate::commands::audit) mod request_checks;

#[derive(Serialize)]
#[serde(untagged)]
pub(in crate::commands::audit) enum State<R = Remediation> {
    Unavailable,
    Unverified,
    Present(Box<R>),
}

impl<R> State<R> {
    pub(in crate::commands::audit) const fn omitted(&self) -> bool {
        !matches!(self, Self::Present(_))
    }
}

impl State {
    pub(in crate::commands::audit) fn covers_finding(&self, index: usize) -> bool {
        matches!(self, Self::Present(data) if data.problem_indices.contains(&index))
    }

    pub(super) fn new(report: &Report, assessment: &Assessment) -> Self {
        if assessment.unverified.contains(UNVERIFIED) {
            return Self::Unverified;
        }
        let r = &report.data;
        let Some(data) = &r.remediation else {
            return Self::Unavailable;
        };
        let requesters = Requesters::new(&data.trace);
        Self::Present(Box::new(Remediation {
            support_by_subject: BTreeMap::new(),
            problem_indices: data
                .recommendations
                .iter()
                .flat_map(wire::Recommendation::finding_refs)
                .copied()
                .collect(),
            status: data.status.clone(),
            recommendations: data
                .recommendations
                .iter()
                .map(|record| {
                    Record::new(
                        record,
                        &r.findings.vulnerabilities,
                        &requesters,
                        &data.trace,
                    )
                })
                .collect(),
            path_explanations: data
                .path_explanations
                .iter()
                .flatten()
                .map(|path| PathExplanation::new(path, &r.findings.vulnerabilities))
                .collect(),
            scope_causes: data
                .scope_causes
                .iter()
                .flatten()
                .map(|scope| ScopeCause::new(scope, &r.findings.vulnerabilities))
                .collect(),
            trace_status: data.trace.status.clone(),
            limits: data.limits.clone(),
        }))
    }
}

#[derive(Serialize)]
pub(in crate::commands::audit) struct Remediation<R = Record, P = PathExplanation, S = ScopeCause> {
    // Positions address the unchanged advisory finding order; never export them.
    #[serde(skip)]
    problem_indices: BTreeSet<usize>,
    pub status: String,
    pub recommendations: Vec<R>,
    #[serde(skip)]
    pub support_by_subject: BTreeMap<String, BTreeSet<String>>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub path_explanations: Vec<P>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub scope_causes: Vec<S>,
    pub trace_status: String,
    pub limits: wire::Limits,
}

impl Remediation {
    pub(in crate::commands::audit) fn quiet(&self) -> bool {
        self.recommendations.is_empty()
            && matches!(self.status.as_str(), "completed" | "not_needed")
            && self.path_explanations.is_empty()
            && self.scope_causes.is_empty()
            && !self.decisions_omitted()
    }

    pub(in crate::commands::audit) fn decisions_omitted(&self) -> bool {
        self.limits.omitted_path_explanations.unwrap_or(0) != 0
            || self.limits.omitted_scope_causes.unwrap_or(0) != 0
    }

    pub(in crate::commands::audit) fn select_decisions(&mut self, selected: &BTreeSet<usize>) {
        self.path_explanations.retain(|path| {
            path.finding_refs
                .iter()
                .any(|reference| selected.contains(reference))
        });
        self.scope_causes.retain(|scope| {
            scope
                .finding_refs
                .as_ref()
                .is_none_or(|refs| refs.iter().any(|reference| selected.contains(reference)))
        });
    }
}

/// A checked candidate from a compact report, attached to its named findings.
#[derive(Serialize)]
pub(in crate::commands::audit) struct PathExplanation {
    /// Vulnerabilities this candidate was evaluated against.
    #[serde(skip)]
    pub finding_refs: Vec<usize>,
    /// Findings against which the candidate was checked.
    pub findings: Vec<Finding>,
    /// The exact proposed edits.
    pub changes: Vec<wire::project_verification::PathChange>,
    /// The producer's candidate disposition.
    pub state: String,
    /// The candidate's decisive checks.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub causes: Vec<Cause>,
    /// Verification of these candidate changes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project_verification: Option<wire::project_verification::Verification>,
}

impl PathExplanation {
    fn new(path: &wire::decisions::Path, findings: &[Vulnerability]) -> Self {
        Self {
            finding_refs: path.finding_refs.clone(),
            findings: resolve(&path.finding_refs, findings),
            changes: path.changes.clone(),
            state: path.state.clone(),
            causes: path.causes.clone(),
            project_verification: path.project_verification.clone(),
        }
    }
}

/// A compact decision about a specific finding set or a wider report scope.
#[derive(Serialize)]
pub(in crate::commands::audit) struct ScopeCause {
    /// Report-local advisory scope used by focused replay and grouping.
    #[serde(skip)]
    pub finding_refs: Option<Vec<usize>>,
    /// The reported scope after translating its reference form.
    pub scope: &'static str,
    /// The affected findings when the producer scoped the check to a subset.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<Finding>,
    /// The observed check or search stop.
    pub cause: wire::decisions::Cause,
}

impl ScopeCause {
    fn new(scoped: &wire::decisions::Scoped, findings: &[Vulnerability]) -> Self {
        use wire::decisions::Scope;
        Self {
            finding_refs: scoped.scope.findings().map(<[usize]>::to_vec),
            scope: match scoped.scope {
                Scope::Findings { .. } => "findings",
                Scope::Vulnerabilities { .. } => "vulnerabilities",
                Scope::Report { .. } => "report",
            },
            findings: resolve(scoped.scope.findings().unwrap_or_default(), findings),
            cause: scoped.cause.clone(),
        }
    }
}

#[derive(Serialize)]
pub(in crate::commands::audit) struct Record {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub occurrence_scope: Option<crate::audit::explain::OccurrenceScope>,
    pub subject: String,
    #[serde(skip)]
    pub recorded_requests: Vec<RecordedRequest>,
    #[serde(skip)]
    pub requester: Option<RecordedRequest>,
    pub findings: Vec<Finding>,
    pub outcome: String,
    #[serde(serialize_with = "compact_changes")]
    pub changes: Vec<Change>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project_verification: Option<wire::project_verification::Verification>,
    #[serde(skip_serializing_if = "Option::is_none")]
    blockers: Option<Vec<wire::Blocker>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub causes: Option<Vec<Cause>>,
    /// Exact release checks retained for the default package entry.
    #[serde(skip)]
    pub advisory_checks: Vec<wire::added::CheckedCoordinate>,
    pub checks: wire::Checks,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_checks: Option<Vec<wire::request_checks::RequestCheck>>,
    // Preserve exact candidate scope when separate alerts share a displayed coordinate.
    #[serde(skip)]
    pub addressed_indices: Vec<usize>,
    #[serde(skip)]
    pub remaining_indices: Vec<usize>,
    /// Old coordinates left in their original lockfile after a scoped edit.
    #[serde(skip)]
    pub unchanged_copies: BTreeSet<(String, String)>,
    /// Findings represented anywhere in this alternative.
    #[serde(skip)]
    pub finding_indices: BTreeSet<usize>,
    pub addressed_findings: Vec<Finding>,
    pub remaining_findings: Vec<Finding>,
    pub limitations: Vec<String>,
    pub detail_status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub search_domain: Option<wire::SearchDomain>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub search_detail_status: Option<String>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "compact_search_details"
    )]
    pub search_details: Option<Vec<wire::search::Detail>>,
}

#[derive(PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub(in crate::commands::audit) struct Finding {
    pub package: String,
    #[serde(skip)]
    pub version: String,
    pub advisory: String,
    pub files: BTreeSet<String>,
    // Problem context is human-only; compact JSON keeps its established identity.
    #[serde(skip)]
    pub title: Option<String>,
    #[serde(skip)]
    pub severity: Option<String>,
    #[serde(skip)]
    pub malicious: bool,
    #[serde(skip)]
    pub aliases: Vec<String>,
    #[serde(skip)]
    pub proposed_fixes: Vec<String>,
    #[serde(skip)]
    pub verified_advisory_fixes: Vec<String>,
}

/// A change retains wire facts while projecting its reason references separately.
pub(in crate::commands::audit) struct Change {
    /// Original consumed change, including archive-only data.
    pub data: wire::Change,
    pub support: Vec<String>,
    /// Installed dependencies of the exact changed package occurrence.
    pub locked_dependencies: Vec<(String, crate::api::audit::wire::Coordinate)>,
    /// Compact checked effects; None preserves optional evidence absence.
    pub reasons: Option<Vec<Reason>>,
}

impl Record {
    /// A partial proposal can leave its original subject entirely unresolved.
    /// Keep a joint action together under the first package it would address.
    pub(in crate::commands::audit) fn guidance_subject(&self) -> &str {
        if self.outcome == "partial"
            && !self
                .addressed_findings
                .iter()
                .any(|f| f.package == self.subject)
            && let Some(first) = self.addressed_findings.first()
        {
            return &first.package;
        }
        &self.subject
    }

    /// The legacy requirements blockers available to the human renderer.
    pub(in crate::commands::audit) fn blockers(&self) -> &[wire::Blocker] {
        self.blockers.as_deref().unwrap_or_default()
    }

    /// Whether project replay proved a conflict for this recommendation.
    pub(in crate::commands::audit) fn project_conflicts(&self) -> bool {
        self.project_verification
            .as_ref()
            .is_some_and(wire::project_verification::Verification::conflicts)
    }

    fn new(
        r: &wire::Recommendation,
        findings: &[Vulnerability],
        requesters: &Requesters<'_>,
        trace: &wire::Trace,
    ) -> Self {
        let edited: BTreeSet<_> = r
            .changes
            .iter()
            .flat_map(|c| c.occurrence_refs.iter().flatten())
            .collect();
        Self {
            occurrence_scope: None,
            subject: coordinate(&r.subject),
            recorded_requests: requesters.joint(r),
            requester: requesters.single(r),
            findings: resolve(&r.finding_refs, findings),
            outcome: r.outcome.clone(),
            changes: r
                .changes
                .iter()
                .map(|change| Change {
                    data: change.clone(),
                    support: Vec::new(),
                    locked_dependencies: if r
                        .causes
                        .iter()
                        .flatten()
                        .any(|cause| cause.reason == "required_request_excludes_target")
                    {
                        requesters.dependencies(change)
                    } else {
                        Vec::new()
                    },
                    reasons: change.reasons.as_ref().map(|reasons| {
                        reasons
                            .iter()
                            .map(|reason| Reason::new(reason, findings))
                            .collect()
                    }),
                })
                .collect(),
            project_verification: r.project_verification.clone(),
            blockers: r.blockers.clone(),
            causes: r.causes.clone(),
            advisory_checks: r.advisory_checks.clone(),
            checks: r.checks.clone(),
            request_checks: r.request_checks.clone(),
            addressed_indices: r.addressed_finding_refs.clone(),
            remaining_indices: r.remaining_finding_refs.clone(),
            unchanged_copies: r
                .remaining_occurrence_refs
                .iter()
                .flatten()
                .filter(|i| !edited.contains(i))
                .filter_map(|&i| {
                    let finding = trace.occurrences.get(i)?;
                    Some((
                        coordinate(finding.coordinate.as_ref()?),
                        finding.path.clone(),
                    ))
                })
                .collect(),
            finding_indices: r.finding_refs().copied().collect(),
            addressed_findings: resolve(&r.addressed_finding_refs, findings),
            remaining_findings: resolve(&r.remaining_finding_refs, findings),
            limitations: r.limitations.clone(),
            detail_status: r.detail_status.clone(),
            search_domain: r.search_domain.clone(),
            search_detail_status: r.search_detail_status.clone(),
            search_details: r.search_details.clone(),
        }
    }
}

// Rejected finding refs address the producer inventory, which focused output
// does not carry. Change refs address the changes included in each detail.
#[expect(
    clippy::ref_option,
    reason = "Serde passes a reference to the optional field"
)]
fn compact_search_details<S: serde::Serializer>(
    details: &Option<Vec<wire::search::Detail>>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    use serde::ser::SerializeSeq as _;
    let Some(details) = details else {
        return serializer.serialize_none();
    };
    let mut sequence = serializer.serialize_seq(Some(details.len()))?;
    for detail in details {
        match detail {
            wire::search::Detail::ProjectVerification(action) => {
                sequence.serialize_element(&CompactRejected {
                    kind: "project_verification",
                    changes: &action.changes,
                    project_verification: &action.project_verification,
                })?;
            }
            _ => sequence.serialize_element(detail)?,
        }
    }
    sequence.end()
}

#[derive(Serialize)]
struct CompactRejected<'a> {
    kind: &'static str,
    changes: &'a [wire::project_verification::PathChange],
    project_verification: &'a wire::project_verification::Verification,
}

fn resolve(refs: &[usize], findings: &[Vulnerability]) -> Vec<Finding> {
    // Bounds are verified by the pure interpreter; no raw index is published.
    refs.iter()
        .filter_map(|&index| findings.get(index))
        .map(|f| Finding {
            package: coordinate(&f.coordinate),
            version: f.coordinate.version.clone(),
            advisory: f.advisory_id.clone(),
            files: f.paths.iter().cloned().collect(),
            title: f.summary.clone().filter(|s| !s.is_empty()),
            severity: super::human_severity(f.severity_score, f.severity_type.as_deref()),
            malicious: f.malicious,
            aliases: f.aliases.clone(),
            proposed_fixes: f.fixed_in_versions.clone(),
            verified_advisory_fixes: f.verified_remedies.clone(),
        })
        .collect()
}

// The API DTO also carries saved trace references; compact output owns a narrower contract.
fn compact_changes<S: serde::Serializer>(
    changes: &[Change],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    use serde::ser::SerializeSeq as _;
    let mut sequence = serializer.serialize_seq(Some(changes.len()))?;
    for change in changes {
        sequence.serialize_element(&CompactChange(change))?;
    }
    sequence.end()
}

struct CompactChange<'a>(&'a Change);
impl Serialize for CompactChange<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap as _;
        let wire::Change {
            _additional: _,
            occurrence_refs: _,
            registry,
            name,
            from_version,
            target_version,
            strategy,
            paths,
            conflicting_target_versions,
            availability_source,
            prerelease_target,
            deprecated_target,
            reasons: _,
            added_dependencies,
        } = &self.0.data;
        let mut map = serializer.serialize_map(None)?;
        for (key, value) in [
            ("registry", registry),
            ("name", name),
            ("from_version", from_version),
            ("target_version", target_version),
            ("strategy", strategy),
        ] {
            map.serialize_entry(key, value)?;
        }
        if !paths.is_empty() {
            map.serialize_entry("paths", paths)?;
        }
        if !conflicting_target_versions.is_empty() {
            map.serialize_entry("conflicting_target_versions", conflicting_target_versions)?;
        }
        if let Some(value) = availability_source {
            map.serialize_entry("availability_source", value)?;
        }
        if let Some(value) = prerelease_target {
            map.serialize_entry("prerelease_target", value)?;
        }
        if let Some(value) = deprecated_target {
            map.serialize_entry("deprecated_target", value)?;
        }
        if let Some(branches) = added_dependencies {
            map.serialize_entry("added_dependencies", branches)?;
        }
        if let Some(reasons) = &self.0.reasons {
            map.serialize_entry("reasons", reasons)?;
        }
        map.end()
    }
}
