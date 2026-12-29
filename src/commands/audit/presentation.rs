//! Scan-owned audit remediation explanations, independent of output layout.
use super::view::{
    View,
    remediation::{Finding, State},
};
use crate::commands::safe;
use serde::Serialize;

mod added;
pub(super) mod context;
mod project_verification;
pub(super) mod remediation;
mod search;
pub(super) use remediation::{Plan, ReasonDetail};
pub(super) use search::{
    Decision, Requirement, Section, actionable_candidates, candidate_advisories,
    candidate_advisory_ids, compact_sections, failed_joint_check, no_candidate_reason,
    requirement_key, sections as decision_sections, unchecked_candidate_dependencies,
    unresolved_transitive,
};

/// A recovery action that retries the audit check.
pub(super) const RETRY_CHECK: &str = "Run the audit again to retry this check.";

pub(super) fn capitalize(mut text: String) -> String {
    if let Some(initial) = text.get_mut(..1) {
        initial.make_ascii_uppercase();
    }
    text
}

/// Separate presentation contract; facts retain their existing schema and meaning.
#[derive(Serialize)]
pub(super) struct Document<'a> {
    schema_version: u8,
    kind: &'static str,
    audit: &'a View,
    remediation: Remediation<'a>,
}

impl<'a> Document<'a> {
    pub(super) fn new(view: &'a View) -> Self {
        Self {
            schema_version: 1,
            kind: "audit_presentation",
            audit: view,
            remediation: Remediation::new(view),
        }
    }
}

#[derive(Serialize)]
struct Remediation<'a> {
    messages: Vec<String>,
    recommendations: Vec<Recommendation<'a>>,
    limits: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    decision_explanations: Vec<search::Section>,
}

#[derive(Serialize)]
struct Recommendation<'a> {
    #[serde(rename = "recommendation_index")]
    index: usize,
    subject: &'a str,
    findings: &'a [Finding],
    addressed_findings: &'a [Finding],
    remaining_findings: &'a [Finding],
    compact_summary: String,
    details_recommended: bool,
    #[serde(flatten)]
    explanation: Plan,
}

impl<'a> Remediation<'a> {
    fn new(view: &'a View) -> Self {
        let mut result = Self {
            messages: messages(view),
            recommendations: Vec::new(),
            limits: Vec::new(),
            decision_explanations: Vec::new(),
        };
        let State::Present(data) = &view.remediation else {
            return result;
        };
        result.limits = remediation::limits(data);
        result.decision_explanations = decision_sections(data);
        result.recommendations = data
            .recommendations
            .iter()
            .enumerate()
            .map(|(index, r)| {
                let explanation = Plan::new(
                    r,
                    &data.status,
                    &context::Context::record(r),
                    ReasonDetail::Evidence,
                );
                let (compact_summary, details_recommended) =
                    explanation.compact(r, &data.limits.reasons);
                Recommendation {
                    index,
                    subject: &r.subject,
                    findings: &r.findings,
                    addressed_findings: &r.addressed_findings,
                    remaining_findings: &r.remaining_findings,
                    compact_summary,
                    details_recommended,
                    explanation,
                }
            })
            .collect();
        result
    }
}

/// Section meaning is shared; native output alone decides section visibility.
pub(super) fn messages(view: &View) -> Vec<String> {
    let State::Present(data) = &view.remediation else {
        return match &view.remediation {
            State::Unavailable if !view.vulnerabilities.is_empty() => {
                vec!["Fix guidance is unavailable in this report.".into()]
            }
            State::Unverified => {
                vec![
                    concat!(
                        "Fix guidance could not be verified; ",
                        "original findings are retained in the audit report."
                    )
                    .into(),
                ]
            }
            _ => Vec::new(),
        };
    };
    if data.quiet() && view.vulnerabilities.is_empty() {
        return Vec::new();
    }
    let mut messages = Vec::new();
    if data.status != "completed" {
        messages.push(
            match data.status.as_str() {
                "limited" => "Fix guidance is incomplete.",
                "not_assessed" => "Fix guidance was not assessed.",
                "not_needed" => "The service reported that no fix guidance was needed.",
                _ => {
                    concat!(
                        "The service returned an unfamiliar fix-planning status; ",
                        "see JSON for the supplied value."
                    )
                }
            }
            .into(),
        );
    }
    if data.recommendations.is_empty() && data.status != "not_needed" {
        messages.push(
            "no recommendations returned; this does not establish that no mitigation exists".into(),
        );
    }
    messages
}

/// Keep the service's lists in facts, but never offer the affected release as a remedy.
pub(super) struct FixHints {
    pub conflict: Option<String>,
    pub reported: String,
    pub verified: String,
}

impl FixHints {
    pub(super) fn new(version: Option<&str>, reported: &[String], verified: &[String]) -> Self {
        let other = |values: &[String]| list(values.iter().filter(|v| Some(v.as_str()) != version));
        let conflict = version.and_then(|version| if reported.iter().any(|v| v == version) {
            Some(format!(
                "The advisory also lists the affected version {} as a fix. Do not rely on that version as a remedy.",
                safe(version)
            ))
        } else if verified.iter().any(|v| v == version) {
            Some(format!(
                "The service also lists the affected version {} as a verified fix. Do not rely on that version as a remedy.",
                safe(version)
            ))
        } else {
            None
        });
        Self {
            conflict,
            reported: other(reported),
            verified: other(verified),
        }
    }
}

pub(super) fn list<'a>(values: impl IntoIterator<Item = &'a String>) -> String {
    values
        .into_iter()
        .map(|s| safe(s))
        .collect::<Vec<_>>()
        .join(", ")
}

pub(super) fn requirement_status(value: &str) -> String {
    match value {
        "not_recorded" => "not recorded".into(),
        "provider_requirement" => "bound to a provider package".into(),
        "recorded" | "withheld" | "unavailable" => value.into(),
        _ => "not understood because the service returned an unfamiliar status".into(),
    }
}

#[cfg(test)]
mod tests;
