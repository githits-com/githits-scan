//! Path-scoped selection evidence for compact Audit output.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::api::audit::{
    composer_advisory::{Block, Context, Policy},
    report::{Data, ResolutionGap},
};

#[derive(Clone, Copy)]
pub(super) enum Reason {
    Blocked,
    FilteredPool,
    Limit(LimitReason),
}

#[derive(Clone, Copy)]
pub(super) enum LimitReason {
    Policy,
    Source,
    Data,
    Alias,
    Admission,
    OtherPolicies,
}

impl Reason {
    pub(super) fn from_wire(reason: &str) -> Option<Self> {
        Some(match reason {
            "composer_advisory_blocked_candidate" => Self::Blocked,
            "composer_advisory_filtered_pool_unsatisfied" => Self::FilteredPool,
            "composer_advisory_policy_unavailable" => Self::Limit(LimitReason::Policy),
            "composer_advisory_source_unavailable" => Self::Limit(LimitReason::Source),
            "composer_advisory_data_unavailable" => Self::Limit(LimitReason::Data),
            "composer_advisory_alias_target_unavailable" => Self::Limit(LimitReason::Alias),
            "composer_advisory_admission_unavailable" => Self::Limit(LimitReason::Admission),
            "composer_other_security_policies_unverified" => {
                Self::Limit(LimitReason::OtherPolicies)
            }
            _ => return None,
        })
    }
}

#[derive(Default, Serialize)]
pub(in crate::commands::audit) struct Selection {
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub blocked_candidates: BTreeSet<Candidate>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filtered_pool_unsatisfied: Option<FilteredPool>,
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub limitations: BTreeSet<Limitation>,
}

#[derive(PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub(in crate::commands::audit) struct Candidate {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package: Option<String>,
    #[serde(flatten)]
    pub evidence: Block,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exact_requirement: Option<String>,
}

#[derive(Serialize)]
pub(in crate::commands::audit) struct FilteredPool {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub removed_count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub examples_truncated: Option<bool>,
}

#[derive(PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub(in crate::commands::audit) struct Limitation {
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub explanation: String,
    pub next_step: &'static str,
}

pub(super) fn collect(report: &Data) -> BTreeMap<String, Selection> {
    let mut groups = BTreeMap::<_, Selection>::new();
    for gap in &report.unknowns.resolution {
        let Some(reason) = Reason::from_wire(&gap.reason) else {
            continue;
        };
        let group = groups.entry(gap.path.clone()).or_default();
        let policy = gap
            .declaration_contexts
            .iter()
            .find_map(|context| match context {
                Context::ComposerAdvisoryPolicy(policy) => Some(policy),
                Context::ComposerAdvisoryBlock(_) => None,
            });
        match reason {
            Reason::Blocked => {
                group.blocked_candidates.insert(candidate(report, gap));
            }
            Reason::FilteredPool => {
                group.filtered_pool_unsatisfied = Some(FilteredPool {
                    removed_count: policy.and_then(|policy| policy.removed_count),
                    examples_truncated: policy.and_then(|policy| policy.examples_truncated),
                });
            }
            Reason::Limit(reason) => {
                group.limitations.insert(limitation(gap, reason, policy));
            }
        }
    }
    groups
}

fn candidate(report: &Data, gap: &ResolutionGap) -> Candidate {
    let evidence = gap
        .declaration_contexts
        .iter()
        .find_map(|context| match context {
            Context::ComposerAdvisoryBlock(block) => Some(block.clone()),
            Context::ComposerAdvisoryPolicy(_) => None,
        })
        .unwrap_or_default();
    let exact_requirement = evidence
        .version
        .as_ref()
        .filter(|version| pinned(report, gap, version))
        .cloned();
    Candidate {
        package: gap.name.clone(),
        evidence,
        exact_requirement,
    }
}

fn pinned(report: &Data, gap: &ResolutionGap, version: &str) -> bool {
    gap.requested_requirement.as_deref() == Some(version)
        || report
            .findings
            .duplicates
            .iter()
            .filter(|duplicate| {
                duplicate.registry == "packagist" && gap.name.as_ref() == Some(&duplicate.name)
            })
            .flat_map(|duplicate| &duplicate.versions)
            .filter(|candidate| candidate.version == version)
            .flat_map(|candidate| &candidate.origins)
            .any(|origin| {
                origin.path == gap.path
                    && origin.status == "recorded"
                    && origin.requested_requirement.as_deref() == Some(version)
            })
}

fn limitation(gap: &ResolutionGap, reason: LimitReason, policy: Option<&Policy>) -> Limitation {
    let source_reason = policy.and_then(|p| p.source_reason.as_deref());
    let outcome = policy.and_then(|p| p.outcome.as_deref());
    let (explanation, next_step) = match reason {
        LimitReason::Policy => (
            format!(
                "Composer advisory settings could not be verified. {}",
                cause(source_reason)
            ),
            "Check the manifest's advisory settings with Composer.",
        ),
        LimitReason::Source => {
            let effect = match outcome {
                Some("strict") => " Dependency selection stopped.",
                Some("continued") => " Selection continued with incomplete advisory coverage.",
                _ => "",
            };
            (
                format!(
                    "Packagist advisory data could not be fetched.{effect} {}",
                    cause(source_reason)
                ),
                "Check whether Packagist's advisory service is reachable.",
            )
        }
        LimitReason::Data => (
            format!(
                "Packagist advisory records could not be evaluated. {}",
                cause(source_reason)
            ),
            "Check the affected version ranges in Packagist for the package under consideration.",
        ),
        LimitReason::Alias => (
            "The release behind the Composer alias could not be verified.".into(),
            "Check which release the alias refers to and compare it with Packagist's affected version ranges.",
        ),
        LimitReason::Admission => (
            format!(
                "The service could not complete its Composer advisory check. {}",
                cause(source_reason)
            ),
            "Check the package and version directly against Packagist advisories.",
        ),
        LimitReason::OtherPolicies => other_policies(policy),
    };
    Limitation {
        reason: gap.reason.clone(),
        package: gap.name.clone(),
        version: policy.and_then(|policy| policy.version.clone()),
        explanation,
        next_step,
    }
}

fn other_policies(policy: Option<&Policy>) -> (String, &'static str) {
    let labels: Vec<_> = policy
        .into_iter()
        .flat_map(|p| &p.unchecked_categories)
        .filter_map(|category| {
            Some(match category.as_str() {
                "malware" => "malware",
                "abandoned" => "abandoned packages",
                "cooldown" => "release cooldown",
                "custom_lists" => "custom lists",
                _ => return None,
            })
        })
        .collect();
    let subject = if labels.is_empty() {
        "Composer security policies outside advisory blocking".into()
    } else {
        format!("Composer policies for {}", labels.join(", "))
    };
    (
        format!("{subject} were not checked."),
        "Check the applicable policy settings in Composer.",
    )
}

fn cause(reason: Option<&str>) -> String {
    let message = match reason {
        Some("producer_absent") => {
            "The service received no policy settings from the manifest parser."
        }
        Some("malformed") => "The manifest parser could not interpret the settings.",
        Some("withheld") => "The policy settings were withheld.",
        Some("transport") => "The connection to Packagist failed.",
        Some("timeout") => "The Packagist request timed out.",
        Some("unsupported_range") => "An affected version range could not be evaluated.",
        Some("incomplete_details") => "The advisory details were incomplete.",
        Some("invalid_response") => "Packagist returned an unreadable advisory response.",
        Some("omitted_name") => {
            "Packagist omitted the requested package from the advisory response."
        }
        Some("response_too_large") => "The advisory response exceeded the service's size limit.",
        Some("local_rate_limit") => "The advisory check reached the service's rate limit.",
        Some("local_advisory_worker_failed") => "The service's advisory check failed.",
        Some(reason)
            if let Some(status) = reason
                .strip_prefix("http_")
                .and_then(|code| code.parse::<u16>().ok()) =>
        {
            return format!("Packagist returned HTTP {status}.");
        }
        Some(_) => "The service reported a cause Scan could not interpret.",
        None => "The report did not explain why.",
    };
    message.into()
}
