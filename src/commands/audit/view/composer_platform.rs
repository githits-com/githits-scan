//! Composer evidence shared by compact JSON and terminal reports.

use std::path::Path;

use serde::Serialize;

use crate::api::audit::{composer_platform as wire, report::ResolutionGap};
use crate::catalog::{self, Owner, Role};

const HOST_CHECK: &str = "Run `composer check-platform-reqs --lock` from this lockfile's directory in the deployment environment.";
const RUNTIME_HOST_CHECK: &str = "Run `composer check-platform-reqs --lock --no-dev` from this lockfile's directory in the deployment environment.";

#[derive(Serialize)]
pub(in crate::commands::audit) struct Platform {
    pub path: String,
    pub view: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inventory_complete: Option<bool>,
    pub counts: wire::Counts,
    pub truncated: bool,
    pub examples: Vec<Example>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub next_steps: Vec<&'static str>,
}

#[derive(Serialize)]
pub(in crate::commands::audit) struct Example {
    #[serde(flatten)]
    pub evidence: wire::Example,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_step: Option<usize>,
}

impl Platform {
    pub(super) fn new(value: &wire::Platform, manifests: &[String]) -> Self {
        let missing_manifest = owner_was_omitted(&value.path, manifests);
        let mut next_steps = Vec::new();
        let examples = value
            .examples
            .iter()
            .map(|example| Example {
                evidence: example.clone(),
                next_step: next_step(&value.view, example, missing_manifest)
                    .map(|step| index_step(&mut next_steps, step)),
            })
            .collect();
        Self {
            path: value.path.clone(),
            view: value.view.clone(),
            inventory_complete: value.inventory_complete,
            counts: value.counts.clone(),
            truncated: value.truncated,
            examples,
            next_steps,
        }
    }
}

fn index_step(steps: &mut Vec<&'static str>, step: &'static str) -> usize {
    if let Some(position) = steps.iter().position(|existing| *existing == step) {
        return position;
    }
    let position = steps.len();
    steps.push(step);
    position
}

fn owner_was_omitted(lockfile: &str, manifests: &[String]) -> bool {
    let path = Path::new(lockfile);
    let Some(class) = catalog::classify(path) else {
        return false;
    };
    let Role::Lockfile(Owner::Named(owner)) = class.role else {
        return false;
    };
    let owner = path.with_file_name(owner);
    manifests
        .iter()
        .all(|manifest| Path::new(manifest) != owner)
}

fn next_step(view: &str, evidence: &wire::Example, missing_manifest: bool) -> Option<&'static str> {
    if evidence.status == "incompatible" {
        return match evidence.reason.as_str() {
            "declared_target_cannot_satisfy"
            | "declared_target_conflicts"
            | "active_platform_replaced" => Some(
                "Check `config.platform` against the deployment target. For an intentional target, choose compatible dependencies and regenerate `composer.lock`.",
            ),
            "recorded_supplier_conflicts" => Some(
                "Resolve the conflicting package requirements before regenerating `composer.lock`.",
            ),
            _ => None,
        };
    }
    if evidence.status != "unverified" {
        return None;
    }
    match evidence.reason.as_str() {
        "missing_target"
        | "inherited_target_presence_unverified"
        | "host_capability_unavailable" => match view {
            "runtime" => Some(RUNTIME_HOST_CHECK),
            "full" => Some(HOST_CHECK),
            _ => None,
        },
        "supplier_evidence_unavailable" | "root_supply_unavailable" if missing_manifest => {
            Some("Include the matching `composer.json` to check project-supplied capabilities.")
        }
        "ambiguous_target" | "invalid_target" => Some(
            "Check the capability in `config.platform` and regenerate `composer.lock` with Composer.",
        ),
        _ => None,
    }
}

/// A bounded example replaces only the corresponding generic human diagnosis.
pub(super) fn represents(platforms: &[wire::Platform], gap: &ResolutionGap) -> bool {
    let status = match gap.reason.as_str() {
        "composer_platform_unverified" => "unverified",
        "composer_declared_platform_unsatisfied" => "incompatible",
        _ => return false,
    };
    let (Some(capability), Some(context_reason)) = (&gap.name, &gap.context_reason) else {
        return false;
    };
    platforms.iter().any(|platform| {
        platform.path == gap.path
            && platform.examples.iter().any(|example| {
                example.capability == *capability
                    && example.status == status
                    && example.reason == *context_reason
            })
    })
}
