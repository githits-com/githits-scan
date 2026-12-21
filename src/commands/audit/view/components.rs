//! Component results with local audit policy annotations.

use serde::Serialize;

use crate::api::audit::components as wire;
use crate::api::audit::wire::AdvisoryCheckGap;
use crate::audit::{component_attention, ignored};
use crate::config::{AdvisoryIgnore, Audit};
use crate::coverage::Attention;

#[derive(Serialize)]
pub(in crate::commands::audit) struct Components {
    pub summary: wire::Summary,
    pub rows: Vec<Row>,
}

#[derive(Serialize)]
pub(in crate::commands::audit) struct Row {
    #[serde(flatten)]
    pub observation: wire::Observation,
    #[serde(skip)]
    pub support: Option<String>,
    pub findings: Vec<Finding>,
    pub incomplete_checks: Vec<Gap>,
}

#[derive(Serialize)]
pub(in crate::commands::audit) struct Finding {
    #[serde(flatten)]
    pub facts: wire::Finding,
    #[serde(skip)]
    pub support: Vec<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub ignored: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ignore: Option<AdvisoryIgnore>,
}

#[derive(Serialize)]
pub(in crate::commands::audit) struct Gap {
    #[serde(flatten)]
    pub facts: AdvisoryCheckGap,
    pub actionable: Attention,
}

impl Components {
    pub(super) fn new(facts: &wire::Components, policy: &Audit) -> Self {
        Self {
            summary: facts.summary.clone(),
            rows: facts.rows.iter().map(|row| Row::new(row, policy)).collect(),
        }
    }

    pub(in crate::commands::audit) fn findings(&self) -> impl Iterator<Item = &Finding> {
        self.rows.iter().flat_map(|row| &row.findings)
    }
}

impl Row {
    fn new(row: &wire::Row, policy: &Audit) -> Self {
        Self {
            observation: row.observation.clone(),
            support: None,
            findings: row
                .findings
                .iter()
                .map(|facts| {
                    let ignore = ignored(policy, &facts.advisory_id).cloned();
                    Finding {
                        facts: facts.clone(),
                        support: Vec::new(),
                        ignored: ignore.is_some(),
                        ignore,
                    }
                })
                .collect(),
            incomplete_checks: row
                .incomplete_checks
                .iter()
                .map(|facts| Gap {
                    actionable: component_attention(row, facts, policy),
                    facts: facts.clone(),
                })
                .collect(),
        }
    }
}
