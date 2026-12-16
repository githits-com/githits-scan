//! Published component observations and advisory evidence from audit results.

use serde::{Deserialize, Serialize};

use super::wire::{Additional, nullable, optional};

use crate::api::{ApiError, UploadError, UploadFile, UploadSet};
use crate::audit::inventory::{Observation as Entry, Scope};

pub(crate) fn upload(entries: &[Entry]) -> Result<UploadSet, UploadError> {
    // One flow mapping per line keeps the YAML simple and quotes all untrusted scalars.
    let mut contents = String::from("schema_version: 1\ncomponents:\n");
    for entry in entries {
        contents.push_str("  - ");
        contents
            .push_str(&serde_json::to_string(entry).map_err(|_| UploadError::ComponentEncoding)?);
        contents.push('\n');
        if contents.len() as u64 > crate::api::MAX_FILE_BYTES {
            break;
        }
    }
    UploadSet::try_new(vec![UploadFile {
        path: "component.yml".into(),
        contents,
    }])
}

pub(crate) fn verify(report: &super::Report, entries: &[Entry]) -> Result<(), ApiError> {
    if entries.is_empty() {
        return Ok(());
    }
    if report.data.components.as_ref().is_some_and(|c| {
        c.rows.len() == entries.len()
            && c.rows
                .iter()
                .zip(entries)
                .all(|(row, item)| row.observation.matches(item))
    }) {
        return Ok(());
    }
    Err(ApiError::protocol(
        "the service did not return matching results for all submitted SBOM components",
    ))
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct Components {
    #[serde(flatten, skip_serializing)]
    _additional: Additional,
    pub rows: Vec<Row>,
    pub summary: Summary,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct Row {
    #[serde(flatten)]
    pub observation: Observation,
    pub findings: Vec<Finding>,
    pub incomplete_checks: Vec<Gap>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct Observation {
    #[serde(flatten, skip_serializing)]
    _additional: Additional,
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub assessed_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_feed_last_checked_at: Option<String>,
    pub id: String,
    #[serde(deserialize_with = "nullable")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_ref: Option<String>,
    #[serde(deserialize_with = "nullable")]
    pub path: Option<String>,
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub repository_url: Option<String>,
    pub target: String,
    #[serde(deserialize_with = "nullable")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_commit_sha: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct Finding {
    #[serde(flatten, skip_serializing)]
    _additional: Additional,
    pub advisory_id: String,
    pub aliases: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_sha: Option<String>,
    pub evidence: Vec<Evidence>,
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub fixed_in_versions: Option<Vec<String>>,
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub matched_ranges: Option<Vec<String>>,
    pub related_advisory_ids: Vec<String>,
    pub scope: String,
    #[serde(deserialize_with = "nullable")]
    pub severity_score: Option<f64>,
    #[serde(deserialize_with = "nullable")]
    pub severity_type: Option<String>,
    #[serde(deserialize_with = "nullable")]
    pub summary: Option<String>,
    pub verified_remedies: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct Gap {
    #[serde(flatten, skip_serializing)]
    _additional: Additional,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advisory_count: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advisory_id: Option<String>,
    pub check: String,
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    diverged_fix_boundary: Option<DivergedFixBoundary>,
    pub message: String,
    pub next_step: String,
    pub reason: String,
    #[serde(deserialize_with = "nullable")]
    pub retry_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sample_advisory_ids: Option<Vec<String>>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct DivergedFixBoundary {
    #[serde(flatten, skip_serializing)]
    _additional: Additional,
    subject: String,
    fixes: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct Evidence {
    #[serde(flatten, skip_serializing)]
    _additional: Additional,
    pub advisory_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advisory_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub affected_entry_indices: Option<Vec<u64>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assessed_content_digest: Option<String>,
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub assessment_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checked_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_sha: Option<String>,
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub complete: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evaluated_at: Option<String>,
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub fixed_commits: Option<Vec<String>>,
    pub kind: String,
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub matched_git_ranges: Option<Vec<[u64; 2]>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof_kind: Option<String>,
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub reasons: Option<Vec<String>>,
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub relationship: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository_url: Option<String>,
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_modified_ns: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_stale: Option<bool>,
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub supporting_references: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub withdrawn_at: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct Summary {
    #[serde(flatten, skip_serializing)]
    _additional: Additional,
    pub findings: u64,
    pub gaps: u64,
    pub observations: u64,
}

impl Observation {
    fn matches(&self, item: &Entry) -> bool {
        let (version, kind, path) = match &item.scope {
            Scope::Package { version } => (Some(version), None, None),
            Scope::GithubWorkflow { path } => (None, Some("github_workflow"), Some(path)),
            Scope::GithubAction { path } => (None, Some("github_action"), path.as_ref()),
        };
        self.id == item.id
            && self.target == item.target
            && self.version.as_ref() == version
            && self.kind.as_deref() == kind
            && self.path.as_ref() == path
    }

    pub(crate) fn coordinate(&self) -> String {
        match &self.version {
            Some(version) if !self.target.ends_with(&format!("@{version}")) => {
                format!("{}@{version}", self.target)
            }
            _ => self.target.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn component_wire_contract() {
        let input = json!({
            "summary":{"observations":1,"findings":0,"gaps":1},
            "rows":[{
                "id":"runner","target":"github:example/project@v1","version":null,
                "kind":"github_action","path":null,"findings":[],"future_key":12,
                "incomplete_checks":[{
                    "check":"future_check","reason":"future_reason","message":"Missing evidence.",
                    "next_step":"","retry_at":null
                }]
            }]
        });
        let facts: Components = serde_json::from_value(input.clone()).expect("component evidence");
        let mut output = serde_json::to_value(facts).expect("component evidence");
        assert!(output["rows"][0].get("future_key").is_none());
        assert_eq!(
            output["rows"][0]["incomplete_checks"],
            input["rows"][0]["incomplete_checks"]
        );
        assert_eq!(
            output["rows"][0].get("version"),
            Some(&serde_json::Value::Null)
        );
        output["rows"][0]
            .as_object_mut()
            .expect("usage")
            .remove("version");
        assert!(serde_json::from_value::<Components>(output).is_err());
        let mut invalid = input;
        invalid["rows"][0]["incomplete_checks"][0]["message"] = 1.into();
        assert!(serde_json::from_value::<Components>(invalid).is_err());
    }

    #[test]
    fn component_gap_metadata_is_independently_optional_and_typed() {
        let base = json!({
            "check":"repository_ancestry","reason":"ancestry_pack_limit",
            "message":"Some checks were incomplete.","next_step":"","retry_at":null
        });
        for (field, valid, invalid) in [
            ("advisory_count", json!(7), json!(-1)),
            ("sample_advisory_ids", json!(["GHSA-example"]), json!([1])),
        ] {
            let mut input = base.clone();
            input[field] = valid;
            let gap: Gap = serde_json::from_value(input.clone()).expect("gap");
            assert_eq!(serde_json::to_value(gap).expect("gap"), input);
            input[field] = serde_json::Value::Null;
            let gap: Gap = serde_json::from_value(input.clone()).expect("absent metadata");
            assert_eq!(serde_json::to_value(gap).expect("gap"), base);
            input[field] = invalid;
            assert!(serde_json::from_value::<Gap>(input).is_err());
        }
    }

    #[test]
    fn component_gap_metadata_requires_compared_commits_when_present() {
        for boundary in [
            json!(null),
            json!({"subject":"abc"}),
            json!({"fixes":["def"]}),
            json!({"subject":"abc","fixes":[1]}),
            json!(["abc", ["def"]]),
        ] {
            let input = json!({
                "check":"repository_ancestry","reason":"diverged_git_fix_boundary",
                "message":"The commits diverged.","next_step":"","retry_at":null,
                "diverged_fix_boundary":boundary
            });
            assert!(serde_json::from_value::<Gap>(input).is_err(), "{boundary}");
        }
    }

    #[test]
    fn audit_sbom_upload_limit_is_inclusive() {
        let mut item = Entry {
            id: "item-1".into(),
            target: "npm:a".into(),
            scope: Scope::Package {
                version: "1".into(),
            },
        };
        let size = upload(std::slice::from_ref(&item)).expect("base").files()[0]
            .contents
            .len();
        let limit = usize::try_from(crate::api::MAX_FILE_BYTES).expect("limit");
        item.target.push_str(&"a".repeat(limit - size));
        let set = upload(std::slice::from_ref(&item)).expect("exact");
        assert_eq!(set.files()[0].contents.len(), limit);
        item.target.push('a');
        assert!(matches!(
            upload(&[item]),
            Err(UploadError::FileTooLarge { .. })
        ));
    }
}
