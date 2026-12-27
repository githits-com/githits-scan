//! Network-free v3 replay of the exact selected and rejected action evidence.
use super::*;
use serde_json::{Value, json};
use std::path::PathBuf;

const REC: &str = "/remediation/recommendations/0";
const RESOLVED: &str = "Project verification found a solution under the reported inputs.";
const ABSENT: &str = "This report contains no project verification for these changes.";

pub(super) fn cases() -> Value {
    serde_json::from_str(include_str!("../fixtures/audit/project-verification.json"))
        .expect("project verification cases")
}

fn archive(action: &Value) -> Value {
    let coordinate = &action["coordinate"];
    let path = action["paths"][0].as_str().expect("lock or manifest");
    let manifest = action["project_verification"]["scopes"][0]["edits"][0]["path"]
        .as_str()
        .expect("edited manifest");
    let input = include_str!("../fixtures/audit/analysis.json")
        .replace("package-lock.json", path)
        .replace("package.json", manifest)
        .replace("\"npm\"", &coordinate["registry"].to_string())
        .replace("\"demo\"", &coordinate["name"].to_string())
        .replace("\"1.0.0\"", &coordinate["version"].to_string());
    let mut saved: Value = serde_json::from_str(&input).expect("analysis");
    let r = record(&mut saved);
    r["changes"].as_array_mut().expect("changes").truncate(1);
    r["changes"][0]["target_version"] = action["target_version"].clone();
    r["checks"]["deprecated_target"] = false.into();
    r["project_verification"] = action["project_verification"].clone();
    let trace = &mut saved["producer_report"]["remediation"]["trace"];
    trace["occurrences"]
        .as_array_mut()
        .expect("occurrences")
        .truncate(1);
    trace["relations"] = json!([]);
    saved
}

fn record(saved: &mut Value) -> &mut Value {
    saved["producer_report"]
        .pointer_mut(REC)
        .expect("recommendation")
}

fn file(saved: &Value, root: &Path) -> PathBuf {
    let path = root.join("verification.json");
    fs::write(&path, serde_json::to_vec(saved).expect("archive JSON")).expect("save fixture");
    path
}

fn replay(path: &Path, args: &[&str]) -> Output {
    let output = offline(path, args);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    output
}

fn json_record(path: &Path, args: &[&str]) -> Value {
    let output = replay(path, args);
    let rendering: Value = serde_json::from_slice(&output.stdout).expect("compact JSON");
    rendering.pointer(REC).expect("recommended action").clone()
}

#[test]
fn audit_project_verification_renders_equivalent_selected_evidence() {
    let cases = cases();
    for (ecosystem, name, edit, contexts) in [
        (
            "composer",
            "packagist:twig/twig@2.16.1",
            "The proposed edit changes the twig/twig requirement in locked/composer.json from 2.16.1 to 3.27.0.",
            Some("full"),
        ),
        (
            "cargo",
            "crates:upgrade-route@1.0.0",
            "The proposed edit changes the upgrade-route requirement in member-b/Cargo.toml from =1.0.0 to =1.1.0.",
            Some("normal, build"),
        ),
        (
            "go",
            "go:example.test/driver@v1.0.0",
            "The proposed edit changes the go setting in go.mod from 1.23 to 1.27.",
            None,
        ),
        (
            "python",
            "pypi:flask@2.3.3",
            "The proposed edit changes the flask requirement in pyproject.toml from ==2.3.3 to ===3.1.3.",
            Some("Lock region 0, Lock region 1"),
        ),
    ] {
        let action = &cases[ecosystem];
        let saved = archive(action);
        let root = repo();
        let path = file(&saved, root.path());
        let context_line = contexts.map_or_else(String::new, |contexts| {
            format!("Checked contexts include {contexts}.")
        });
        for args in [&[][..], &["--details"][..], &["--explain", name][..]] {
            let text = prose(&stdout(&replay(&path, args)));
            assert!(text.contains(RESOLVED), "{ecosystem}: {text}");
            assert!(text.contains(edit), "{ecosystem}: {text}");
            assert_eq!(
                text.contains("Checked contexts"),
                contexts.is_some(),
                "{text}"
            );
            assert!(text.contains(&context_line), "{text}");
            assert!(!text.contains("change_refs"), "{text}");
            assert!(!text.contains("declaration_index"), "{text}");
            assert!(!text.contains("declared_platform"), "{text}");
        }
        for args in [&["--json"][..], &["--explain", name, "--json"][..]] {
            assert_eq!(
                json_record(&path, args)["project_verification"],
                action["project_verification"]
            );
        }
    }
}

#[test]
fn audit_project_verification_keeps_rejected_action_and_remaining_advisory_separate() {
    let cases = cases();
    let mut saved = archive(&cases["composer"]);
    let rejection = &cases["rejection"];
    let report = &mut saved["producer_report"];
    let mut remaining = report["findings"]["vulnerabilities"][0].clone();
    remaining["advisory_id"] = "GHSA-remaining".into();
    report["findings"]["vulnerabilities"]
        .as_array_mut()
        .expect("findings")
        .push(remaining);
    report["summary"]["vulnerabilities"] = 2.into();
    let r = record(&mut saved);
    r["outcome"] = "partial".into();
    r["remaining_finding_refs"] = json!([1]);
    r["search_detail_status"] = "retained".into();
    r["search_details"] = json!([rejection]);

    let root = repo();
    let path = file(&saved, root.path());
    let name = "packagist:twig/twig@2.16.1";
    for args in [&[][..], &["--details"][..], &["--explain", name][..]] {
        let text = prose(&stdout(&replay(&path, args)));
        assert!(text.contains(RESOLVED), "{text}");
        for expected in [
            "Rejected candidate packagist:twig/twig 2.16.1 -> 3.31.1.",
            "Project inputs include default/composer.json.",
            "The proposed edit changes the twig/twig requirement in default/composer.json from 2.16.1 to 3.31.1.",
            "The declared platform cannot satisfy the proposed release. (php)",
            "Review the recorded requirement.",
            "GHSA-remaining",
        ] {
            assert!(text.contains(expected), "missing {expected} in {text}");
        }
        assert!(
            !text.contains("composer_declared_platform_unsatisfied"),
            "{text}"
        );
        assert!(!text.contains("review_requirement"), "{text}");
    }
    let compact = json_record(&path, &["--json"]);
    let explained = json_record(&path, &["--explain", name, "--json"]);
    let mut expected = rejection.clone();
    expected
        .as_object_mut()
        .expect("detail")
        .remove("finding_refs");
    for r in [&compact, &explained] {
        assert_eq!(r["search_details"], json!([expected]));
        assert_eq!(r["remaining_findings"][0]["advisory"], "GHSA-remaining");
    }
}

#[test]
fn audit_project_verification_conflict_and_unfamiliar_verdict_keep_advisory_facts() {
    let cases = cases();
    let mut action = cases["rejection"]["changes"][0].clone();
    action["project_verification"] = cases["rejection"]["project_verification"].clone();
    let root = repo();
    for (outcome, verdict) in [
        (
            "conflict",
            "Project verification found a conflict for these changes.",
        ),
        (
            "future_outcome",
            "Scan could not interpret the service's project verification result.",
        ),
    ] {
        action["project_verification"]["outcome"] = outcome.into();
        action["project_verification"]["scopes"][0]["outcome"] = outcome.into();
        let saved = archive(&action);
        let path = file(&saved, root.path());
        let text = prose(&stdout(&replay(&path, &[])));
        assert!(
            text.contains("Candidate: packagist:twig/twig 2.16.1 -> 3.31.1"),
            "{text}"
        );
        assert!(text.contains(verdict), "{text}");
        assert!(
            !text.contains("Suggested updates") && !text.contains("future_outcome"),
            "{text}"
        );
        let compact = json_record(&path, &["--json"]);
        assert_eq!(compact["addressed_findings"][0]["advisory"], "GHSA-example");
        assert_eq!(compact["checks"]["advisories"], "non_affecting");
        assert_eq!(compact["project_verification"]["outcome"], outcome);
    }
}

#[test]
fn audit_project_verification_distinguishes_incomplete_unchecked_and_absent() {
    let cases = cases();
    let mut saved = archive(&cases["python"]);
    let root = repo();
    for (outcome, reason, next, expected) in [
        (
            "incomplete",
            "The uv cutoff requires upload dates for transitive candidates.",
            "none_available",
            "Project verification could not fully check these changes.",
        ),
        (
            "not_checked",
            "Audit recorded no whole-project replay for this action and source.",
            "none_available",
            "The service did not check whether these changes work with the whole project.",
        ),
    ] {
        let verification = &mut record(&mut saved)["project_verification"];
        verification["outcome"] = outcome.into();
        verification["scopes"][0]["outcome"] = outcome.into();
        verification["scopes"][0]["reason"] =
            json!({"code": "test_only_reason", "message": reason, "next_action": next});
        let path = file(&saved, root.path());
        let text = prose(&stdout(&replay(&path, &[])));
        assert!(text.contains(expected) && text.contains(reason), "{text}");
        assert!(
            !text.contains(ABSENT) && !text.contains("test_only_reason"),
            "{text}"
        );
        assert_eq!(
            json_record(&path, &["--json"])["project_verification"]["outcome"],
            outcome
        );
    }
    let r = record(&mut saved);
    r.as_object_mut()
        .expect("recommendation")
        .remove("project_verification");
    r["search_detail_status"] = "not_retained".into();
    r["search_details"] = json!([]);
    let path = file(&saved, root.path());
    let text = prose(&stdout(&replay(&path, &[])));
    assert!(text.contains(ABSENT), "{text}");
    assert!(
        !text.contains("did not check whether these changes"),
        "{text}"
    );
    assert!(
        json_record(&path, &["--json"])
            .get("project_verification")
            .is_none()
    );
}

#[test]
fn audit_project_verification_routine_unchecked_keeps_the_verdict_without_repeating_the_reason() {
    let mut saved: Value =
        serde_json::from_str(include_str!("../fixtures/audit/analysis.json")).expect("analysis");
    let routine_message = "Audit recorded no whole-project replay for this action and source.";
    let verification = json!({
        "outcome": "not_checked",
        "scopes": [{
            "outcome": "not_checked",
            "paths": ["package-lock.json"],
            "change_refs": [0, 1],
            "reason": {
                "code": "whole_project_replay_not_run",
                "message": routine_message,
                "next_action": "none_available"
            }
        }]
    });
    let r = record(&mut saved);
    r["project_verification"] = verification.clone();
    r["changes"][1]["deprecated_target"] = false.into();
    r["checks"]["deprecated_target"] = false.into();
    let root = repo();
    let path = file(&saved, root.path());
    let text = prose(&stdout(&replay(&path, &[])));
    assert!(
        text.contains(
            "The service did not check whether these changes work with the whole project."
        ),
        "{text}"
    );
    assert!(
        text.contains("Project inputs include package-lock.json."),
        "{text}"
    );
    assert!(!text.contains(routine_message), "{text}");
    assert_eq!(
        json_record(&path, &["--json"])["project_verification"],
        verification
    );
    let output = replay(&path, &["--presentation-json"]);
    let presentation: Value = serde_json::from_slice(&output.stdout).expect("presentation JSON");
    assert_eq!(
        presentation.pointer(REC).expect("action")["details_recommended"],
        false
    );
}

#[test]
fn audit_project_verification_uses_action_indices_even_without_a_retained_trace() {
    let root = repo();
    let mut saved: Value =
        serde_json::from_str(include_str!("../fixtures/audit/analysis.json")).expect("analysis");
    let r = record(&mut saved);
    r["project_verification"] = json!({
        "outcome": "incomplete",
        "scopes": [
            {"paths": ["child/package-lock.json"], "change_refs": [1], "outcome": "resolved"},
            {"paths": ["package-lock.json"], "change_refs": [0, 1], "outcome": "incomplete",
             "reason": {"code": "project_action_not_replayed_together",
                        "message": "Audit checked a different set of changes in this source."}}
        ]
    });
    r["changes"][1]["paths"] = json!(["package-lock.json", "child/package-lock.json"]);
    r["occurrence_refs"] = json!([]);
    for change in r["changes"].as_array_mut().expect("changes") {
        change
            .as_object_mut()
            .expect("change")
            .remove("occurrence_refs");
    }
    saved["producer_report"]["remediation"]["trace"] =
        json!({"status":"not_retained", "occurrences": [], "relations": []});
    let path = file(&saved, root.path());
    let text = prose(&stdout(&replay(&path, &["--details"])));
    assert!(
        text.contains(
            "For npm:parent 2.0.0 -> 2.1.0 in child/package-lock.json, the changes resolve."
        ),
        "{text}"
    );
    assert!(text.contains("For npm:demo 1.0.0 -> 1.1.1 and npm:parent 2.0.0 -> 2.1.0 in package-lock.json, the check is incomplete."), "{text}");
    assert_eq!(
        json_record(&path, &["--json"])["project_verification"],
        record(&mut saved)["project_verification"]
    );
}

#[test]
fn audit_project_verification_rejects_malformed_consumed_scope_relationships() {
    let cases = cases();
    let mut saved = archive(&cases["composer"]);
    let root = repo();
    let verification = &cases["composer"]["project_verification"];
    for (field, invalid) in [
        ("change_refs", json!([1])),
        ("change_refs", json!([0, 0])),
        ("contexts", json!([])),
        ("edits", Value::Null),
    ] {
        let mut malformed = verification.clone();
        malformed["scopes"][0][field] = invalid;
        record(&mut saved)["project_verification"] = malformed;
        let output = offline(&file(&saved, root.path()), &["--json"]);
        assert_eq!(
            output.status.code(),
            Some(2),
            "{field}: {}",
            stderr(&output)
        );
        assert!(output.stdout.is_empty(), "{field}");
    }
    let r = record(&mut saved);
    r["project_verification"] = verification.clone();
    let mut rejected = cases["rejection"].clone();
    rejected["project_verification"]["scopes"][0]["change_refs"] = json!([1]);
    r["search_details"] = json!([rejected]);
    r["search_detail_status"] = "retained".into();
    let output = offline(&file(&saved, root.path()), &["--json"]);
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    assert_eq!(output.stdout, [] as [u8; 0]);
}

#[test]
fn audit_project_verification_replays_a_v3_analysis() {
    let cases = cases();
    let mut saved = archive(&cases["composer"]);
    let mut rejection = cases["rejection"].clone();
    rejection["project_verification"]["scopes"][0]["unconsumed_field"] = "discard this".into();
    let r = record(&mut saved);
    r["search_detail_status"] = "retained".into();
    r["search_details"] = json!([rejection]);
    let root = repo();
    let path = root.path().join("saved.json");
    fs::write(&path, serde_json::to_vec(&saved).expect("archive JSON")).expect("analysis");
    let output = offline(&path, &["--json"]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    let facts: Value = serde_json::from_slice(&output.stdout).expect("compact JSON");
    assert_eq!(facts["analysis"]["producer_schema_version"], 3);
    let stored_record = facts.pointer(REC).expect("replayed recommendation");
    assert_eq!(
        stored_record["project_verification"],
        cases["composer"]["project_verification"]
    );
    let mut expected = cases["rejection"].clone();
    expected
        .as_object_mut()
        .expect("legacy search detail")
        .remove("finding_refs");
    assert_eq!(stored_record["search_details"], json!([expected]));
}

#[test]
fn audit_project_verification_shares_a_majority_uv_prerequisite_in_native_text() {
    let mut saved = archive(&cases()["python"]);
    let mut recommendations = Vec::new();
    for (version, lock, manifest) in [
        ("3.1.3", "server/uv.lock", "server/pyproject.toml"),
        ("3.1.4", "server/uv.lock", "server/pyproject.toml"),
        ("3.1.5", "worker/uv.lock", "worker/pyproject.toml"),
    ] {
        let mut action = record(&mut saved).clone();
        action["changes"][0]["target_version"] = version.into();
        action["project_verification"] = json!({
            "outcome": "incomplete",
            "scopes": [{
                "paths": [lock, manifest],
                "change_refs": [0],
                "outcome": "incomplete",
                "reason": {
                    "code": "uv_recorded_project_unverified",
                    "message": "A diagnostic reason for the missing match",
                    "next_action": "none_available"
                }
            }]
        });
        recommendations.push(action);
    }
    recommendations[0]["search_detail_status"] = "retained".into();
    recommendations[0]["search_details"] = json!([{
        "kind": "project_verification",
        "changes": [{
            "coordinate": cases()["python"]["coordinate"],
            "target_version": "3.2.0",
            "paths": ["server/uv.lock"]
        }],
        "finding_refs": [0],
        "project_verification": recommendations[0]["project_verification"]
    }]);
    saved["producer_report"]["remediation"]["recommendations"] = json!(recommendations);
    let root = repo();
    let path = file(&saved, root.path());
    let shared = "GitHits could not match server/uv.lock to server/pyproject.toml";
    let other = "GitHits could not match worker/uv.lock to worker/pyproject.toml";
    for args in [&[][..], &["--details"][..]] {
        let text = prose(&stdout(&replay(&path, args)));
        assert_eq!(text.matches(shared).count(), 1, "{text}");
        assert_eq!(text.matches(other).count(), 1, "{text}");
        assert!(text.contains("2 of 3 recommendations"), "{text}");
        assert!(text.contains("Upload both files together."), "{text}");
        assert_eq!(
            text.matches("Project inputs include server/uv.lock, server/pyproject.toml. See the shared uv project check above.")
                .count(),
            2,
            "{text}"
        );
        assert!(
            text.contains("Rejected candidate pypi:flask 2.3.3 -> 3.2.0."),
            "{text}"
        );
        assert_eq!(
            text.matches("The uv project check described above also applies to this candidate.")
                .count(),
            1,
            "{text}"
        );
        for version in ["3.1.3", "3.1.4", "3.1.5"] {
            assert!(text.contains(&format!("-> {version}")), "{text}");
        }
        assert!(!text.contains("A diagnostic reason"), "{text}");
    }

    let facts: Value =
        serde_json::from_slice(&replay(&path, &["--json"]).stdout).expect("audit JSON");
    for (index, action) in recommendations.iter().enumerate() {
        assert_eq!(
            facts["remediation"]["recommendations"][index]["project_verification"],
            action["project_verification"]
        );
    }
    let presented = stdout(&replay(&path, &["--presentation-json"]));
    assert!(presented.matches(shared).count() >= 2, "{presented}");
    let sarif = stdout(&replay(&path, &["--sarif"]));
    assert!(sarif.matches(shared).count() >= 3, "{sarif}");

    saved["producer_report"]["remediation"]["recommendations"]
        .as_array_mut()
        .expect("recommendations")
        .remove(0);
    let path = file(&saved, root.path());
    let equal = prose(&stdout(&replay(&path, &["--details"])));
    assert!(equal.contains(shared) && equal.contains(other), "{equal}");
    assert!(!equal.contains("recommendations"), "{equal}");
}

#[test]
fn audit_project_verification_keeps_distinct_uv_scopes_with_the_candidate() {
    let mut saved = archive(&cases()["python"]);
    let mut first = record(&mut saved).clone();
    let scopes = ["server", "worker"].map(|project| {
        json!({
                "paths": [format!("{project}/uv.lock")],
                "change_refs": [0],
                "outcome": "incomplete",
                "reason": {
                    "code": "uv_recorded_project_unverified",
                    "message": "A diagnostic reason for the missing match",
                    "next_action": "none_available"
                }
        })
    });
    first["project_verification"] = json!({"outcome": "incomplete", "scopes": scopes});
    let mut second = first.clone();
    second["changes"][0]["target_version"] = "3.1.5".into();
    saved["producer_report"]["remediation"]["recommendations"] = json!([first, second]);
    let root = repo();
    let path = file(&saved, root.path());
    for args in [&[][..], &["--details"][..]] {
        let text = prose(&stdout(&replay(&path, args)));
        for project in ["server", "worker"] {
            let check =
                format!("GitHits could not match {project}/uv.lock to {project}/pyproject.toml");
            assert_eq!(text.matches(&check).count(), 2, "{text}");
        }
        assert!(
            !text.contains("See the shared uv project check above."),
            "{text}"
        );
    }
}
