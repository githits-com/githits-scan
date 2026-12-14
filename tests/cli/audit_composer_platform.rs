//! Audit v3 platform evidence captured for the pinned Composer fixture controls.

use super::*;
use serde_json::{Value, json};

const CHECK: &str = "composer check-platform-reqs --lock";

fn platform_report(case: &str) -> Value {
    let mut cases: Value =
        serde_json::from_str(include_str!("../fixtures/audit/composer-platform.json"))
            .expect("producer controls");
    let mut platform = cases[case].take();
    let resolution = platform
        .as_object_mut()
        .expect("platform view")
        .remove("resolution");
    let mut report = clean();
    report["unknowns"]["resolution"] = resolution.expect("legacy resolution rows");
    report["composer_platform"] = json!([platform]);
    report
}

fn platform_repo(standalone: bool) -> tempfile::TempDir {
    let mut inputs = vec![("composer.lock", "{}")];
    if !standalone {
        inputs.push(("composer.json", r#"{"require":{"pear/log":"^1.13"}}"#));
    }
    repository(&inputs)
}

fn online(r: &tempfile::TempDir, value: &Value, flags: &[&str]) -> Output {
    let api = server(&serde_json::to_vec(value).expect("report"));
    let output = run(r.path(), Some(&api.origin()), flags);
    assert!(output.stderr.is_empty(), "{}", stderr(&output));
    assert_eq!(api.requests().len(), 3);
    output
}

#[test]
fn audit_composer_platform_controls_keep_status_distinct_from_direct_comparison() {
    for (case, exit, counts) in [
        ("original", 0, [0, 0, 2]),
        ("compatible", 0, [2, 0, 0]),
        ("incompatible", 1, [1, 1, 0]),
        ("standalone", 0, [1, 0, 1]),
    ] {
        let report = platform_report(case);
        let root = platform_repo(case == "standalone");
        let output = online(&root, &report, &["--no-color", "-q"]);
        assert_eq!(output.status.code(), Some(exit), "{case}");
        let text = stdout(&output);
        assert!(!text.contains("composer_platform_unverified"));
        assert!(!text.contains("PHP platform requirements could not be verified"));
        assert!(!text.contains("the declared Composer platform does not satisfy the requirements"));
        match case {
            "original" => {
                assert_eq!(text.matches("PHP [composer.lock]").count(), 1, "{text}");
                assert_eq!(text.matches(CHECK).count(), 1, "{text}");
                assert!(text.contains("No declared target is recorded in the lockfile"));
                assert!(text.contains("in the deployment environment"));
                assert!(text.contains("from this lockfile's directory"));
                assert!(!text.contains("pear/pear_exception"));
            }
            "compatible" => assert!(!text.contains("Composer platform")),
            "incompatible" => {
                assert!(text.contains(
                    "Declared target 5.2.0 is incompatible with pear/log 1.13.3 (requires >5.2)"
                ));
                assert!(text.contains("Check `config.platform` against the deployment target"));
            }
            _ => {
                assert!(text.contains("Declared target 5.2.0 fails the direct comparison for pear/log 1.13.3 (requires >5.2)"));
                assert!(text.contains("The overall platform result remains unverified"));
                assert!(text.contains("Include the matching `composer.json`"));
            }
        }
        let sarif = stdout(&online(&root, &report, &["--sarif", "-q"]));
        assert!(
            !sarif.contains("PHP platform requirements could not be verified"),
            "{sarif}"
        );
        assert!(
            !sarif.contains("the declared Composer platform does not satisfy the requirements")
        );
        let output = online(&root, &report, &["--json", "-q"]);
        assert_eq!(output.status.code(), Some(exit));
        let result: Value = serde_json::from_slice(&output.stdout).expect("compact report");
        assert_eq!(result["summary"]["dependencies"], 2);
        assert_eq!(result["actionable_incomplete"], case == "incompatible");
        assert_eq!(result["incomplete"], case != "compatible");
        let view = &result["composer_platform"][0];
        assert_eq!(view["path"], "composer.lock");
        assert_eq!(view["view"], "full");
        assert_eq!(
            view["counts"],
            json!({"satisfied":counts[0],"incompatible":counts[1],"unverified":counts[2]})
        );
        assert_eq!(
            view["examples"][0]["requester"],
            json!({"name":"pear/log","version":"1.13.3"})
        );
        assert_eq!(view["examples"][0]["requirement"], ">5.2");
        assert_eq!(
            view["examples"][0]["target"],
            report["composer_platform"][0]["examples"][0]["target"]
        );
        let source = &report["composer_platform"][0]["examples"][0];
        assert!(view["examples"][0].get("guidance").is_none());
        for field in ["status", "reason", "direct_comparison", "declaration_path"] {
            assert_eq!(view["examples"][0][field], source[field], "{case} {field}");
        }
        if case == "original" {
            let steps = view["next_steps"].as_array().expect("lockfile guidance");
            assert_eq!(steps.len(), 1);
            assert_eq!(view["examples"][0]["next_step"], 0);
            assert_eq!(view["examples"][1]["next_step"], 0);
            assert!(steps[0].as_str().expect("guidance").contains(CHECK));
        }
    }
}

#[test]
fn audit_composer_platform_attributes_distinct_unverified_reasons_to_their_clauses() {
    let root = platform_repo(false);
    let mut report = platform_report("original");
    let examples = report["composer_platform"][0]["examples"]
        .as_array_mut()
        .expect("examples");
    examples[0]["reason"] = "supplier_evidence_unavailable".into();
    examples[1]["reason"] = "uninterpretable_requirement".into();
    let output = online(&root, &report, &["--no-color", "-q"]);
    assert_eq!(output.status.code(), Some(0));
    let text = stdout(&output);
    assert_eq!(text.matches("PHP [composer.lock]").count(), 1);
    assert!(text.contains(
        "pear/log 1.13.3 (requires >5.2). Project or lockfile supplier evidence is incomplete"
    ));
    assert!(text.contains("pear/pear_exception v1.0.2 (requires >=5.2.0). The recorded constraint could not be interpreted"));
}

#[test]
fn audit_composer_platform_does_not_suggest_a_manifest_that_was_uploaded() {
    let root = platform_repo(false);
    let report = platform_report("standalone");
    let output = online(&root, &report, &["--no-color", "-q"]);
    assert_eq!(output.status.code(), Some(0));
    let text = stdout(&output);
    assert!(text.contains("Project or lockfile supplier evidence is incomplete"));
    assert!(!text.contains("Include the matching"));
    let output = online(&root, &report, &["--json", "-q"]);
    let compact: Value = serde_json::from_slice(&output.stdout).expect("report");
    assert!(
        compact["composer_platform"][0]["examples"][0]
            .get("next_step")
            .is_none()
    );
}

#[test]
fn audit_composer_platform_details_and_saved_reports_keep_the_bounded_evidence() {
    let root = platform_repo(false);
    let report = platform_report("original");
    let saved = root.path().join("composer-audit.json");
    let output = online(
        &root,
        &report,
        &[
            "--json",
            "-q",
            "--save-analysis",
            saved.to_str().expect("archive path"),
        ],
    );
    assert_eq!(output.status.code(), Some(0));
    let online_json: Value = serde_json::from_slice(&output.stdout).expect("compact report");
    let replay = offline(&saved, &["--json", "-q"]);
    assert_eq!(replay.status.code(), Some(0));
    let replay_json: Value = serde_json::from_slice(&replay.stdout).expect("replayed report");
    assert_eq!(
        replay_json["composer_platform"],
        online_json["composer_platform"]
    );
    let details = offline(&saved, &["--details", "--no-color", "-q"]);
    let text = stdout(&details);
    for expected in [
        "composer.lock (runtime and development dependencies)",
        "pear/log 1.13.3 (requires >5.2)",
        "pear/pear_exception v1.0.2 (requires >=5.2.0)",
    ] {
        assert!(text.contains(expected), "{expected}: {text}");
    }
    assert_eq!(text.matches(CHECK).count(), 1, "{text}");
    assert_eq!(
        text.matches("The direct comparison could not be completed")
            .count(),
        2,
        "{text}"
    );
    let mut legacy: Value =
        serde_json::from_slice(&fs::read(&saved).expect("archive")).expect("archive JSON");
    legacy["producer_report"]
        .as_object_mut()
        .expect("report object")
        .remove("composer_platform");
    let older = root.path().join("older.json");
    fs::write(&older, serde_json::to_vec(&legacy).expect("older archive")).expect("write archive");
    let legacy = offline(&older, &["--details", "--no-color", "-q"]);
    assert_eq!(legacy.status.code(), Some(0));
    let text = stdout(&legacy);
    assert!(text.contains("PHP platform requirements could not be verified [composer.lock]"));
    assert!(!text.contains(CHECK));
}

#[test]
fn audit_composer_platform_samples_never_hide_a_different_legacy_gap() {
    let root = platform_repo(false);
    let mut report = platform_report("original");
    report["composer_platform"][0]["truncated"] = true.into();
    report["composer_platform"][0]["counts"]["unverified"] = 33.into();
    let examples = report["composer_platform"][0]["examples"]
        .as_array_mut()
        .expect("examples array");
    let template = examples[0].clone();
    for example in 2..32 {
        let mut item = template.clone();
        item["requester"]["name"] = format!("example/package-{example}").into();
        examples.push(item);
    }
    let issues = report["unknowns"]["resolution"]
        .as_array_mut()
        .expect("resolution array");
    issues.push(json!({"path":"composer.lock","name":"ext-gd","reason":"composer_platform_unverified","context_reason":"missing_target"}));
    issues.push(json!({"path":"composer.lock","name":"php","reason":"composer_declared_platform_unsatisfied"}));
    issues.push(
        json!({"path":"nested/composer.lock","name":"php","reason":"composer_platform_unverified"}),
    );
    let output = online(&root, &report, &["--no-color", "-q"]);
    assert_eq!(output.status.code(), Some(1));
    let text = stdout(&output);
    assert!(!text.contains("additional platform"));
    assert_eq!(
        text.matches("No declared target is recorded in the lockfile")
            .count(),
        1
    );
    let output = online(&root, &report, &["--details", "--no-color", "-q"]);
    assert_eq!(output.status.code(), Some(1));
    let text = stdout(&output);
    assert!(text.contains("examples for only some platform clauses"));
    assert!(text.contains("example/package-31"));
    assert!(text.contains(
        "the declared Composer platform does not satisfy the requirements [composer.lock]"
    ));
    assert!(
        text.contains("PHP platform requirements could not be verified [nested/composer.lock]")
    );
    assert!(
        text.contains("ext-gd — PHP platform requirements could not be verified [composer.lock]")
    );
    let output = online(&root, &report, &["--json", "-q"]);
    let compact: Value = serde_json::from_slice(&output.stdout).expect("report");
    assert_eq!(
        compact["composer_platform"][0]["examples"]
            .as_array()
            .expect("retained examples")
            .len(),
        32
    );
    let issues = compact["issues"].as_array().expect("issues");
    assert_eq!(issues.len(), 3);
    assert!(issues.iter().any(|issue| {
        issue["files"] == json!(["composer.lock"])
            && issue["packages"] == json!(["ext-gd", "php"])
            && issue["actionable"] == false
    }));
}

#[test]
fn audit_composer_platform_summarizes_the_count_of_omitted_incompatibilities() {
    let root = platform_repo(false);
    let mut report = platform_report("compatible");
    report["composer_platform"][0]["truncated"] = true.into();
    report["composer_platform"][0]["counts"]["incompatible"] = 1.into();
    report["unknowns"]["resolution"] = json!([{
        "path": "composer.lock", "name": "ext-gd",
        "reason": "composer_declared_platform_unsatisfied"
    }]);
    let output = online(&root, &report, &["--no-color", "-q"]);
    assert_eq!(output.status.code(), Some(1));
    let text = stdout(&output);
    assert!(text.contains(
        "[composer.lock] The service reported 1 additional platform incompatibility without retained detail"
    ));
}

#[test]
fn audit_composer_platform_runtime_guidance_uses_no_dev() {
    let root = platform_repo(false);
    let mut report = platform_report("original");
    report["composer_platform"][0]["view"] = "runtime".into();
    let output = online(&root, &report, &["--no-color", "-q"]);
    assert_eq!(output.status.code(), Some(0));
    assert!(stdout(&output).contains("composer check-platform-reqs --lock --no-dev"));
    let output = online(&root, &report, &["--json", "-q"]);
    let compact: Value = serde_json::from_slice(&output.stdout).expect("report");
    let view = &compact["composer_platform"][0];
    assert_eq!(view["examples"][0]["next_step"], 0);
    assert!(
        view["next_steps"][0]
            .as_str()
            .expect("runtime guidance")
            .contains("composer check-platform-reqs --lock --no-dev")
    );
}

#[test]
fn audit_composer_platform_keeps_a_legacy_row_with_a_different_context() {
    let root = platform_repo(false);
    let mut report = platform_report("original");
    report["unknowns"]["resolution"][0]["context_reason"] = "supplier_evidence_unavailable".into();
    let output = online(&root, &report, &["--details", "--no-color", "-q"]);
    assert_eq!(output.status.code(), Some(0));
    assert!(
        stdout(&output)
            .contains("php — PHP platform requirements could not be verified [composer.lock]")
    );
}

#[test]
fn audit_composer_platform_keeps_an_unnamed_legacy_row() {
    let root = platform_repo(false);
    let mut report = platform_report("original");
    let rows = report["unknowns"]["resolution"]
        .as_array_mut()
        .expect("legacy rows");
    let mut unnamed = rows[0].clone();
    unnamed["name"] = Value::Null;
    rows.push(unnamed);
    let output = online(&root, &report, &["--details", "--no-color", "-q"]);
    assert_eq!(output.status.code(), Some(0));
    let text = stdout(&output);
    assert!(text.contains("PHP platform requirements could not be verified [composer.lock]"));
    assert!(!text.contains("php — PHP platform requirements"));
}

#[test]
fn audit_composer_platform_group_keeps_distinct_proved_mismatches() {
    let root = platform_repo(false);
    let mut report = platform_report("incompatible");
    report["composer_platform"][0]["counts"] =
        json!({"satisfied":0,"incompatible":2,"unverified":0});
    for example in report["composer_platform"][0]["examples"]
        .as_array_mut()
        .expect("examples")
    {
        example["target"]["version"] = "5.1.0".into();
        example["status"] = "incompatible".into();
        example["reason"] = "declared_target_cannot_satisfy".into();
        example["direct_comparison"] = "mismatched".into();
    }
    let output = online(&root, &report, &["--no-color", "-q"]);
    assert_eq!(output.status.code(), Some(1));
    let text = stdout(&output);
    assert_eq!(text.matches("PHP [composer.lock]").count(), 1);
    assert_eq!(
        text.matches("Declared target 5.1.0 is incompatible")
            .count(),
        1
    );
    assert!(text.contains("pear/log 1.13.3 (requires >5.2)"));
    assert!(text.contains("pear/pear_exception v1.0.2 (requires >=5.2.0)"));
}

#[test]
fn audit_composer_platform_describes_non_requirement_clauses_and_open_values() {
    let root = platform_repo(false);
    let mut report = platform_report("original");
    let mut base = report["composer_platform"][0]["examples"][0].clone();
    base.as_object_mut()
        .expect("platform example")
        .remove("guidance");
    let mut conflict = base.clone();
    conflict["relation"] = "conflict".into();
    conflict["status"] = "incompatible".into();
    conflict["reason"] = "declared_target_conflicts".into();
    conflict["direct_comparison"] = "matched".into();
    conflict["target"] = json!({"status":"recorded","version":"8.3.0"});
    let mut replacement = conflict.clone();
    replacement["relation"] = "replace".into();
    replacement["reason"] = "active_platform_replaced".into();
    let mut disabled = conflict.clone();
    disabled["capability"] = "ext-json".into();
    disabled["relation"] = "require".into();
    disabled["reason"] = "declared_target_cannot_satisfy".into();
    disabled["direct_comparison"] = "mismatched".into();
    disabled["target"] = json!({"status":"disabled"});
    let mut inherited = base.clone();
    inherited["capability"] = "php-zts".into();
    inherited["reason"] = "inherited_target_presence_unverified".into();
    inherited["direct_comparison"] = "conditional".into();
    inherited["target"] = json!({"status":"inherited","version":"8.3.0","inherited_from":"php"});
    let mut withheld = base.clone();
    withheld["requirement"] = Value::Null;
    withheld["requirement_status"] = "withheld".into();
    withheld["reason"] = "uninterpretable_requirement".into();
    withheld["relation"] = "conflict".into();
    let mut future = base;
    future["capability"] = "ext-demo\u{001b}".into();
    future["status"] = "future_status".into();
    future["relation"] = "future_relation".into();
    report["composer_platform"][0]["examples"] =
        json!([conflict, replacement, disabled, inherited, withheld, future]);
    report["composer_platform"][0]["counts"] =
        json!({"satisfied":0,"incompatible":3,"unverified":3});
    report["unknowns"]["resolution"] = json!([
        {"path":"composer.lock","name":"php","reason":"composer_declared_platform_unsatisfied"},
        {"path":"composer.lock","name":"ext-json","reason":"composer_declared_platform_unsatisfied"}
    ]);
    let output = online(&root, &report, &["--details", "--no-color", "-q"]);
    assert_eq!(output.status.code(), Some(1));
    let text = stdout(&output);
    for wanted in [
        "conflicts with >5.2",
        "replaces >5.2",
        "explicitly disabled",
        "8.3.0 (inferred from PHP)",
        "The target matches the constraint",
        "The match depends on whether the capability is present",
        "conflicts with a withheld constraint",
        "uses an unfamiliar Composer relation for >5.2",
        "platform result Scan could not interpret",
    ] {
        assert!(text.contains(wanted), "{wanted}: {text}");
    }
    assert!(!text.contains("future_status"));
    assert!(!text.contains("future_relation"));
    assert!(!output.stdout.contains(&0x1b));
    let output = online(&root, &report, &["--no-color", "-q"]);
    assert!(stdout(&output).contains(
        "pear/log 1.13.3 (uses an unfamiliar Composer relation for >5.2). The service reported a platform result Scan could not interpret."
    ));
    let output = online(&root, &report, &["--json", "-q"]);
    let json: Value = serde_json::from_slice(&output.stdout).expect("compact report");
    assert_eq!(
        json["composer_platform"][0]["examples"][5]["status"],
        "future_status"
    );
}

#[test]
fn audit_sarif_exposes_partial_composer_platform_evidence() {
    let mut report = platform_report("compatible");
    report["composer_platform"][0]["truncated"] = true.into();
    report["composer_platform"][0]["inventory_complete"] = false.into();
    let output = online(&platform_repo(false), &report, &["--sarif", "-q"]);
    let text = stdout(&output);
    assert!(text.contains("Some locked package sections"), "{text}");
    assert!(text.contains("only some platform clauses"));
}
