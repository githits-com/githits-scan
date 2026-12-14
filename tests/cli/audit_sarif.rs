//! Exercise GitHub-facing SARIF through the same job and offline command.
use super::*;
use crate::support::audit::{bundled, combined_decisions};
use serde_json::{Value, json};

fn document(output: &Output, code: i32) -> Value {
    assert_eq!(output.status.code(), Some(code), "{}", stderr(output));
    serde_json::from_slice(&output.stdout).expect("SARIF document")
}

#[test]
fn audit_sarif_live_and_replay_keep_qualified_guidance_and_bundle_scope() {
    let root = repo();
    let archive = root.path().join("analysis.json");
    let mut report = combined_decisions();
    report["bundled"] = bundled();
    let mock = server(&serde_json::to_vec(&report).expect("fixture"));
    let live = run(
        root.path(),
        Some(&mock.origin()),
        &[
            "--sarif",
            "--save-analysis",
            archive.to_str().expect("path"),
        ],
    );
    let doc = document(&live, 1);
    assert_eq!(mock.requests().len(), 3);
    assert!(!stderr(&live).contains("preparing"));
    assert_eq!(doc["version"], "2.1.0");
    assert_eq!(
        doc,
        document(&offline(&archive, &["--sarif", "--details"]), 1)
    );
    let run = &doc["runs"][0];
    let results = run["results"].as_array().expect("results");
    assert_eq!(results.len(), 3);
    for result in results {
        let rule = &run["tool"]["driver"]["rules"]
            [usize::try_from(result["ruleIndex"].as_u64().expect("index")).expect("rule index")];
        assert_eq!(result["ruleId"], rule["id"]);
        assert_eq!(
            result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "package-lock.json"
        );
        assert!(
            result["locations"][0]["physicalLocation"]
                .get("region")
                .is_none()
        );
        assert!(result["partialFingerprints"]["primaryLocationLineHash"].is_string());
    }
    let text = results[0]["message"]["text"].as_str().expect("text");
    for expected in [
        "npm:demo@1.0.0",
        "GHSA-demo",
        "Authored example",
        "1.1.0",
        "1.1.1",
        "compatibility",
    ] {
        assert!(text.contains(expected), "{text}");
    }
    assert_eq!(
        run["tool"]["driver"]["rules"][0]["properties"]["security-severity"],
        "7.5"
    );
    assert!(
        results[1]["message"]["text"]
            .as_str()
            .expect("bundle")
            .contains("only if")
    );
    let notes = run["invocations"][0]["toolExecutionNotifications"].to_string();
    assert!(notes.contains("BUNDLE-3") && notes.contains("build-fixture-other"));
    for expected in [
        "example-parent",
        "1.2.0",
        "Some candidate or search explanations were omitted",
    ] {
        assert!(notes.contains(expected), "{notes}");
    }
    assert!(!notes.contains("required_request_excludes_target"));
    assert_eq!(run["properties"]["incomplete"], true);
}

#[test]
fn audit_sarif_relative_uris_stable_identity_and_safe_links() {
    let root = repo();
    let file = root.path().join("input.json");
    let mut report = fixture();
    let finding = &mut report["findings"]["vulnerabilities"][0];
    finding["advisory_id"] = "GHSA-1234-5678-abcd".into();
    finding["paths"] = json!([
        "a #?%/é.lock",
        "b.lock",
        "/tmp/x",
        "../x",
        "C:/x",
        "https://example.org/a"
    ]);
    write_legacy_analysis(&file, &report);
    let doc = document(&offline(&file, &["--sarif"]), 1);
    let run = &doc["runs"][0];
    assert_eq!(
        run["tool"]["driver"]["rules"][0]["helpUri"],
        "https://github.com/advisories/GHSA-1234-5678-abcd"
    );
    let results = run["results"].as_array().expect("results");
    assert_eq!(results.len(), 2);
    assert_eq!(
        results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
        "a%20%23%3F%25/%C3%A9.lock"
    );
    assert_ne!(
        results[0]["partialFingerprints"],
        results[1]["partialFingerprints"]
    );
    report["findings"]["vulnerabilities"][0]["paths"] = json!(["b.lock", "a #?%/é.lock"]);
    report["findings"]["vulnerabilities"][0]["summary"] = "Changed {title}".into();
    write_legacy_analysis(&file, &report);
    let replay = document(&offline(&file, &["--sarif"]), 1);
    assert_eq!(
        results[0]["partialFingerprints"],
        replay["runs"][0]["results"][0]["partialFingerprints"]
    );
}

#[test]
fn audit_sarif_cli_conflicts_and_clean_file() {
    for flags in [
        vec!["--json"],
        vec!["--presentation-json"],
        vec!["--explain", "npm:demo@1"],
    ] {
        let output = githits_scan()
            .args(["audit", "--from-analysis", "unused.json", "--sarif"])
            .args(flags)
            .output()
            .expect("binary");
        assert_eq!(output.status.code(), Some(2));
        assert!(stderr(&output).contains("cannot be used with"));
    }
    let root = repo();
    let path = root.path().join("report.sarif");
    let mock = server(&serde_json::to_vec(&clean()).expect("fixture"));
    let output = run(
        root.path(),
        Some(&mock.origin()),
        &["--sarif", "-o", path.to_str().expect("path")],
    );
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(output.stdout, b"");
    let doc: Value = serde_json::from_slice(&fs::read(path).expect("file")).expect("SARIF");
    assert_eq!(doc["runs"][0]["results"], json!([]));
}

#[test]
fn audit_sarif_ignores_do_not_create_alerts_or_hide_gaps() {
    let root = repo();
    let mut policy = String::from("version=1\n[lockfiles]\ninclude=['package-lock.json']\n");
    for id in ["GHSA-demo", "BUNDLE-1", "BUNDLE-2", "BUNDLE-3"] {
        use std::fmt::Write as _;
        let _ = write!(
            policy,
            "[[audit.ignore]]\nid='{id}'\nreason='Reviewed {id}'\n"
        );
    }
    fs::write(root.path().join("githits-scan.toml"), policy).expect("policy");
    let mut report = clean();
    report["findings"]["vulnerabilities"] = fixture()["findings"]["vulnerabilities"].clone();
    report["summary"]["vulnerabilities"] = 1.into();
    let mut report = combined(report);
    report["bundled"] = bundled();
    let archive = root.path().join("ignored.json");
    let mock = server(&serde_json::to_vec(&report).expect("fixture"));
    let live = run(
        root.path(),
        Some(&mock.origin()),
        &[
            "--sarif",
            "--save-analysis",
            archive.to_str().expect("file"),
        ],
    );
    let doc = document(&live, 0);
    assert_eq!(doc, document(&offline(&archive, &["--sarif"]), 0));
    let sarif = &doc["runs"][0];
    assert_eq!(sarif["results"], json!([]));
    let notes = sarif["invocations"][0]["toolExecutionNotifications"].to_string();
    assert!(notes.contains("Reviewed GHSA-demo") && notes.contains("Reviewed BUNDLE-1"));
    report["bundled"]["coverage"]["gaps"] = json!([{
        "coordinate":{"registry":"npm","name":"build-fixture","version":"2.0.0"},
        "retry_at":null,"check":"shipped_components","reason":"fixture_stop",
        "message":"Some archives could not be inspected.","next_step":"Check the publisher's archive details."
    }]);
    let mock = server(&serde_json::to_vec(&report).expect("fixture"));
    let doc = document(&run(root.path(), Some(&mock.origin()), &["--sarif"]), 1);
    assert_eq!(doc["runs"][0]["results"], json!([]));
    assert!(
        doc.to_string()
            .contains("Some archives could not be inspected")
    );
    assert_eq!(doc["runs"][0]["properties"]["actionableIncomplete"], true);
}

#[test]
fn audit_sarif_limits_candidates_to_addressed_findings_and_files() {
    let root = repo();
    let mut report = combined_decisions();
    let mut other = report["findings"]["vulnerabilities"][0].clone();
    other["coordinate"]["name"] = "other".into();
    report["findings"]["vulnerabilities"][0]["paths"] =
        json!(["package-lock.json", "web/package-lock.json"]);
    report["findings"]["vulnerabilities"]
        .as_array_mut()
        .expect("findings")
        .push(other);
    report["summary"]["vulnerabilities"] = 2.into();
    let mock = server(&serde_json::to_vec(&report).expect("fixture"));
    let doc = document(&run(root.path(), Some(&mock.origin()), &["--sarif"]), 1);
    let results = doc["runs"][0]["results"].as_array().expect("results");
    assert_eq!(results.len(), 3);
    assert_eq!(results[0]["ruleId"], results[2]["ruleId"]);
    assert_ne!(
        results[0]["partialFingerprints"],
        results[2]["partialFingerprints"]
    );
    for (i, result) in results.iter().enumerate() {
        let text = result["message"]["text"].as_str().expect("text");
        assert_eq!(text.contains("Candidate for npm:demo"), i == 0, "{text}");
    }
}
