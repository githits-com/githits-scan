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
        assert_eq!(
            result["locations"][0]["physicalLocation"]["region"],
            json!({"startLine":1,"startColumn":1,"endLine":1,"endColumn":1})
        );
        for field in ["shortDescription", "fullDescription", "help"] {
            assert!(rule[field]["text"].as_str().is_some_and(|s| !s.is_empty()));
        }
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
    assert!(results[1].to_string().contains("sha512:synthetic-linux"));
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
        "team:legacy/package-lock.json",
        "/tmp/x",
        "../x",
        "C:/x",
        "bad\nfile",
        "https://example.org/a"
    ]);
    write_legacy_analysis(&file, &report);
    let doc = document(&offline(&file, &["--sarif"]), 1);
    let run = &doc["runs"][0];
    let notices = run["invocations"][0]["toolExecutionNotifications"]
        .as_array()
        .expect("notes");
    let invalid = notices
        .iter()
        .filter_map(|n| n["message"]["text"].as_str())
        .find(|s| s.contains("Invalid repository-relative"))
        .expect("invalid path notice");
    for path in [
        "/tmp/x",
        "../x",
        "C:/x",
        r"bad\nfile",
        "https://example.org/a",
    ] {
        assert!(invalid.contains(path), "{invalid}");
    }
    assert_eq!(
        run["tool"]["driver"]["rules"][0]["helpUri"],
        "https://github.com/advisories/GHSA-1234-5678-abcd"
    );
    let results = run["results"].as_array().expect("results");
    assert_eq!(results.len(), 3);
    assert_eq!(
        results[2]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
        "team%3Alegacy/package-lock.json"
    );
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
    report["bundled"]["groups"][0]["inputs"]
        .as_array_mut()
        .expect("inputs")
        .push(json!({"path":"app/package-lock.json","libc":["glibc"]}));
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
    assert_eq!(notes.matches("Reviewed BUNDLE-1").count(), 1);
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
    assert_ne!(results[0]["ruleId"], results[2]["ruleId"]);
    assert_ne!(
        results[0]["partialFingerprints"],
        results[2]["partialFingerprints"]
    );
    for (i, result) in results.iter().enumerate() {
        let text = result["message"]["text"].as_str().expect("text");
        assert_eq!(text.contains("Candidate for npm:demo"), i == 0, "{text}");
    }
}

#[test]
fn audit_sarif_preserves_triage_through_bumps_and_concurrent_versions() {
    let root = repo();
    let file = root.path().join("input.json");
    let mut report = fixture();
    let mut first = report["findings"]["vulnerabilities"][0].clone();
    first["coordinate"]["name"] = "@team/demo".into();
    let mut other = first.clone();
    other["coordinate"]["version"] = "2.0.0".into();
    other["severity_score"] = 9.8.into();
    other["fixed_in_versions"] = json!(["2.1.0"]);
    let mut identity = None;
    for rows in [
        json!([first]),
        json!([other]),
        json!([first, other]),
        json!([other, first]),
    ] {
        let count = rows.as_array().expect("rows").len();
        report["summary"]["vulnerabilities"] = count.into();
        report["findings"]["vulnerabilities"] = rows;
        write_legacy_analysis(&file, &report);
        let doc = document(&offline(&file, &["--sarif"]), 1);
        let run = &doc["runs"][0];
        let results = run["results"].as_array().expect("results");
        assert_eq!(results.len(), 1);
        let result = &results[0];
        let key = json!([result["ruleId"], result["partialFingerprints"]]);
        assert_eq!(identity.get_or_insert_with(|| key.clone()), &key);
        if count != 2 {
            continue;
        }

        let text = result["message"]["text"].as_str().expect("message");
        for fragment in [
            "npm:@team/demo@1.0.0",
            "npm:@team/demo@2.0.0",
            "1.1.0",
            "2.1.0",
        ] {
            assert!(text.contains(fragment), "{text}");
        }
        assert_eq!(
            run["tool"]["driver"]["rules"][0]["properties"]["security-severity"],
            "9.8"
        );
    }
}

#[test]
fn audit_sarif_scopes_highest_score_to_package_and_versions_to_file() {
    let mut report = combined_decisions();
    let mut other = report["findings"]["vulnerabilities"][0].clone();
    other["coordinate"]["version"] = "2.0.0".into();
    other["paths"] = json!(["web/package-lock.json", "package-lock.json"]);
    other["severity_score"] = Value::Null;
    let mut distinct = other.clone();
    distinct["coordinate"]["name"] = "other".into();
    distinct["paths"] = json!(["package-lock.json"]);
    report["findings"]["vulnerabilities"]
        .as_array_mut()
        .expect("rows")
        .extend([other, distinct]);
    report["summary"]["vulnerabilities"] = 3.into();
    let root = repo();
    let mock = server(&serde_json::to_vec(&report).expect("fixture"));
    let doc = document(&run(root.path(), Some(&mock.origin()), &["--sarif"]), 1);
    let run = &doc["runs"][0];
    let results = run["results"].as_array().expect("results");
    assert_eq!(results.len(), 3);
    assert_eq!(results[0]["ruleId"], results[1]["ruleId"]);
    assert_eq!(results[0]["level"], "error");
    assert_eq!(results[1]["level"], "warning");
    assert_eq!(
        run["tool"]["driver"]["rules"][0]["properties"]["security-severity"],
        "7.5"
    );
    assert!(
        run["tool"]["driver"]["rules"][1]["properties"]
            .get("security-severity")
            .is_none()
    );
    assert!(
        results[0]["message"]["text"]
            .as_str()
            .expect("text")
            .contains("Candidate for npm:demo@1.0.0")
    );
    assert!(!results[1].to_string().contains("demo@1.0.0"));
}

#[test]
fn audit_sarif_retains_cross_file_and_ignored_guidance() {
    let root = repo();
    let file = root.path().join("input.json");
    let mut analysis: Value =
        serde_json::from_str(include_str!("../fixtures/audit/analysis.json")).expect("analysis");
    for ignored in [false, true] {
        let path = if ignored {
            "package-lock.json"
        } else {
            "web/package-lock.json"
        };
        for change in analysis["producer_report"]["remediation"]["recommendations"][0]["changes"]
            .as_array_mut()
            .expect("changes")
        {
            change["paths"] = json!([path]);
        }
        if ignored {
            analysis["audit_policy"] =
                json!({"ignore":[{"id":"GHSA-example","reason":"Reviewed"}]});
        }
        fs::write(&file, analysis.to_string()).expect("write");
        let doc = document(&offline(&file, &["--sarif"]), i32::from(!ignored));
        let run = &doc["runs"][0];
        assert!(!run["results"].to_string().contains("npm:parent"));
        let notes = run["invocations"][0]["toolExecutionNotifications"].to_string();
        assert!(
            notes.contains("npm:parent") && notes.contains(path),
            "{notes}"
        );
    }
}

#[test]
fn audit_sarif_distinguishes_suppliers_and_keeps_archive_evidence() {
    let mut report = combined(clean());
    let mut bundle = bundled();
    let mut first = bundle["groups"][0].clone();
    first["advisory_ids"] = json!(["BUNDLE-1"]);
    first["advisory_count"] = 1.into();
    let mut different = first.clone();
    different["coordinate"]["version"] = "2.0.1".into();
    let mut extra = first.clone();
    extra["member_paths"] = json!(["package/bin/other"]);
    extra["match_basis"] = "another_basis".into();
    bundle["groups"] = json!([first, extra, different]);
    report["bundled"] = bundle;
    let mock = server(&serde_json::to_vec(&report).expect("fixture"));
    let doc = document(&run(repo().path(), Some(&mock.origin()), &["--sarif"]), 1);
    let results = doc["runs"][0]["results"].as_array().expect("alerts");
    assert_eq!(results.len(), 2);
    assert!(results[0].to_string().contains("package/bin/build"));
    assert!(results[0].to_string().contains("package/bin/other"));
    assert_eq!(
        results[0]["properties"]["matches"][1]["basis"],
        "another_basis"
    );
    assert!(results[1].to_string().contains("build-fixture@2.0.1"));
}
