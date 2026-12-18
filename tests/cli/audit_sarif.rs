//! Exercise GitHub-facing SARIF through the same job and offline command.
use super::*;
use crate::support::audit::{bundled, combined_decisions};
use serde_json::{Value, json};

fn document(output: &Output, code: i32) -> Value {
    assert_eq!(output.status.code(), Some(code), "{}", stderr(output));
    serde_json::from_slice(&output.stdout).expect("SARIF document")
}

#[test]
fn audit_sarif_label_estimates_keep_the_reported_score_and_alert_level() {
    let root = repo();
    for (score, level) in [(6.9, "warning"), (7.0, "error"), (8.0, "error")] {
        let mut report = combined_decisions();
        let finding = &mut report["findings"]["vulnerabilities"][0];
        finding["severity_score"] = score.into();
        finding["severity_type"] = "SEVERITY_LABEL".into();
        let mock = server(&serde_json::to_vec(&report).expect("fixture"));
        let doc = document(&run(root.path(), Some(&mock.origin()), &["--sarif"]), 1);
        let audit = &doc["runs"][0];
        let result = &audit["results"][0];
        let text = result["message"]["text"].as_str().expect("message");
        assert!(
            text.contains(&format!("Estimated severity {score}.")),
            "{text}"
        );
        assert!(
            !text.contains("CVSS") && !text.contains("SEVERITY_LABEL"),
            "{text}"
        );
        assert_eq!(result["level"], level);
        assert_eq!(
            audit["tool"]["driver"]["rules"][0]["properties"]["security-severity"],
            score.to_string()
        );
    }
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
        assert!(result["properties"].get("sourceSha256").is_none());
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

#[test]
fn audit_sarif_changed_resolution_survives_checkout_removal() {
    let source = r#"{
  "lockfileVersion": 3,
  "packages": {
    "": {"dependencies": {"demo": "^1"}},
    "node_modules/demo": {
      "version": "1.0.0"
    }
  }
}"#;
    let root = repository(&[("package-lock.json", source)]);
    let temp = tempfile::tempdir().expect("archive directory");
    let archive = temp.path().join("audit.json");
    let mock = server(REPORT);
    let doc = document(
        &run(
            root.path(),
            Some(&mock.origin()),
            &[
                "--sarif",
                "--save-analysis",
                archive.to_str().expect("path"),
            ],
        ),
        1,
    );
    root.close().expect("remove original checkout");
    assert_eq!(doc, document(&offline(&archive, &["--sarif"]), 1));
    let result = &doc["runs"][0]["results"][0];
    assert_eq!(
        result["properties"]["sourceSha256"],
        "ba9a56d3b12c574055939fde5305372b48f878798b923be8a4b2c2d16f9afceb"
    );
    assert_eq!(
        result["locations"][0]["physicalLocation"]["region"],
        json!({"startLine":6,"startColumn":19,"endLine":6,"endColumn":24})
    );
}

#[test]
fn audit_sarif_exact_occurrences_and_snapshot_identity() {
    let source = r#"{
  "packages": {
    "node_modules/demo": {"version":"1.0.0"},
    "node_modules/a/node_modules/demo": {"version":"2.0.0"},
    "node_modules/b/node_modules/demo": {"version":"1.0.0"},
    "node_modules/c/node_modules/demo": {"version":"3.0.0"},
    "node_modules/other": {"version":"1.0.0","dependencies":{"demo":"1.0.0"}},
    "packages/demo": {"name":"demo","version":"1.0.0"}
  }
}"#;
    let a = "one/package-lock.json";
    let b = "two/package-lock.json";
    let mut report = fixture();
    let mut first = report["findings"]["vulnerabilities"][0].clone();
    first["paths"] = json!([a, b]);
    let mut second = first.clone();
    second["coordinate"]["version"] = "2.0.0".into();
    second["paths"] = json!([a]);
    report["findings"]["vulnerabilities"] = json!([first, second]);
    report["summary"]["vulnerabilities"] = 2.into();
    let mut fingerprints = None;
    let mut original = None;
    for shift in 0..=1 {
        let shifted = format!("{}{source}", "\n".repeat(shift));
        let root = repository(&[
            (a, &shifted),
            (
                b,
                r#"{"packages":{"node_modules/demo":{"version":"1.0.0"}}}"#,
            ),
        ]);
        let mock = server(&serde_json::to_vec(&report).expect("fixture"));
        let doc = document(&run(root.path(), Some(&mock.origin()), &["--sarif"]), 1);
        let results = doc["runs"][0]["results"].as_array().expect("results");
        assert_eq!(results.len(), 4);
        let mut hashes = std::collections::BTreeSet::new();
        for (i, result) in results.iter().enumerate() {
            let physical = &result["locations"][0]["physicalLocation"];
            assert_eq!(
                physical["artifactLocation"]["uri"],
                if i == 3 { b } else { a }
            );
            assert_eq!(
                physical["region"]["startLine"],
                if i == 3 { 1 } else { i + 3 + shift }
            );
            let msg = result["message"]["text"].as_str().expect("text");
            assert_eq!(msg.contains("npm:demo@2.0.0"), i == 1);
            assert_eq!(msg.contains("npm:demo@1.0.0"), i != 1);
            assert!(hashes.insert(result["partialFingerprints"].to_string()));
        }
        assert_eq!(fingerprints.get_or_insert_with(|| hashes.clone()), &hashes);
        let digest = results[0]["properties"]["sourceSha256"]
            .as_str()
            .expect("snapshot");
        assert_eq!(digest.len(), 64);
        if let Some(head) = original.replace(digest.to_owned()) {
            assert_ne!(
                head, digest,
                "a shifted checkout cannot reuse PR head coordinates"
            );
        }
    }
}

#[test]
fn audit_sarif_structured_lock_versions() {
    for (path, registry, source, line) in [
        ("yarn.lock", "npm", "\"demo@^1\":\n  version \"1.0.0\"\n", 2),
        (
            "yarn.lock",
            "npm",
            "\"demo@npm:^1\":\n  version: 1.0.0\n  resolution: \"demo@npm:1.0.0\"\n",
            2,
        ),
        (
            "poetry.lock",
            "pypi",
            "[[package]]\nname = 'DeMo._Pkg'\nversion = '1.0.0'\n",
            3,
        ),
        (
            "go.mod",
            "go",
            "module example.org/project\nrequire (\n example.org/demo v1.0.0 // indirect\n)\n",
            3,
        ),
        (
            "composer.lock",
            "packagist",
            "{\n \"packages\": [{\"name\":\"example/demo\",\"version\":\"v1.0.0\"}]\n}",
            2,
        ),
        (
            "packages.lock.json",
            "nuget",
            "{\n\"dependencies\":{\"net9.0\":{\"Demo\":{\"resolved\":\"1.0.0\"}}}}",
            2,
        ),
        (
            "bun.lock",
            "npm",
            "{\n // test\n \"packages\": {\n \"demo\": [\"demo@1.0.0\", \"\", {}, \"\"],\n },\n}",
            4,
        ),
        (
            "pnpm-lock.yaml",
            "npm",
            "lockfileVersion: '9.0'\nimporters: {}\npackages:\n  demo@2.0.0: {}\n  'demo@1.0.0':\n    resolution: {}\nsnapshots:\n  demo@1.0.0: {}\n",
            5,
        ),
        (
            "Cargo.lock",
            "crates",
            "version = 4\n[[package]]\nname = 'demo'\nversion = '1.0.0'\nsource = 'registry+https://github.com/rust-lang/crates.io-index'\n",
            4,
        ),
        (
            "uv.lock",
            "pypi",
            "version = 1\n[[package]]\nname = 'demo'\nversion = '1.0.0'\nsource = { registry = 'https://pypi.org/simple' }\n",
            4,
        ),
    ] {
        let mut report = fixture();
        let finding = &mut report["findings"]["vulnerabilities"][0];
        let name = match path {
            "poetry.lock" => "demo-pkg",
            "go.mod" => "example.org/demo",
            "composer.lock" => "example/demo",
            _ => "demo",
        };
        let version = if registry == "go" { "v1.0.0" } else { "1.0.0" };
        finding["coordinate"] = json!({"registry":registry,"name":name,"version":version});
        finding["paths"] = json!([path]);
        let root = repository(&[(path, source)]);
        let mock = server(&serde_json::to_vec(&report).expect("fixture"));
        let doc = document(&run(root.path(), Some(&mock.origin()), &["--sarif"]), 1);
        let region = &doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"];
        assert_eq!(region["startLine"], line, "{path}");
        let column = source
            .lines()
            .nth(line - 1)
            .expect("line")
            .find(version)
            .expect("version")
            + 1;
        assert_eq!(region["startColumn"], column);
        assert_eq!(region["endColumn"], column + version.len());
    }
}

#[test]
fn audit_sarif_version_bump_keeps_identity_from_file_only_archive() {
    let root = repo();
    let file = root.path().join("input.json");
    let mut report = fixture();
    write_legacy_analysis(&file, &report);
    let old = document(&offline(&file, &["--sarif"]), 1);
    let previous = &old["runs"][0]["results"][0];
    assert!(
        previous["locations"][0]["physicalLocation"]
            .get("region")
            .is_none()
    );
    for version in ["1.0.0", "1.0.1"] {
        let source = format!(r#"{{"packages":{{"node_modules/demo":{{"version":"{version}"}}}}}}"#);
        let checkout = repository(&[("package-lock.json", &source)]);
        report["findings"]["vulnerabilities"][0]["coordinate"]["version"] = version.into();
        let server = server(&serde_json::to_vec(&report).expect("fixture"));
        let saved = checkout.path().join("saved.json");
        let output = run(
            checkout.path(),
            Some(&server.origin()),
            &["--json", "--save-analysis", saved.to_str().expect("path")],
        );
        assert_eq!(output.status.code(), Some(1));
        let doc = document(&offline(&saved, &["--sarif"]), 1);
        let current = &doc["runs"][0]["results"][0];
        assert_eq!(
            previous["partialFingerprints"],
            current["partialFingerprints"]
        );
        assert_eq!(
            current["locations"][0]["physicalLocation"]["region"]["startLine"],
            1
        );
    }
}

#[test]
fn audit_sarif_bundled_supplier_and_missing_package_evidence() {
    let source = r#"{
  "packages":{
    "node_modules/demo":{"version":"9.9.9"},
    "node_modules/build-fixture":{"version":"2.0.0"}
  }
}"#;
    let root = repository(&[("package-lock.json", source)]);
    let mut report = combined_decisions();
    report["bundled"] = bundled();
    let mock = server(&serde_json::to_vec(&report).expect("fixture"));
    let doc = document(&run(root.path(), Some(&mock.origin()), &["--sarif"]), 1);
    let results = doc["runs"][0]["results"].as_array().expect("results");
    assert_eq!(results.len(), 3);
    for result in results {
        let location = &result["locations"][0]["physicalLocation"];
        if result["properties"]["package"] == "npm:demo" {
            assert!(location.get("region").is_none());
        } else {
            assert_eq!(location["region"]["startLine"], 4);
        }
    }
}

#[test]
fn audit_sarif_columns_count_utf16_after_unicode_and_crlf() {
    let source = "{\r\n  \"packages\": {\"node_modules/demo\":{\"note\":\"📦é\",\"version\":\"1.0.0\"}}\r\n}";
    let root = repository(&[("package-lock.json", source)]);
    let mock = server(REPORT);
    let doc = document(&run(root.path(), Some(&mock.origin()), &["--sarif"]), 1);
    let region = &doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"];
    let line = source.lines().nth(1).expect("record");
    let start = line
        .split_once("1.0.0")
        .expect("version")
        .0
        .encode_utf16()
        .count()
        + 1;
    assert_eq!(
        region,
        &json!({"startLine":2,"startColumn":start,"endLine":2,"endColumn":start+5})
    );
}

#[test]
fn audit_sarif_mix_uses_hex_package_not_application_or_nested_requirement() {
    let source = r#"%{
  "demo": {:hex, :other, "1.0.0", "checksum", [:mix], [{:demo, "1.0.0", [hex: :demo, repo: "hexpm"]}], "hexpm", "outer"},
  "private": {:hex, :demo, "1.0.0", "checksum", [:mix], [], "custom", "outer"},
  "alias": {:hex, :demo, "1.0.0", "checksum", [:mix], [], "hexpm", "outer"},
}"#;
    let mut report = fixture();
    let finding = &mut report["findings"]["vulnerabilities"][0];
    finding["coordinate"]["registry"] = "hex".into();
    finding["paths"] = json!(["mix.lock"]);
    let root = repository(&[("mix.lock", source)]);
    let mock = server(&serde_json::to_vec(&report).expect("fixture"));
    let doc = document(&run(root.path(), Some(&mock.origin()), &["--sarif"]), 1);
    let results = doc["runs"][0]["results"].as_array().expect("results");
    assert_eq!(results.len(), 1);
    let region = &results[0]["locations"][0]["physicalLocation"]["region"];
    assert_eq!(region["startLine"], 4);
    let line = source.lines().nth(3).expect("hex record");
    let column = line.find("1.0.0").expect("version") + 1;
    assert_eq!(region["startColumn"], column);
    assert_eq!(region["endColumn"], column + 5);
}

fn location_report(path: &str, registry: &str, name: &str, version: &str, source: &str) -> Value {
    let root = repository(&[(path, source)]);
    let mut report = fixture();
    let f = &mut report["findings"]["vulnerabilities"][0];
    f["coordinate"] = json!({"registry":registry,"name":name,"version":version});
    f["paths"] = json!([path]);
    let mock = server(&serde_json::to_vec(&report).expect("fixture"));
    document(&run(root.path(), Some(&mock.origin()), &["--sarif"]), 1)["runs"][0]["results"].take()
}

#[test]
fn audit_sarif_quoted_go() {
    let rows = location_report(
        "go.mod",
        "go",
        "example.org/demo",
        "v1.0.0",
        "module example.org/project\nrequire \"example.org/demo\" \"v1.0.0\"\n",
    );
    assert_eq!(
        rows[0]["locations"][0]["physicalLocation"]["region"],
        json!({"startLine":2,"endLine":2,"startColumn":29,"endColumn":35})
    );
}

#[test]
fn audit_sarif_older_hex() {
    let rows = location_report(
        "mix.lock",
        "hex",
        "demo",
        "1.0.0",
        "%{\n  \"app\": {:hex, :demo, \"1.0.0\", \"checksum\", [:mix], [], \"hexpm\"},\n}",
    );
    assert_eq!(
        rows[0]["locations"][0]["physicalLocation"]["region"]["startLine"],
        2
    );
}

#[test]
fn audit_sarif_bare_cr() {
    let rows = location_report(
        "pnpm-lock.yaml",
        "npm",
        "demo",
        "1.0.0",
        "lockfileVersion: '9.0'\rpackages:\r  demo@1.0.0: {}\r",
    );
    assert_eq!(
        rows[0]["locations"][0]["physicalLocation"]["region"],
        json!({"startLine":1,"endLine":1,"startColumn":41,"endColumn":46})
    );
    let go = location_report(
        "go.mod",
        "go",
        "example.org/demo",
        "v1.0.0",
        "// test\rmore\nrequire example.org/demo v1.0.0\n",
    );
    assert_eq!(
        go[0]["locations"][0]["physicalLocation"]["region"]["startLine"],
        2
    );
}

#[test]
fn audit_sarif_berry_field_order() {
    let rows = location_report(
        "yarn.lock",
        "npm",
        "demo",
        "1.0.0",
        "\"demo@npm:^1\":\n  resolution: \"demo@npm:1.0.0\"\n  version: 1.0.0\n",
    );
    assert_eq!(
        rows[0]["locations"][0]["physicalLocation"]["region"]["startLine"],
        3
    );
}

fn yarn_source(berry: bool, selectors: &str) -> String {
    if berry {
        let key = selectors.replace("demo@", "demo@npm:");
        format!(
            "\"{key}\":\n  version: 1.0.0\n  resolution: \"demo@npm:1.0.0\"\n\"demo@npm:1\":\n  version: 1.0.0\n  resolution: \"demo@npm:1.0.0\"\n"
        )
    } else {
        format!("{selectors}:\n  version \"1.0.0\"\n\ndemo@1:\n  version \"1.0.0\"\n")
    }
}

#[test]
fn audit_sarif_selector_order() {
    for berry in [false, true] {
        let mut identity = None;
        for selectors in ["demo@^1, demo@~1", "demo@~1, demo@^1"] {
            let source = yarn_source(berry, selectors);
            let rows = location_report("yarn.lock", "npm", "demo", "1.0.0", &source);
            assert_eq!(rows.as_array().expect("rows").len(), 2);
            let fp = &rows[0]["partialFingerprints"];
            assert_ne!(fp, &rows[1]["partialFingerprints"]);
            assert_eq!(identity.get_or_insert_with(|| fp.clone()), fp);
        }
    }
}

#[test]
fn audit_sarif_uv_indexes() {
    let mut fingerprints = None;
    for order in [["one", "two"], ["two", "one"]] {
        let source=order.map(|index|format!("[[package]]\nname = 'demo'\nversion = '1.0.0'\nsource = {{ registry = 'https://{index}.example/simple' }}\n")).join("\n");
        let rows = location_report("uv.lock", "pypi", "demo", "1.0.0", &source);
        assert_eq!(rows.as_array().expect("rows").len(), 2);
        let mapping = std::collections::BTreeMap::from([
            (order[0], rows[0]["partialFingerprints"].clone()),
            (order[1], rows[1]["partialFingerprints"].clone()),
        ]);
        assert_ne!(mapping["one"], mapping["two"]);
        assert_eq!(
            fingerprints.get_or_insert_with(|| mapping.clone()),
            &mapping
        );
    }
}

#[test]
fn audit_sarif_invalid_digest() {
    let root = repository(&[(
        "package-lock.json",
        r#"{"packages":{"node_modules/demo":{"version":"1.0.0"}}}"#,
    )]);
    let path = root.path().join("audit.json");
    let mock = server(REPORT);
    document(
        &run(
            root.path(),
            Some(&mock.origin()),
            &["--sarif", "--save-analysis", path.to_str().expect("path")],
        ),
        1,
    );
    let doc: Value = serde_json::from_slice(&fs::read(&path).expect("read")).expect("archive");
    for bad in [String::new(), "x".repeat(64), "A".repeat(64)] {
        let mut edited = doc.clone();
        edited["locations"]["package-lock.json"]["sha256"] = bad.into();
        fs::write(&path, edited.to_string()).expect("write");
        let result = offline(&path, &["--sarif"]);
        assert_eq!(result.status.code(), Some(2));
        assert_eq!(result.stdout, b"");
    }
}

#[test]
fn audit_sarif_pdm_extras() {
    let mut previous = None;
    for (version, extras) in [("1.0.0", "'test', 'docs'"), ("1.0.1", "'docs', 'test'")] {
        let entry = format!("[[package]]\nname = 'demo'\nversion = '{version}'\n");
        let source = format!("{entry}\n{entry}extras = [{extras}]\n");
        let rows = location_report("pdm.lock", "pypi", "demo", version, &source);
        assert_eq!(rows.as_array().expect("rows").len(), 2);
        let ids = [
            &rows[0]["partialFingerprints"],
            &rows[1]["partialFingerprints"],
        ];
        assert_ne!(ids[0], ids[1]);
        assert_eq!(previous.get_or_insert_with(|| json!(ids)), &json!(ids));
    }
    let poetry = location_report(
        "poetry.lock",
        "pypi",
        "demo",
        "1.0.0",
        "[[package]]\nname='demo'\nversion='1.0.0'\n[package.extras]\ndocs=['sphinx']\n",
    );
    assert_eq!(
        poetry[0]["locations"][0]["physicalLocation"]["region"]["startLine"],
        3
    );
}

#[test]
fn audit_sarif_pnpm_env() {
    let source = "---\nlockfileVersion: '9.0'\nimporters:\n  .:\n    configDependencies: {}\npackages:\n  demo@1.0.0: {}\n---\nlockfileVersion: '9.0'\npackages:\n  demo@1.0.0: {}\n";
    for data in [
        source.to_owned(),
        source.replace('\n', "\r\n"),
        format!("\u{feff}{source}"),
    ] {
        let rows = location_report("pnpm-lock.yaml", "npm", "demo", "1.0.0", &data);
        assert_eq!(rows.as_array().expect("rows").len(), 1);
        assert_eq!(
            rows[0]["locations"][0]["physicalLocation"]["region"]["startLine"],
            11
        );
    }
}

#[test]
fn audit_sarif_concurrent_crate_versions() {
    let mut report = fixture();
    let mut first = report["findings"]["vulnerabilities"][0].clone();
    first["coordinate"] = json!({"registry":"crates","name":"demo","version":"1.0.0"});
    first["paths"] = json!(["Cargo.lock"]);
    let mut second = first.clone();
    second["coordinate"]["version"] = "2.0.0".into();
    report["findings"]["vulnerabilities"] = json!([first, second]);
    report["summary"]["vulnerabilities"] = 2.into();

    let mut previous = None;
    for versions in [["1.0.0", "2.0.0"], ["2.0.0", "1.0.0"]] {
        let entries = versions.map(|v| format!(
            "[[package]]\nname = 'demo'\nversion = '{v}'\nsource = 'registry+https://github.com/rust-lang/crates.io-index'\n"
        ));
        let source = format!("version = 4\n{}", entries.concat());
        let root = repository(&[("Cargo.lock", &source)]);
        let mock = server(&serde_json::to_vec(&report).expect("fixture"));
        let doc = document(&run(root.path(), Some(&mock.origin()), &["--sarif"]), 1);
        let rows = doc["runs"][0]["results"].as_array().expect("results");
        assert_eq!(rows.len(), 2);
        let mut ids = json!({});
        for row in rows {
            let line = row["locations"][0]["physicalLocation"]["region"]["startLine"]
                .as_u64()
                .expect("line");
            assert!(matches!(line, 4 | 8), "unexpected version line {line}");
            let version = versions[usize::from(line == 8)];
            assert!(row["partialFingerprints"].is_object());
            ids[version] = row["partialFingerprints"].clone();
        }
        assert_eq!(ids.as_object().expect("identities").len(), 2);
        assert_ne!(ids["1.0.0"], ids["2.0.0"]);
        assert_eq!(previous.get_or_insert_with(|| ids.clone()), &ids);
    }
}

#[test]
fn audit_sarif_composer_null_dev_inventory() {
    let source = r#"{
  "packages": [{"name":"example/demo","version":"v1.0.0"}],
  "packages-dev": null
}"#;
    let rows = location_report(
        "composer.lock",
        "packagist",
        "example/demo",
        "1.0.0",
        source,
    );
    assert_eq!(
        rows[0]["locations"][0]["physicalLocation"]["region"],
        json!({"startLine":2,"startColumn":51,"endLine":2,"endColumn":56})
    );
}

#[test]
fn audit_sarif_yaml_unicode_before_version() {
    let source = "# 📦 café\nlockfileVersion: '9.0'\npackages:\n  '@s/demo@1.0.0': {}\n";
    let rows = location_report("pnpm-lock.yaml", "npm", "@s/demo", "1.0.0", source);
    assert_eq!(
        rows[0]["locations"][0]["physicalLocation"]["region"],
        json!({"startLine":4,"startColumn":12,"endLine":4,"endColumn":17})
    );
}
