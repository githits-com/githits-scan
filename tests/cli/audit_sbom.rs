use super::*;
use serde_json::{Value, json};

const CDX: &str = include_str!("../fixtures/sbom/audit/minimist.cdx.json");
const SPDX: &str = include_str!("../fixtures/sbom/audit/minimist.spdx");

fn result(finding: bool, gap: bool) -> Value {
    let mut report = clean();
    report["summary"]["dependencies"] = 0.into();
    for field in ["vulnerabilities", "outdated"] {
        report["coverage"][field]["candidates_count"] = 0.into();
        report["coverage"][field]["checked_count"] = 0.into();
    }
    for facet in report["lifecycle"]["coverage"]
        .as_object_mut()
        .expect("coverage")
        .values_mut()
    {
        *facet = crate::support::audit::facet(0, 0, 0, 0, 0, "npm");
    }
    let mut row = json!({"id":"item-1","target":"npm:minimist","version":"0.0.8","kind":null,"path":null,"findings":[],"incomplete_checks":[]});
    if finding {
        row["findings"] = json!([{"advisory_id":"GHSA-demo","summary":"Prototype pollution","aliases":[],"related_advisory_ids":[],"severity_score":7.5,"severity_type":"CVSS","scope":"package_version","verified_remedies":["1.2.6"],"evidence":[{"advisory_id":"GHSA-demo","source":"osv","kind":"package_version"}]}]);
    }
    if gap {
        row["incomplete_checks"] = json!([{"check":"internal_check","reason":"internal_reason","message":"The advisory feed was incomplete.","next_step":"Check the publisher's advisory.","retry_at":null}]);
    }
    report["components"] = json!({"summary":{"observations":1,"findings":u8::from(finding),"gaps":u8::from(gap)},"rows":[row]});
    report
}

fn fresh(input: &str, report: &Value, extra: &[&str]) -> Output {
    fresh_expected(
        input,
        report,
        extra,
        r#"{"id":"item-1","target":"npm:minimist","version":"0.0.8"}"#,
    )
}

fn fresh_expected(input: &str, report: &Value, extra: &[&str], expected: &str) -> Output {
    let dir = repository(&[("bom", input), ("githits-scan.toml", "invalid")]);
    let r = if report["schema_version"] == 3 {
        combined(report.clone())
    } else {
        report.clone()
    };
    let s = raw_server(&serde_json::to_vec(&r).expect("report"));
    let output = githits_scan()
        .current_dir(dir.path())
        .args(["audit", "--sbom", "bom", "--no-color"])
        .args(extra)
        .env("GITHITS_API_TOKEN", "test-token")
        .env("GITHITS_API_URL", s.origin())
        .output()
        .expect("binary");
    let requests = s.requests();
    assert_eq!(requests.len(), 3, "{}", stderr(&output));
    let request = String::from_utf8_lossy(&requests[0]);
    assert_eq!(request.matches("filename=").count(), 1);
    assert!(request.contains("filename=\"component.yml\""));
    let body = request
        .split_once("filename=\"component.yml\"")
        .expect("inventory part")
        .1;
    let yaml = body
        .split_once("\r\n\r\n")
        .expect("part headers")
        .1
        .split_once("\r\n--")
        .expect("boundary")
        .0;
    assert_eq!(
        yaml,
        format!("schema_version: 1\ncomponents:\n  - {expected}\n")
    );
    assert!(!request.contains("private-note"));
    output
}

#[test]
fn audit_sbom_formats_save_and_replay_findings() {
    for (format, document) in [("cyclonedx", CDX), ("spdx", SPDX)] {
        let s = ScriptedServer::success(format, document.as_bytes());
        let generated = generate(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/audit/live-minimist")
                .as_path(),
            Some("test-token"),
            Some(&s.origin()),
            &["--format", format],
        );
        assert_eq!(generated.status.code(), Some(0), "{}", stderr(&generated));
        assert_eq!(s.requests().len(), 3);
        let input = std::str::from_utf8(&generated.stdout).expect("document");
        let dir = tempfile::tempdir().expect("dir");
        let file = dir.path().join("analysis");
        let output = fresh(
            input,
            &result(true, false),
            &["--json", "--save-analysis", file.to_str().expect("path")],
        );
        assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
        let facts: Value = serde_json::from_slice(&output.stdout).expect("json");
        assert_eq!(facts["components"]["summary"]["findings"], 1);
        let saved: Value =
            serde_json::from_slice(&fs::read(&file).expect("archive")).expect("json");
        assert_eq!(saved["schema_version"], 3);
        assert_eq!(saved["producer_report"]["schema_version"], 6);
        assert_eq!(saved["skipped_components"], facts["skipped_components"]);
        assert!(saved["skipped_components"].is_array());
        let focused = offline(&file, &["--explain", "npm:minimist@0.0.8", "--json"]);
        assert_eq!(focused.status.code(), Some(1), "{}", stderr(&focused));
        assert!(stdout(&focused).contains("GHSA-demo"));
        let explanation = offline(&file, &["--explain", "npm:minimist@0.0.8"]);
        assert!(
            !stdout(&explanation).contains("Audit evidence gaps"),
            "{}",
            stdout(&explanation)
        );
        if format == "cyclonedx" {
            let details = offline(&file, &["--explain", "npm:minimist@0.0.8", "--details"]);
            assert!(
                stdout(&details).contains("Inventory scope"),
                "{}",
                stdout(&details)
            );
        }
        let replay = offline(&file, &["--details"]);
        assert_eq!(replay.status.code(), Some(1), "{}", stderr(&replay));
        let text = stdout(&replay);
        for term in [
            "npm:minimist@0.0.8",
            "GHSA-demo",
            "Prototype pollution",
            "1.2.6",
        ] {
            assert!(text.contains(term), "{text}");
        }
        assert!(
            !text.contains("No vulnerabilities") && !text.contains("No audit findings"),
            "{text}"
        );
    }
}

#[test]
fn audit_sbom_informational_checks_keep_shared_attention_policy() {
    let mut report = result(false, true);
    let gap = &mut report["components"]["rows"][0]["incomplete_checks"][0];
    gap["check"] = "artifact_applicability".into();
    gap["reason"] = "artifact_scope_unproved".into();
    let output = fresh(SPDX, &report, &["--json"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let facts: Value = serde_json::from_slice(&output.stdout).expect("json");
    assert_eq!(facts["incomplete"], true);
    assert_eq!(facts["actionable_incomplete"], false);
}

#[test]
fn audit_sbom_coverage_and_missing_response() {
    let output = fresh(CDX, &result(false, false), &[]);
    assert_eq!(
        output.status.code(),
        Some(0),
        "{} {}",
        stderr(&output),
        stdout(&output)
    );
    let output = fresh(CDX, &result(false, true), &[]);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stdout(&output).contains("feed was incomplete")
            && !stdout(&output).contains("internal_reason")
    );
    for report in [clean(), {
        let mut r = result(false, false);
        r["components"]["rows"][0]["id"] = "other".into();
        r
    }] {
        let output = fresh(CDX, &report, &["--json"]);
        assert_eq!(output.status.code(), Some(3));
        assert_eq!(output.stdout, b"");
        assert!(
            stderr(&output).contains("req-audit-result"),
            "{}",
            stderr(&output)
        );
    }
}

#[test]
fn audit_sbom_rejects_repository_flags_and_empty_inventory() {
    for flag in [
        ".",
        "--config=x",
        "--exclude=x",
        "--no-check",
        "--lockfiles-only",
        "--from-analysis=x",
    ] {
        let output = githits_scan()
            .args(["audit", "--sbom", "bom", flag])
            .output()
            .expect("binary");
        assert_eq!(output.status.code(), Some(2));
        assert!(
            stderr(&output).contains("cannot be used"),
            "{}",
            stderr(&output)
        );
    }
    let dir = repository(&[("bom", "SPDXVersion: SPDX-2.3\nPackageName: local\n")]);
    let output = githits_scan()
        .current_dir(dir.path())
        .args(["audit", "--sbom", "bom"])
        .env("GITHITS_API_TOKEN", "test-token")
        .env("GITHITS_API_URL", "http://127.0.0.1:1")
        .output()
        .expect("binary");
    assert_eq!(output.status.code(), Some(2));
    assert!(
        stderr(&output).contains("package URL"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn audit_sbom_skips_survive_presentation_and_replay() {
    let dir = tempfile::tempdir().expect("dir");
    let file = dir.path().join("saved");
    let input = format!(
        "{SPDX}\nPackageName: private\nPackageVersion: 1\nExternalRef: PACKAGE-MANAGER purl pkg:npm/private@2\n"
    );
    let output = fresh(
        &input,
        &result(false, false),
        &[
            "--presentation-json",
            "--save-analysis",
            file.to_str().expect("path"),
        ],
    );
    let facts: Value = serde_json::from_slice(&output.stdout).expect("presentation");
    assert_eq!(facts["audit"]["actionable_incomplete"], true);
    assert_eq!(
        facts["audit"]["skipped_components"][0]["reason"],
        "conflict"
    );
    let replay = offline(&file, &[]);
    assert_eq!(replay.status.code(), Some(1), "{}", stderr(&replay));
    assert!(
        stdout(&replay).contains("conflicting package URLs"),
        "{}",
        stdout(&replay)
    );
}

#[test]
fn audit_sbom_third_party_files_preserve_partial_coverage() {
    for (input, package, reason) in [
        (
            include_str!("../fixtures/sbom/audit/third-party.cdx.json"),
            "unversioned",
            "no installed version",
        ),
        (
            include_str!("../fixtures/sbom/audit/third-party.spdx"),
            "unnamed-source",
            "no package URL",
        ),
    ] {
        let output = fresh(input, &result(false, false), &["--quiet"]);
        assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
        let text = stdout(&output);
        assert!(text.contains(package) && text.contains(reason), "{text}");
        assert!(
            !text.contains("fake") && !text.contains("private-note"),
            "{text}"
        );
    }
}

fn preflight(input: &str, extra: &[&str]) -> Output {
    let dir = repository(&[("bom", input)]);
    fs::hard_link(dir.path().join("bom"), dir.path().join("alias")).expect("alias");
    githits_scan()
        .current_dir(dir.path())
        .args(["audit", "--sbom", "bom"])
        .args(extra)
        .env("GITHITS_API_TOKEN", "test-token")
        .env("GITHITS_API_URL", "http://127.0.0.1:1")
        .output()
        .expect("binary")
}

#[test]
fn audit_sbom_output_alias_preflight() {
    for name in ["bom", "./bom", "alias"] {
        let output = preflight(CDX, &["-o", name]);
        assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
        assert!(stderr(&output).contains("different file"));
    }
}

#[test]
fn audit_sbom_oversized_skips_preflight() {
    let entry = format!(r#"{{"type":"library","name":"{}"}},"#, "a".repeat(120));
    let input = format!(
        r#"{{"bomFormat":"CycloneDX","specVersion":"1.7","components":[{}{{"name":"demo","purl":"pkg:npm/demo@1"}}]}}"#,
        entry.repeat(108_000)
    );
    assert!(input.len() <= githits_scan::api::MAX_RESPONSE_BYTES);
    let output = preflight(&input, &["--save-analysis", "archive"]);
    assert!(
        stderr(&output).contains("skipped entries"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn audit_sbom_malformed_component_preflight() {
    let mut doc: Value = serde_json::from_str(CDX).expect("fixture");
    doc["components"][0] = json!(42);
    let input = doc.to_string();
    let output = preflight(&input, &[]);
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
}

#[test]
fn audit_sbom_declared_incomplete() {
    let mut doc: Value = serde_json::from_str(CDX).expect("fixture");
    doc["compositions"] = json!([{"aggregate":"incomplete","assemblies":["root"]}]);
    let output = fresh(&doc.to_string(), &result(false, false), &[]);
    assert_eq!(output.status.code(), Some(0), "{}", stdout(&output));
    assert!(!stdout(&output).contains("Incomplete SBOM coverage"));
    let details = fresh(&doc.to_string(), &result(false, false), &["--details"]);
    assert!(stdout(&details).contains("incomplete composition"));
    let structured = fresh(CDX, &result(false, false), &["--json"]);
    let facts: Value = serde_json::from_slice(&structured.stdout).expect("json");
    assert_eq!(facts["incomplete"], true);
    assert_eq!(facts["actionable_incomplete"], false);
}

#[test]
fn audit_sbom_repeated_resolution_and_reasons() {
    let mut doc: Value = serde_json::from_str(CDX).expect("fixture");
    doc["properties"].as_array_mut().expect("props").push(json!({"name":"githits:resolutions","value":r#"[{"path":"app/pom.xml","status":"partial","diagnostics":[{"reason":"unsupported_ecosystem"}]}]"#}));
    let output = fresh(&doc.to_string(), &result(false, false), &[]);
    assert_eq!(output.status.code(), Some(1), "{}", stdout(&output));
    assert!(
        stdout(&output).contains("app/pom.xml")
            && stdout(&output).contains("ecosystem not supported"),
        "{}",
        stdout(&output)
    );
}

#[test]
fn audit_sbom_focused_gaps() {
    let dir = tempfile::tempdir().expect("dir");
    let file = dir.path().join("archive");
    let output = fresh(
        include_str!("../fixtures/sbom/audit/third-party.cdx.json"),
        &result(true, false),
        &["--save-analysis", file.to_str().expect("path")],
    );
    assert_eq!(output.status.code(), Some(1));
    let output = offline(&file, &["--explain", "npm:minimist@0.0.8"]);
    assert!(stdout(&output).contains("Replay without --explain"));
    let output = offline(&file, &["--explain", "npm:minimist@0.0.8", "--json"]);
    assert!(stdout(&output).contains("unversioned"));
}

#[test]
fn audit_sbom_artifact_scope_and_severity() {
    let dir = tempfile::tempdir().expect("dir");
    let file = dir.path().join("report");
    let mut r = combined(result(true, true));
    let row = &mut r["components"]["rows"][0];
    row["target"] = "github:example/tools@v1".into();
    row["version"] = Value::Null;
    row["kind"] = "github_workflow".into();
    row["path"] = ".github/workflows/test.yml".into();
    row["findings"][0]["severity_type"] = "CVSS_V3".into();
    row["incomplete_checks"][0]["retry_at"] = "2026-10-15T12:00:00Z".into();
    fs::write(&file, r.to_string()).expect("report");
    let out = offline(&file, &["--details"]);
    let text = stdout(&out);
    for term in [
        ".github/workflows/test.yml",
        "CVSS 7.5",
        "2026-10-15T12:00:00Z",
    ] {
        assert!(text.contains(term), "{text}");
    }
}

#[test]
fn audit_sbom_unbound_bundle() {
    let mut r = result(false, false);
    r["bundled"] = crate::support::audit::bundled();
    let output = fresh(CDX, &r, &["--json"]);
    let facts: Value = serde_json::from_slice(&output.stdout).expect("report");
    assert_eq!(
        facts["bundled"]["groups"][1]["attribution_unverified"],
        true
    );
}

#[test]
fn audit_sbom_grace_period() {
    let mut r = result(false, false);
    r["minimum_release_age_days"] = 2.into();
    let output = fresh(CDX, &r, &[]);
    assert_eq!(output.status.code(), Some(3));
    assert!(!stderr(&output).contains("[audit]"));
    assert!(stderr(&output).contains("req-audit-result"));
}

#[test]
fn audit_sbom_container_subject_and_package_groups() {
    let input = include_str!("../fixtures/sbom/audit/container.cdx.json");
    let output = fresh(input, &result(false, false), &[]);
    assert_eq!(
        output.status.code(),
        Some(0),
        "{} {}",
        stdout(&output),
        stderr(&output)
    );
    let mut doc: Value = serde_json::from_str(input).expect("document");
    for i in 0..10 {
        doc["components"].as_array_mut().expect("components").push(json!({"type":"library","name":format!("lib{i}"),"purl":format!("pkg:deb/debian/lib{i}@1?arch=amd64")}));
    }
    let output = fresh(&doc.to_string(), &result(false, false), &[]);
    assert_eq!(output.status.code(), Some(1));
    let text = stdout(&output);
    assert!(
        text.contains("10 packages")
            && text.contains("deb")
            && text.contains("lib0")
            && !text.contains("lib9"),
        "{text}"
    );
    let details = fresh(&doc.to_string(), &result(false, false), &["--details"]);
    assert!(stdout(&details).contains("lib9"));
}

#[test]
fn audit_sbom_malformed_supported_urls_are_not_grouped_with_unknown_types() {
    let mut doc: Value = serde_json::from_str(CDX).expect("fixture");
    for url in [
        "pkg:composer/monolog@1",
        "pkg:github/owner@1",
        "pkg:golang/a//b@1",
    ] {
        doc["components"]
            .as_array_mut()
            .expect("components")
            .push(json!({"name":"bad","purl":url}));
    }
    let report = fresh(&doc.to_string(), &result(false, false), &[]);
    assert_eq!(
        stdout(&report).matches("malformed").count(),
        3,
        "{}",
        stdout(&report)
    );
}

#[test]
fn audit_sbom_group_examples_require_names() {
    let mut doc: Value = serde_json::from_str(CDX).expect("fixture");
    doc["components"]
        .as_array_mut()
        .expect("components")
        .push(json!({"purl":"pkg:deb/debian/demo@1"}));
    let report = fresh(&doc.to_string(), &result(false, false), &[]);
    assert!(
        !stdout(&report).contains("Examples:"),
        "{}",
        stdout(&report)
    );
    doc["components"]
        .as_array_mut()
        .expect("components")
        .push(json!({"name":"lib","purl":"pkg:deb/debian/lib@1"}));
    let report = fresh(&doc.to_string(), &result(false, false), &[]);
    assert!(
        stdout(&report).contains("Examples: lib"),
        "{}",
        stdout(&report)
    );
}

#[test]
fn audit_sbom_generated_rejection() {
    let dir = repository(&[("bom.json", CDX)]);
    let mock = ScriptedServer::respond_with(vec![response("400 Bad Request",
        &[("Content-Type","application/problem+json")],
        br#"{"status":400,"code":"INVALID_COMPONENT_MANIFEST","detail":"Submit one valid component.yml","instance":"req-components"}"#)]);
    let output = githits_scan()
        .current_dir(dir.path())
        .args(["audit", "--sbom", "bom.json"])
        .env("GITHITS_API_TOKEN", "test-token")
        .env("GITHITS_API_URL", mock.origin())
        .output()
        .expect("audit");
    let text = stderr(&output);
    assert_eq!(output.status.code(), Some(3), "{text}");
    assert!(
        text.contains("bom.json")
            && text.contains("req-components")
            && !text.contains("YAML")
            && !text.contains("unique keys"),
        "{text}"
    );
}

#[test]
fn audit_sbom_bundle_identity_and_details() {
    let mut r = result(false, false);
    r["bundled"] = crate::support::audit::bundled();
    r["bundled"]["groups"][1]["component_observation_ids"] = json!(["item-1"]);
    let output = fresh(CDX, &r, &["--json"]);
    let facts: Value = serde_json::from_slice(&output.stdout).expect("report");
    assert_eq!(
        facts["bundled"]["groups"][1]["attribution_unverified"],
        true
    );
    r["bundled"]["groups"][1]["coordinate"] =
        json!({"registry":"npm","name":"minimist","version":"0.0.8"});
    r["components"]["rows"][0]["assessed_version"] = "0.0.8".into();
    let default = fresh(CDX, &r, &[]);
    let text = stdout(&default);
    assert_eq!(default.status.code(), Some(1), "{text}");
    assert!(
        text.contains("No findings or gaps reported in direct checks (1)")
            && text.contains("Audit needs attention for bundled advisories")
            && text.contains("bundled components")
            && !text.contains("Components audited"),
        "{text}"
    );
    let details = fresh(CDX, &r, &["--details"]);
    let text = stdout(&details);
    assert!(
        text.contains("SBOM entry 1")
            && !text.contains("item-1")
            && !text.contains("binding or advisory count unverified"),
        "{text}"
    );
}

#[test]
fn audit_sbom_bundled_supplier_uses_assessed_release() {
    let dir = tempfile::tempdir().expect("dir");
    let file = dir.path().join("report");
    for (target, version, registry, name, assessed) in [
        (
            "pypi:opencv_python",
            "4.8.0.76",
            "pypi",
            "opencv-python",
            "4.8.0.76",
        ),
        (
            "nuget:Newtonsoft.Json",
            "13.0.3.0",
            "nuget",
            "newtonsoft.json",
            "13.0.3",
        ),
        ("npm:minimist@v0.0.8", "v0.0.8", "npm", "minimist", "0.0.8"),
    ] {
        let mut r = combined(result(false, false));
        let row = &mut r["components"]["rows"][0];
        row["target"] = target.into();
        row["version"] = version.into();
        row["assessed_version"] = assessed.into();
        r["bundled"] = crate::support::audit::bundled();
        let group = &mut r["bundled"]["groups"][1];
        group["component_observation_ids"] = json!(["item-1"]);
        group["coordinate"] = json!({"registry":registry,"name":name,"version":assessed});
        fs::write(&file, r.to_string()).expect("report");
        let output = offline(&file, &["--json"]);
        let facts: Value = serde_json::from_slice(&output.stdout).expect("json");
        assert!(
            facts["bundled"]["groups"][1]
                .get("attribution_unverified")
                .is_none(),
            "{target}"
        );
    }
}

#[test]
fn audit_sbom_generated_upload_limit_names_input() {
    let entry = format!(
        "PackageName: demo\nExternalRef: PACKAGE-MANAGER purl pkg:npm/{}@1\n",
        "a".repeat(150)
    );
    let input = format!("SPDXVersion: SPDX-2.3\n{}", entry.repeat(26_000));
    assert!(input.len() < githits_scan::api::MAX_RESPONSE_BYTES);
    let output = preflight(&input, &[]);
    let text = stderr(&output);
    assert_eq!(output.status.code(), Some(2), "{text}");
    assert!(
        text.contains("bom") && text.contains("smaller") && !text.contains("component.yml"),
        "{text}"
    );
}

#[test]
fn audit_sarif_inventory_preserves_unlocated_evidence() {
    let dir = tempfile::tempdir().expect("dir");
    let file = dir.path().join("saved");
    let input = format!(
        "{SPDX}\nPackageName: private\nPackageVersion: 1\nExternalRef: PACKAGE-MANAGER purl pkg:npm/private@2\n"
    );
    let mut report = result(true, false);
    report["bundled"] = crate::support::audit::bundled();
    report["bundled"]["groups"][1]["component_observation_ids"] = json!(["item-1"]);
    report["bundled"]["groups"][1]["coordinate"] =
        json!({"registry":"npm","name":"minimist","version":"0.0.8"});
    let live = fresh(
        &input,
        &report,
        &["--sarif", "--save-analysis", file.to_str().expect("path")],
    );
    assert_eq!(live.status.code(), Some(1), "{}", stderr(&live));
    let replay = offline(&file, &["--sarif"]);
    assert_eq!(replay.status.code(), Some(1), "{}", stderr(&replay));
    assert_eq!(live.stdout, replay.stdout);
    let doc: Value = serde_json::from_slice(&live.stdout).expect("SARIF");
    let run = &doc["runs"][0];
    assert_eq!(run["results"], json!([]));
    let notices = &run["invocations"][0]["toolExecutionNotifications"];
    assert!(notices.as_array().expect("notices").iter().any(|note| {
        let message = note["message"]["text"].as_str().expect("message");
        note["level"] == "warning"
            && message.contains("BUNDLE-1")
            && message.contains("package-lock.json")
    }));
    assert!(notices.as_array().expect("notices").iter().any(|note| {
        note["level"] == "warning"
            && note["message"]["text"]
                .as_str()
                .expect("message")
                .contains("GHSA-demo")
    }));
    let notes = notices.to_string();
    for term in [
        "npm:minimist@0.0.8",
        "GHSA-demo",
        "conflicting package URLs",
        "SBOM entry 1",
        "BUNDLE-3",
    ] {
        assert!(notes.contains(term), "{notes}");
    }
    assert!(!notes.contains("item-1"));
}

#[test]
fn audit_sbom_github_export() {
    let doc = include_str!("../fixtures/sbom/audit/github.spdx.json");
    let response = format!(r#"{{"sbom":{doc}}}"#);
    let mut report = result(false, false);
    let target = "github:actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333";
    let mut action = report["components"]["rows"][0].clone();
    action["target"] = target.into();
    action["kind"] = "github_action".into();
    action["version"] = Value::Null;
    let mut package = report["components"]["rows"][0].clone();
    package["id"] = "item-2".into();
    package["target"] = "crates:serde".into();
    package["version"] = "1.0.230".into();
    report["components"]["rows"] = json!([action, package]);
    report["components"]["summary"]["observations"] = 2.into();
    let expected = format!(
        r#"{{"id":"item-1","target":"{target}","kind":"github_action"}}
  - {{"id":"item-2","target":"crates:serde","version":"1.0.230"}}"#
    );
    for input in [doc, &response] {
        let output = fresh_expected(input, &report, &["--details"], &expected);
        assert_eq!(
            output.status.code(),
            Some(0),
            "{} {}",
            stderr(&output),
            stdout(&output)
        );
        assert!(!stdout(&output).contains("githits-com/githits-scan"));
    }
}

#[test]
fn audit_sbom_action_path_and_response_scope() {
    let input = r#"{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"purl":"pkg:githubactions/github/codeql-action@v3#init"}]}"#;
    let expected = r#"{"id":"item-1","target":"github:github/codeql-action@v3","kind":"github_action","path":"init"}"#;
    let mut report = result(false, false);
    let row = &mut report["components"]["rows"][0];
    row["target"] = "github:github/codeql-action@v3".into();
    row["kind"] = "github_action".into();
    row["version"] = Value::Null;
    row["path"] = "init".into();
    let output = fresh_expected(input, &report, &[], expected);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    for field in ["kind", "path"] {
        let mut mismatch = report.clone();
        mismatch["components"]["rows"][0][field] = Value::Null;
        let output = fresh_expected(input, &mismatch, &[], expected);
        assert_eq!(output.status.code(), Some(3), "{}", stderr(&output));
    }
}

#[test]
fn audit_sbom_generator_exports() {
    for (input, skipped) in [
        (include_str!("../fixtures/sbom/audit/syft.spdx"), None),
        (include_str!("../fixtures/sbom/audit/syft.spdx.json"), None),
        (include_str!("../fixtures/sbom/audit/trivy.spdx"), None),
        (include_str!("../fixtures/sbom/audit/trivy.spdx.json"), None),
        (
            include_str!("../fixtures/sbom/audit/syft1.6.cdx.json"),
            None,
        ),
        (
            include_str!("../fixtures/sbom/audit/syft1.7.cdx.json"),
            Some("xtask"),
        ),
        (
            include_str!("../fixtures/sbom/audit/trivy.cdx.json"),
            Some("zlib"),
        ),
    ] {
        let mut report = result(false, false);
        let row = &mut report["components"]["rows"][0];
        row["target"] = "crates:serde".into();
        row["version"] = "1.0.230".into();
        let expected = r#"{"id":"item-1","target":"crates:serde","version":"1.0.230"}"#;
        let output = fresh_expected(input, &report, &["--details"], expected);
        assert_eq!(
            output.status.code(),
            Some(i32::from(skipped.is_some())),
            "{} {}",
            stderr(&output),
            stdout(&output)
        );
        if let Some(name) = skipped {
            assert!(stdout(&output).contains(name), "{}", stdout(&output));
        }
    }
}

#[test]
fn audit_sbom_unsupported_versions() {
    for (input, detected, accepted) in [
        (
            r#"{"bomFormat":"CycloneDX","specVersion":"1.3"}"#,
            "CycloneDX 1.3 JSON",
            "1.4–1.7",
        ),
        (
            r#"{"spdxVersion":"SPDX-3.0"}"#,
            "SPDX 3.0 JSON",
            "2.2 or 2.3",
        ),
        (
            "# header\nSPDXVersion: SPDX-2.1",
            "SPDX 2.1 tag-value",
            "2.2 or 2.3",
        ),
    ] {
        let output = preflight(input, &[]);
        let message = stderr(&output);
        assert_eq!(output.status.code(), Some(2));
        assert!(
            message.contains(detected) && message.contains(accepted),
            "{message}"
        );
    }
}

#[test]
fn audit_sbom_malformed_format_diagnostics() {
    for (input, detected, reason) in [
        (
            r#"{"spdxVersion":"SPDX-2.3","packages":{}}"#,
            "SPDX 2.3 JSON",
            "array of SPDX packages",
        ),
        (
            "SPDXVersion: SPDX-2.2\nbroken",
            "SPDX 2.2 tag-value",
            "invalid SPDX tag-value line",
        ),
        (
            r#"{"bomFormat":"CycloneDX","specVersion":"1.4","components":{}}"#,
            "CycloneDX 1.4 JSON",
            "array of CycloneDX components",
        ),
    ] {
        let output = preflight(input, &[]);
        let message = stderr(&output);
        assert_eq!(output.status.code(), Some(2));
        assert!(
            message.contains(detected)
                && message.contains(reason)
                && message.contains("1.4–1.7")
                && message.contains("2.2 or 2.3"),
            "{message}"
        );
    }
    let output = preflight(r#"{"spdxVersion":"SPDX-private-note"}"#, &[]);
    assert_eq!(output.status.code(), Some(2));
    assert!(!stderr(&output).contains("private-note"));
}

#[test]
fn audit_sbom_ambiguous_evidence_stops_submission() {
    for doc in [
        r#"{"spdxVersion":"SPDX-2.3","packages":[],"packages":[{"externalRefs":[{"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl","referenceLocator":"pkg:npm/a@1"}]}]}"#,
        r#"{"spdxVersion":"SPDX-3.0","spdxVersion":"SPDX-2.3","packages":[]}"#,
        r#"{"bomFormat":"CycloneDX","specVersion":"1.7","components":[{"purl":"pkg:npm/a@1","purl":"pkg:npm/b@1"}]}"#,
        "SPDXVersion: SPDX-2.2\nSPDXVersion: SPDX-2.3\nPackageName: demo\nExternalRef: PACKAGE-MANAGER purl pkg:npm/a@1",
    ] {
        let output = preflight(doc, &[]);
        assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
        assert!(stderr(&output).contains("duplicate"), "{}", stderr(&output));
    }
}

#[test]
fn audit_sbom_all_skipped_explains_conflict() {
    let doc = r#"{"spdxVersion":"SPDX-2.3","packages":[{"name":"demo","versionInfo":"2","externalRefs":[{"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl","referenceLocator":"pkg:npm/demo@1"}]}]}"#;
    let output = preflight(doc, &["--details"]);
    assert_eq!(output.status.code(), Some(2));
    let text = stderr(&output);
    assert!(
        text.contains("demo") && text.contains("conflicting"),
        "{text}"
    );
}

#[test]
fn audit_sbom_github_release_range_and_workflow() {
    let uses = include_str!("../fixtures/sbom/audit/github-uses.json");
    let input = format!(r#"{{"spdxVersion":"SPDX-2.3","packages":{uses}}}"#);
    let mut report = result(false, false);
    let target = "github:astral-sh/github-actions@672453c871ea2430f8d250a92f90aecae9a88d24";
    let path = ".github/workflows/cargo-vet.yml";
    report["components"]["rows"] = json!([
        {"id":"item-2","target":"github:actions/setup-go","version":"6.5.0","kind":null,"path":null,"findings":[],"incomplete_checks":[]},
        {"id":"item-3","target":target,"version":null,"kind":"github_workflow","path":path,"findings":[],"incomplete_checks":[]}
    ]);
    report["components"]["summary"]["observations"] = 2.into();
    let expected = format!(
        r#"{{"id":"item-2","target":"github:actions/setup-go","version":"6.5.0"}}
  - {{"id":"item-3","target":"{target}","kind":"github_workflow","path":"{path}"}}"#
    );
    let output = fresh_expected(&input, &report, &["--details"], &expected);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    let text = stdout(&output);
    assert!(
        text.contains("actions/checkout")
            && text.contains("version range")
            && text.contains("exact tag or commit"),
        "{text}"
    );
    assert!(!text.contains("malformed"), "{text}");
}

#[test]
fn audit_sbom_sarif_only_downgrades_verified_fully_ignored_bundle_matches() {
    let mut report = combined(result(false, false));
    report["bundled"] = crate::support::audit::bundled();
    let groups = report["bundled"]["groups"].as_array_mut().expect("groups");
    groups.remove(0);
    groups[0]["coordinate"] = json!({"registry":"npm","name":"minimist","version":"0.0.8"});
    let root = repository(&[]);
    let path = root.path().join("analysis.json");
    for (usage, ignored, code, level) in [
        ("item-1", true, 0, "note"),
        ("item-1", false, 1, "warning"),
        ("missing", true, 1, "warning"),
    ] {
        report["bundled"]["groups"][0]["component_observation_ids"] = json!([usage]);
        let mut archive = json!({
            "format":"githits-scan-analysis","schema_version":3,"writer_version":"0.8.0",
            "producer_report":report,"selected_manifests":[],"skipped_components":[]
        });
        if ignored {
            archive["audit_policy"] = json!({"ignore":[{"id":"BUNDLE-3","reason":"Reviewed"}]});
        }
        fs::write(&path, archive.to_string()).expect("archive");
        let output = offline(&path, &["--sarif"]);
        assert_eq!(output.status.code(), Some(code), "{}", stderr(&output));
        let sarif: Value = serde_json::from_slice(&output.stdout).expect("SARIF");
        let notes = &sarif["runs"][0]["invocations"][0]["toolExecutionNotifications"];
        let notice = notes
            .as_array()
            .expect("notes")
            .iter()
            .find(|note| {
                note["message"]["text"]
                    .as_str()
                    .expect("message")
                    .contains("Toolchain runtime")
            })
            .expect("bundle notice");
        assert_eq!(notice["level"], level);
    }
}

#[test]
fn component_preview_sbom_matches_saved_replay() {
    let dir = tempfile::tempdir().expect("dir");
    let file = dir.path().join("analysis");
    let mut report = result(false, false);
    report["components"]["rows"][0]["assessed_version"] = "0.0.8".into();
    let online = fresh(
        CDX,
        &report,
        &["--save-analysis", file.to_str().expect("path")],
    );
    for (output, details) in [
        (online, false),
        (offline(&file, &[]), false),
        (offline(&file, &["--details"]), true),
    ] {
        assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
        let text = stdout(&output);
        assert!(
            text.contains(
                "No findings or gaps reported in direct checks (1)\n  npm:minimist@0.0.8"
            ),
            "{text}"
        );
        assert_eq!(text.matches("npm:minimist@0.0.8").count(), 1);
        assert!(!text.contains("item-1") && !text.contains("assessed as"));
        assert_eq!(text.contains("Use --details"), !details, "{text}");
        assert_eq!(text.contains("Inventory scope"), details, "{text}");
    }
}
