//! Observed component selection, producer evidence, and offline audit parity.
use super::*;
use serde_json::{Value, json};

#[path = "audit_component_ignores.rs"]
mod audit_component_ignores;

const PATH: &str = "infra/githits-components.yml";
const MANIFEST: &str =
    "schema_version: 1\ncomponents:\n  - id: service\n    target: 'npm:example@1.2.3'\n";

fn components_only() -> Value {
    let mut report = combined(clean());
    report["summary"]["dependencies"] = 0.into();
    for check in ["vulnerabilities", "outdated"] {
        report["coverage"][check]["candidates_count"] = 0.into();
        report["coverage"][check]["checked_count"] = 0.into();
    }
    for facet in report["lifecycle"]["coverage"]
        .as_object_mut()
        .expect("lifecycle facets")
        .values_mut()
    {
        *facet = crate::support::audit::facet(0, 0, 0, 0, 0, "npm");
    }
    report["components"] = json!({
        "summary": {"observations":1,"findings":0,"gaps":0},
        "rows":[{
            "id":"service","target":"npm:example@1.2.3","version":"1.2.3",
            "kind":null,"path":null,"findings":[],"incomplete_checks":[]
        }]
    });
    report
}

fn with_finding(report: &mut Value) {
    report["components"]["summary"]["findings"] = 1.into();
    report["components"]["rows"][0]["findings"] = json!([{
        "advisory_id":"GHSA-example","aliases":["CVE-2026-1234"],"related_advisory_ids":[],
        "summary":"Improper request validation","severity_score":7.2,"severity_type":"CVSS_V3",
        "scope":"package_version","fixed_in_versions":["1.2.4"],"verified_remedies":["1.2.5"],
        "matched_ranges":["<1.2.4"],
        "evidence":[{"advisory_id":"GHSA-example","source":"osv","kind":"package_version",
            "advisory_url":"https://osv.dev/vulnerability/GHSA-example","future_key":"discard"}]
    }]);
}

fn with_gap(report: &mut Value, check: &str, reason: &str) {
    report["components"]["summary"]["gaps"] = 1.into();
    report["components"]["rows"][0]["incomplete_checks"] = json!([{
        "check":check,"reason":reason,"message":"The service could not check this advisory source.",
        "next_step":"Verify the deployed version.","retry_at":null
    }]);
}

fn json_output(output: &Output, code: i32) -> Value {
    assert_eq!(output.status.code(), Some(code), "{}", stderr(output));
    serde_json::from_slice(&output.stdout).expect("JSON output")
}

fn releases(count: usize) -> Value {
    let mut report = components_only();
    let rows = (1..=count)
        .map(|i| {
            json!({
                "id":format!("tool-{i}"), "target":"github:example/tool",
                "version":format!("1.{i}.0"), "assessed_version":format!("v1.{i}.0"),
                "version_commit_sha":format!("{i:012x}{}", "a".repeat(28)),
                "kind":null,"path":null,"findings":[],"incomplete_checks":[]
            })
        })
        .collect::<Vec<_>>();
    report["components"]["rows"] = rows.into();
    report["components"]["summary"]["observations"] = count.into();
    report
}

#[test]
fn component_preview_lists_each_release_and_bounds_only_default_output() {
    for (count, flags) in [(3, &[][..]), (5, &[]), (6, &[]), (6, &["--details"])] {
        let report = releases(count);
        let output = replay_components(&report, flags);
        assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
        let text = stdout(&output);
        let limited = count > 5 && flags.is_empty();
        let suffix = if limited { ", showing first 5" } else { "" };
        assert!(
            text.contains(&format!(
                "No findings or gaps reported in direct checks ({count}{suffix})"
            )),
            "{text}"
        );
        assert_eq!(text.matches("Use --details").count(), usize::from(limited));
        for i in 1..=count {
            let label = format!(
                "tool-{i} (github:example/tool) at 1.{i}.0, assessed as v1.{i}.0, release commit {i:012x}"
            );
            assert_eq!(
                text.matches(&label).count(),
                usize::from(!limited || i <= 5),
                "{text}"
            );
            assert_eq!(
                text.matches(&format!("tool-{i} (")).count(),
                usize::from(!limited || i <= 5),
                "{text}"
            );
        }
        assert!(
            !text.contains("No audit findings in available evidence"),
            "{text}"
        );
        assert!(!text.contains("Components audited"), "{text}");
        assert!(!text.contains("aaaaaaaaaaaa") && !text.contains("assessed_version"));
    }
}

#[test]
fn component_preview_keeps_gaps_and_unidentified_assessments_distinct() {
    let mut report = releases(3);
    let mut gap = components_only();
    with_gap(&mut gap, "package_version", "exact_version_required");
    let row = &mut gap["components"]["rows"][0];
    row["target"] = "npm:example".into();
    row["version"] = Value::Null;
    row["incomplete_checks"][0]["message"] = "An exact package version is required.".into();
    let rows = report["components"]["rows"].as_array_mut().expect("rows");
    rows.push(row.clone());
    rows.push(components_only()["components"]["rows"][0].clone());
    rows[4]["id"] = "legacy".into();
    rows.push(
        json!({"id":"action","target":"github:example/task@v2","version":null,
        "kind":"github_action","path":"build","commit_sha":"b".repeat(40),
        "findings":[],"incomplete_checks":[]}),
    );
    rows.push(
        json!({"id":"unresolved","target":"github:example/other","version":null,
        "kind":null,"path":null,"findings":[],"incomplete_checks":[]}),
    );
    report["components"]["summary"] = json!({"observations":7,"findings":0,"gaps":1});
    let output = replay_components(&report, &[]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    let text = stdout(&output);
    let (attention, preview) = text
        .split_once("No findings or gaps reported in direct checks (4)")
        .expect("preview");
    assert!(
        attention.contains("Incomplete audit checks need attention")
            && attention.contains("Components audited (7)")
            && attention.contains("service (npm:example)")
            && attention.contains("An exact package version is required.")
    );
    assert!(
        attention.contains("legacy (npm:example@1.2.3)")
            && attention.contains("unresolved (github:example/other)")
            && attention
                .contains("Supplied component identities (2)\n  The report does not identify what was assessed.")
    );
    assert!(preview.contains("action (github:example/task@v2) [build], commit bbbbbbbbbbbb"));
    assert!(!text.contains("exact_version_required"));
}

#[test]
fn component_preview_points_to_evidence_in_other_sections() {
    let mut composer: Value =
        serde_json::from_str(include_str!("../fixtures/audit/composer-platform.json"))
            .expect("producer controls");
    let mut platform = composer["compatible"].take();
    platform
        .as_object_mut()
        .expect("platform")
        .remove("resolution");
    let mut bundled = crate::support::audit::bundled();
    bundled["groups"] = json!([]);
    for (field, evidence, section, extra) in [
        (
            "composer_platform",
            json!([platform]),
            "Composer platform",
            "pear/log",
        ),
        (
            "bundled",
            bundled,
            "Bundled component checks",
            "No bundled advisory matches were reported for the checked archives.",
        ),
    ] {
        let mut report = releases(1);
        report[field] = evidence;
        let compact = replay_components(&report, &[]);
        let details = replay_components(&report, &["--details"]);
        assert_eq!(compact.status.code(), Some(0), "{}", stderr(&compact));
        assert_eq!(details.status.code(), Some(0), "{}", stderr(&details));
        let text = stdout(&compact);
        assert!(
            text.contains("Use --details") && !text.contains(section),
            "{text}"
        );
        let text = stdout(&details);
        assert!(text.contains(section) && text.contains(extra), "{text}");
    }
}

#[test]
fn component_preview_repository_and_saved_analysis_keep_the_supplied_spelling() {
    let manifest = MANIFEST.replace("@1.2.3", "@v1.2.3");
    let root = repository(&[(PATH, &manifest)]);
    let archive = root.path().join("saved");
    let mut report = components_only();
    let row = &mut report["components"]["rows"][0];
    row["target"] = "npm:example@v1.2.3".into();
    row["version"] = "v1.2.3".into();
    row["assessed_version"] = "1.2.3".into();
    let mock = server(&serde_json::to_vec(&report).expect("report"));
    let online = run(
        root.path(),
        Some(&mock.origin()),
        &["--save-analysis", archive.to_str().expect("path")],
    );
    for output in [online, offline(&archive, &[])] {
        assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
        let text = stdout(&output);
        assert!(!text.contains("Use --details"), "{text}");
        assert!(text.contains("No findings or gaps reported in direct checks (1)\n  service (npm:example@v1.2.3), assessed as 1.2.3"), "{text}");
    }
}

#[test]
fn component_preview_bounds_missing_evidence_and_distinguishes_commits_on_replay() {
    let mut report = releases(7);
    let rows = report["components"]["rows"].as_array_mut().expect("rows");
    for row in &mut rows[..6] {
        let fields = row.as_object_mut().expect("component");
        fields.remove("assessed_version");
        fields.remove("version_commit_sha");
    }
    rows[6]["target"] = "github:example/tool@main".into();
    rows[6]["commit_sha"] = "c".repeat(40).into();
    for flags in [&[][..], &["--details"]] {
        let output = replay_components(&report, flags);
        assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
        let text = stdout(&output);
        let (missing, identified) = text
            .split_once("No findings or gaps reported in direct checks (1)")
            .expect("groups");
        assert!(missing.contains("Supplied component identities (6"));
        assert_eq!(missing.contains("tool-6 ("), !flags.is_empty());
        assert!(identified.contains("commit cccccccccccc, release commit 000000000007"));
    }
}

#[test]
fn component_preview_ignores_blank_assessment_fields_in_saved_reports() {
    let mut report = components_only();
    let row = &mut report["components"]["rows"][0];
    row["assessed_version"] = "  ".into();
    row["commit_sha"] = "".into();
    row["version_commit_sha"] = " ".into();
    let output = replay_components(&report, &[]);
    let text = stdout(&output);
    assert!(
        text.contains(
            "Supplied component identities (1)\n  The report does not identify what was assessed."
        ),
        "{text}"
    );
    assert!(
        !text.contains("No audit findings") && !text.contains("Components audited"),
        "{text}"
    );
    assert!(text.contains("service (npm:example@1.2.3)\n"), "{text}");
}

#[test]
fn component_preview_names_both_roles_of_a_shared_commit() {
    let mut report = releases(1);
    let row = &mut report["components"]["rows"][0];
    row["target"] = "github:example/tool@main".into();
    row["commit_sha"] = row["version_commit_sha"].clone();
    let output = replay_components(&report, &[]);
    let text = stdout(&output);
    assert!(
        text.contains("ref and release commit 000000000001"),
        "{text}"
    );
    assert_eq!(text.matches("000000000001").count(), 1);
}

#[test]
fn component_audit_sends_only_selected_bytes_under_the_wire_name() {
    let r = repository(&[(PATH, MANIFEST), ("infra/component.yml", "unrelated")]);
    let mock = server(&serde_json::to_vec(&components_only()).expect("result"));
    let result = json_output(&run(r.path(), Some(&mock.origin()), &["--json"]), 0);
    assert_eq!(result["manifests"], json!([PATH]));
    assert_eq!(result["summary"]["dependencies"], 0);
    assert_eq!(result["incomplete"], false);
    assert_eq!(result["components"]["rows"][0]["id"], "service");
    let requests = mock.requests();
    assert_eq!(requests.len(), 3);
    let post = String::from_utf8_lossy(&requests[0]);
    assert!(post.contains("report_version=6&minimum_release_age_days=3"));
    assert!(post.contains("filename=\"infra/component.yml\""));
    assert!(post.contains(MANIFEST));
    assert!(!post.contains("githits-components.yml"));
    assert!(!post.contains("unrelated"));
}

#[test]
fn component_audit_mixes_explicit_inventory_with_lockfiles() {
    let config = format!(
        "version=1\n[lockfiles]\ninclude=['package-lock.json']\nmanifests=['{PATH}']\nexclude=['infra/**']\n"
    );
    let r = repository(&[
        (PATH, MANIFEST),
        ("package-lock.json", "{}"),
        ("githits-scan.toml", &config),
    ]);
    let mut report = components_only();
    report["summary"] = clean()["summary"].clone();
    report["coverage"] = clean()["coverage"].clone();
    report["lifecycle"]["coverage"] = clean()["lifecycle"]["coverage"].clone();
    report["bundled"] = crate::support::audit::bundled();
    report["components"]["rows"][0]["id"] = "component-example".into();
    report["bundled"]["groups"][1]["coordinate"] =
        json!({"registry":"npm","name":"example","version":"1.2.3"});
    with_finding(&mut report);
    let mock = server(&serde_json::to_vec(&report).expect("result"));
    let result = json_output(
        &run(
            r.path(),
            Some(&mock.origin()),
            &["--lockfiles-only", "--json"],
        ),
        1,
    );
    assert_eq!(result["summary"]["dependencies"], 2);
    assert_eq!(result["summary"]["vulnerabilities"], 0);
    assert_eq!(result["components"]["summary"]["observations"], 1);
    assert_eq!(
        result["components"]["rows"][0]["findings"][0]["scope"],
        "package_version"
    );
    assert_eq!(
        result["bundled"],
        super::audit_bundled::with_archive_actionability(report["bundled"].clone(), false)
    );
    let mock_sarif = server(&serde_json::to_vec(&report).expect("fixture"));
    let sarif = json_output(&run(r.path(), Some(&mock_sarif.origin()), &["--sarif"]), 1);
    let alerts = sarif["runs"][0]["results"].as_array().expect("results");
    assert_eq!(alerts.len(), 4);
    let selected = alerts
        .iter()
        .find(|r| r["properties"]["advisory"] == "BUNDLE-3")
        .expect("selected archive");
    assert_eq!(
        selected["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
        PATH
    );
    assert!(
        selected["message"]["text"]
            .as_str()
            .expect("text")
            .contains("component-example")
    );
    let requests = mock.requests();
    assert_eq!(requests.len(), 3);
    let post = String::from_utf8_lossy(&requests[0]);
    assert!(post.contains("filename=\"package-lock.json\""));
    assert!(post.contains("filename=\"infra/component.yml\""));
    report["components"]["rows"][0]["findings"][0]["evidence"] = json!([]);
    let mock = server(&serde_json::to_vec(&report).expect("result"));
    let rendered = run(
        r.path(),
        Some(&mock.origin()),
        &["--lockfiles-only", "--quiet"],
    );
    assert_eq!(rendered.status.code(), Some(1));
    let text = stdout(&rendered);
    assert!(text.contains("No confirmed dependency vulnerabilities were reported."));
    assert!(text.contains("GHSA-example"));
    assert!(!text.contains("do not account for the reported usages"));
}

#[test]
fn component_detection_saves_audit_manifest_without_changing_dependency_preview() {
    let r = repository(&[(PATH, MANIFEST), ("component.yml", "an Azure ML component")]);
    let result = json_output(&detect(r.path(), &["--save", "--json"]), 0);
    assert_eq!(result["upload_paths"], json!([]));
    assert_eq!(result["audit_only_manifests"]["upload_path"], PATH);
    assert_eq!(
        result["audit_only_manifests"]["files"][0]["status"],
        "included"
    );
    let config = fs::read_to_string(r.path().join("githits-scan.toml")).expect("saved config");
    assert!(config.contains(&format!("\"{PATH}\"")));
    assert!(!config.contains("\"component.yml\""));
    let sbom = generate(
        r.path(),
        Some("test-token"),
        Some("http://127.0.0.1:9"),
        &[],
    );
    assert_eq!(sbom.status.code(), Some(1), "{}", stderr(&sbom));
    assert!(!stderr(&sbom).contains("drift"));
}

#[test]
fn component_detection_reports_duplicates_without_saving_or_erasing_native_preview() {
    let r = repository(&[
        (PATH, MANIFEST),
        ("githits-components.yml", MANIFEST),
        ("package-lock.json", "{}"),
    ]);
    let result = json_output(&detect(r.path(), &["--json"]), 2);
    assert_eq!(result["upload_paths"], json!(["package-lock.json"]));
    assert_eq!(
        result["audit_only_manifests"]["files"]
            .as_array()
            .expect("files")
            .len(),
        2
    );
    assert!(
        result["audit_only_manifests"]["upload_error"]
            .as_str()
            .expect("diagnostic")
            .contains(PATH)
    );
    let save = detect(r.path(), &["--save"]);
    assert_eq!(save.status.code(), Some(2));
    assert!(!r.path().join("githits-scan.toml").exists());
    let after_exclusion = json_output(&detect(r.path(), &["--json", "--exclude", "infra/**"]), 0);
    assert_eq!(
        after_exclusion["audit_only_manifests"]["upload_path"],
        "githits-components.yml"
    );
}

#[test]
fn component_detection_keeps_the_selection_when_dependency_preview_fails() {
    let r = repository(&[(PATH, MANIFEST)]);
    fs::write(r.path().join("package-lock.json"), [0xff]).expect("non-UTF-8 lockfile");
    let report = json_output(&detect(r.path(), &["--json"]), 2);
    let audit = &report["audit_only_manifests"];
    assert_eq!(audit["selected_path"], PATH);
    assert!(audit.get("upload_path").is_none());
    assert_eq!(audit["upload_error"], "dependency upload preview failed");
    let text = stdout(&detect(r.path(), &["--no-color"]));
    assert!(text.contains(&format!("{PATH} (selected for audit)")));
    assert!(text.contains("Audit upload preview unavailable"));
}

#[test]
fn component_audit_rejects_duplicate_manifests_before_contacting_the_api() {
    let r = repository(&[(PATH, MANIFEST), ("githits-components.yml", MANIFEST)]);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listen");
    listener.set_nonblocking(true).expect("nonblocking");
    let origin = format!("http://{}", listener.local_addr().expect("address"));
    let output = run(r.path(), Some(&origin), &["--json"]);
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    let text = stderr(&output);
    assert!(
        text.contains(&format!("githits-components.yml, {PATH}")),
        "{text}"
    );
    assert_eq!(output.stdout, [] as [u8; 0]);
    assert_eq!(
        listener.accept().expect_err("no HTTP request").kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn component_audit_lockfiles_only_skips_unlisted_components() {
    let r = repository(&[(PATH, MANIFEST), ("package-lock.json", "{}")]);
    let mock = server(&serde_json::to_vec(&clean()).expect("result"));
    let result = json_output(
        &run(
            r.path(),
            Some(&mock.origin()),
            &["--lockfiles-only", "--json"],
        ),
        0,
    );
    assert!(result.get("components").is_none());
    let requests = mock.requests();
    assert_eq!(requests.len(), 3);
    let post = String::from_utf8_lossy(&requests[0]);
    assert!(post.contains("filename=\"package-lock.json\""));
    assert!(!post.contains("component.yml"));
}

#[test]
fn component_audit_keeps_manifest_drift_and_filename_hint() {
    let r = repository(&[
        (PATH, MANIFEST),
        ("githits-scan.toml", "version=1"),
        ("githits-components.yaml", MANIFEST),
    ]);
    let output = run(r.path(), Some("http://127.0.0.1:9"), &[]);
    assert_eq!(output.status.code(), Some(1));
    let text = stderr(&output);
    assert!(text.contains("inventory drift"), "{text}");
    assert!(text.contains(PATH), "{text}");
    assert!(
        text.contains("rename the file to githits-components.yml"),
        "{text}"
    );
    let output = run(r.path(), Some("http://127.0.0.1:9"), &["--no-check"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(!stderr(&output).contains("inventory drift"));
}

#[test]
fn component_audit_uses_existing_attention_and_finding_policy() {
    let r = repository(&[(PATH, MANIFEST)]);
    let mut report = components_only();
    with_gap(
        &mut report,
        "repository_advisories",
        "github_advisories_unavailable",
    );
    let online = |extra| {
        let mock = server(&serde_json::to_vec(&report).expect("result"));
        run(r.path(), Some(&mock.origin()), extra)
    };
    let result = json_output(&online(&["--json"]), 0);
    assert_eq!(result["incomplete"], true);
    assert_eq!(result["actionable_incomplete"], false);
    assert_eq!(
        result["components"]["rows"][0]["incomplete_checks"][0]["actionable"],
        false
    );
    let output = online(&["--quiet"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let text = stdout(&output);
    assert!(
        text.contains("No audit findings in available evidence"),
        "{text}"
    );
    assert!(text.contains("could not check this advisory source"));
    assert!(!text.contains("github_advisories_unavailable"));
    with_gap(&mut report, "package_version", "exact_version_required");
    let mock = server(&serde_json::to_vec(&report).expect("result"));
    let result = json_output(&run(r.path(), Some(&mock.origin()), &["--json"]), 1);
    assert_eq!(result["actionable_incomplete"], true);
}

#[test]
fn component_gap_metadata_survives_online_save_and_replay() {
    let r = repository(&[(PATH, MANIFEST)]);
    let archive = r.path().join("analysis.json");
    let mut report = components_only();
    with_gap(&mut report, "repository_ancestry", "ancestry_pack_limit");
    let components = &mut report["components"];
    components["summary"]["gaps"] = 3.into();
    let checks = &mut components["rows"][0]["incomplete_checks"];
    let mut grouped = checks[0].clone();
    grouped["advisory_count"] = 7.into();
    grouped["sample_advisory_ids"] = json!(["GHSA-second", "GHSA-first"]);
    let mut individual = checks[0].clone();
    individual["advisory_id"] = "GHSA-first".into();
    individual["reason"] = "diverged_git_fix_boundary".into();
    individual["diverged_fix_boundary"] = json!({
        "subject":"a".repeat(40), "fixes":["c".repeat(40), "b".repeat(40)]
    });
    *checks = json!([grouped, individual, {
        "check":"repository_advisories","reason":"github_advisories_unavailable",
        "message":"Advisory evidence was unavailable.","next_step":"","retry_at":null
    }]);

    let mock = server(&serde_json::to_vec(&report).expect("result"));
    let args = ["--json", "--save-analysis", archive.to_str().expect("path")];
    let online = json_output(&run(r.path(), Some(&mock.origin()), &args), 1);
    let saved: Value = serde_json::from_slice(&fs::read(&archive).expect("archive")).expect("JSON");
    assert_eq!(saved["producer_report"]["components"], report["components"]);
    let mut expected = report["components"].clone();
    for (index, actionable) in [true, true, false].into_iter().enumerate() {
        expected["rows"][0]["incomplete_checks"][index]["actionable"] = actionable.into();
    }
    assert_eq!(online["components"], expected);
    assert_eq!(online["actionable_incomplete"], true);
    let replay = json_output(&offline(&archive, &["--json"]), 1);
    assert_eq!(replay["components"], expected);
    let presentation = json_output(&offline(&archive, &["--presentation-json"]), 1);
    assert_eq!(presentation["audit"]["components"], expected);

    let compact: Value =
        serde_json::from_slice(include_bytes!("../fixtures/audit/go-remediation-v4.json"))
            .expect("v4 fixture");
    let components = report["components"].take();
    let mut legacy = clean();
    legacy["components"] = components.clone();
    write_legacy_analysis(&archive, &legacy);
    assert_eq!(
        json_output(&offline(&archive, &["--json"]), 1)["components"],
        expected
    );

    for mut native in [compact, report] {
        native["components"] = components.clone();
        native["components"]["rows"][0]["incomplete_checks"][0]["advisory_id"] = Value::Null;
        let path = r.path().join("report.json");
        fs::write(&path, native.to_string()).expect("producer report");
        let direct = json_output(&offline(&path, &["--json"]), 1);
        assert_eq!(direct["components"], expected);
    }
}

#[test]
fn component_audit_replays_scoped_findings_and_preserves_authored_path() {
    let r = repository(&[(PATH, MANIFEST)]);
    let archive = r.path().join("analysis.json");
    let mut report = components_only();
    with_finding(&mut report);
    let mock = server(&serde_json::to_vec(&report).expect("result"));
    let args = [
        "--json",
        "--save-analysis",
        archive.to_str().expect("UTF-8"),
    ];
    let live = json_output(&run(r.path(), Some(&mock.origin()), &args), 1);
    let contents: Value =
        serde_json::from_slice(&fs::read(&archive).expect("archive")).expect("archive JSON");
    assert_eq!(contents["schema_version"], 3);
    assert_eq!(contents["selected_manifests"], json!([PATH]));
    let replay = json_output(&offline(&archive, &["--presentation-json"]), 1);
    assert_eq!(replay["audit"]["components"], live["components"]);
    assert_eq!(replay["audit"]["analysis"]["archive_schema_version"], 3);
    let text = stdout(&offline(&archive, &["--details"]));
    assert!(text.contains("Publisher-reported fixes: 1.2.4"));
    assert!(text.contains("Versions verified against this advisory: 1.2.5"));
    assert!(!text.contains("0 dependencies"));
    assert!(!text.contains("package_version"));
}

#[test]
fn component_audit_receives_typed_rejection_with_authored_filename() {
    let r = repository(&[(PATH, MANIFEST)]);
    let mock = ScriptedServer::respond_with(vec![response("400 Bad Request",
        &[("Content-Type","application/problem+json")],
        br#"{"status":400,"code":"INVALID_COMPONENT_MANIFEST","detail":"Submit one valid component.yml","instance":"req-components"}"#)]);
    let output = run(r.path(), Some(&mock.origin()), &["--json"]);
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(output.stdout, [] as [u8; 0]);
    let text = stderr(&output);
    for expected in [
        PATH,
        "submitted as infra/component.yml",
        "req-components",
        "unique keys and component IDs",
    ] {
        assert!(text.contains(expected), "{expected}: {text}");
    }
}

#[test]
fn component_audit_missing_or_malformed_result_keeps_existing_destination() {
    let r = repository(&[(PATH, MANIFEST), ("audit.json", "keep this")]);
    let path = r.path().join("audit.json");
    let mut report = components_only();
    for invalid in [Value::Null, json!({"summary":{},"rows":"bad"})] {
        report["components"] = invalid;
        if report["components"].is_null() {
            report.as_object_mut().expect("report").remove("components");
        }
        let mock = server(&serde_json::to_vec(&report).expect("result"));
        let output = run(
            r.path(),
            Some(&mock.origin()),
            &["--json", "-o", path.to_str().expect("UTF-8")],
        );
        assert_eq!(output.status.code(), Some(3), "{}", stderr(&output));
        assert_eq!(fs::read_to_string(&path).expect("destination"), "keep this");
    }
}

#[test]
fn component_audit_replays_an_action_with_unproved_artifact_scope() {
    let mut report: Value =
        serde_json::from_slice(include_bytes!("../fixtures/audit/go-remediation-v4.json"))
            .expect("v4 fixture");
    let mut now = components_only();
    with_finding(&mut now);
    with_gap(
        &mut now,
        "artifact_applicability",
        "artifact_scope_unproved",
    );
    let row = &mut now["components"]["rows"][0];
    row["target"] = "github:github/codeql-action@v3".into();
    row["kind"] = "github_action".into();
    row["path"] = "init".into();
    row["version"] = Value::Null;
    row["findings"][0]["scope"] = "repository_commit".into();
    row["incomplete_checks"][0]["message"] =
        "The service could not establish whether the selected action is affected.".into();
    report["components"] = now["components"].take();
    let r = repository(&[]);
    let path = r.path().join("v4.json");
    fs::write(&path, serde_json::to_vec(&report).expect("report")).expect("saved v4");
    let sarif = json_output(&offline(&path, &["--sarif"]), 1);
    let run = &sarif["runs"][0];
    assert!(
        !run["results"]
            .to_string()
            .contains("github:github/codeql-action")
    );
    assert!(
        run["invocations"][0]["toolExecutionNotifications"]
            .to_string()
            .contains("observed source commit")
    );
    let rendered = offline(&path, &["--details"]);
    assert_eq!(rendered.status.code(), Some(1));
    let text = stdout(&rendered);
    for expected in [
        "[init]",
        "applies to the observed source commit",
        "selected action is affected",
    ] {
        assert!(text.contains(expected), "{expected}: {text}");
    }
    assert!(!text.contains("artifact_scope_unproved"));
}

#[test]
fn component_audit_ignores_the_main_id_and_preserves_accounting_gaps() {
    let config = format!(
        "version=1\n[lockfiles]\nmanifests=['{PATH}']\n[[audit.ignore]]\nid='GHSA-example'\nreason='Reviewed for this deployment'\n"
    );
    let r = repository(&[(PATH, MANIFEST), ("githits-scan.toml", &config)]);
    let mut report = components_only();
    with_finding(&mut report);
    let mock = server(&serde_json::to_vec(&report).expect("result"));
    let document = json_output(&run(r.path(), Some(&mock.origin()), &["--json"]), 0);
    let finding = &document["components"]["rows"][0]["findings"][0];
    assert_eq!(finding["ignored"], true);
    assert_eq!(finding["ignore"]["reason"], "Reviewed for this deployment");
    assert!(finding["evidence"][0].get("future_key").is_none());
    let mock_sarif = server(&serde_json::to_vec(&report).expect("fixture"));
    let sarif = json_output(&run(r.path(), Some(&mock_sarif.origin()), &["--sarif"]), 0);
    assert_eq!(sarif["runs"][0]["results"], json!([]));
    assert!(sarif.to_string().contains("Reviewed for this deployment"));
    assert!(!sarif.to_string().contains("Verify project compatibility"));
    report["components"]["summary"]["observations"] = 2.into();
    let mock = server(&serde_json::to_vec(&report).expect("result"));
    let document = json_output(&run(r.path(), Some(&mock.origin()), &["--json"]), 1);
    assert_eq!(document["actionable_incomplete"], true);
    assert!(document["issues"].to_string().contains("reported usages"));
}

#[test]
fn audit_sarif_components_keep_manifest_scope_and_replay() {
    let root = repository(&[(PATH, MANIFEST)]);
    let archive = root.path().join("analysis.json");
    let mut report = components_only();
    with_finding(&mut report);
    with_gap(
        &mut report,
        "artifact_applicability",
        "artifact_scope_unproved",
    );
    let row = &mut report["components"]["rows"][0];
    row["path"] = "init".into();
    row["target"] = "github:github/codeql-action@v3".into();
    row["version"] = Value::Null;
    row["findings"][0]["scope"] = "repository_commit".into();
    let mock = server(&serde_json::to_vec(&report).expect("fixture"));
    let live = json_output(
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
    assert_eq!(live, json_output(&offline(&archive, &["--sarif"]), 1));
    let run = &live["runs"][0];
    let results = run["results"].as_array().expect("results");
    assert_eq!(results.len(), 1);
    let result = &results[0];
    assert_eq!(
        result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
        PATH
    );
    let text = result["message"]["text"].as_str().expect("message");
    assert!(text.starts_with("Component usage service"), "{text}");
    assert!(text.lines().all(|line| line == line.trim()));
    for expected in [
        "matches advisory",
        "Verify project compatibility",
        "service",
        "github:github/codeql-action@v3",
        "init",
        "observed source commit",
        "1.2.4",
        "1.2.5",
        "Verify the deployed version.",
    ] {
        assert!(text.contains(expected), "{text}");
    }
    assert_eq!(
        run["tool"]["driver"]["rules"][0]["properties"]["security-severity"],
        "7.2"
    );
    assert!(
        run["invocations"][0]["toolExecutionNotifications"]
            .to_string()
            .contains("could not check this advisory source")
    );
}

#[test]
fn audit_sarif_component_gaps_keep_their_advisory_scope() {
    let root = repository(&[(PATH, MANIFEST)]);
    let mut report = components_only();
    with_finding(&mut report);
    with_gap(
        &mut report,
        "artifact_applicability",
        "artifact_scope_unproved",
    );
    let row = &mut report["components"]["rows"][0];
    row["incomplete_checks"][0]["advisory_id"] = "GHSA-other".into();
    let mock = server(&serde_json::to_vec(&report).expect("fixture"));
    let human = run(root.path(), Some(&mock.origin()), &[]);
    assert_eq!(human.status.code(), Some(1));
    assert!(
        stdout(&human).contains("GHSA-other — The service could not check this advisory source."),
        "{}",
        stdout(&human)
    );
    let row = &mut report["components"]["rows"][0];
    row["findings"][0]["verified_remedies"] = json!([]);
    row["findings"][0]["fixed_in_versions"] = json!([]);
    let mock = server(&serde_json::to_vec(&report).expect("fixture"));
    let sarif = json_output(&run(root.path(), Some(&mock.origin()), &["--sarif"]), 1);
    let run = &sarif["runs"][0];
    assert!(
        !run["results"]
            .to_string()
            .contains("Verify the deployed version")
    );
    let notes = run["invocations"][0]["toolExecutionNotifications"].to_string();
    assert!(
        !run["results"]
            .to_string()
            .contains("Verify project compatibility")
    );
    assert_eq!(notes.matches("GHSA-other").count(), 1);
    assert!(notes.contains("Verify the deployed version"));
}

#[test]
fn audit_sarif_repeated_component_findings_keep_each_remedy() {
    let root = repository(&[(PATH, MANIFEST)]);
    let mut report = components_only();
    with_finding(&mut report);
    let mut other = report["components"]["rows"][0]["findings"][0].clone();
    other["verified_remedies"] = json!(["1.2.6"]);
    other["severity_score"] = 9.8.into();
    report["components"]["rows"][0]["findings"]
        .as_array_mut()
        .expect("rows")
        .push(other);
    report["components"]["summary"]["findings"] = 2.into();
    let mock = server(&serde_json::to_vec(&report).expect("fixture"));
    let sarif = json_output(&run(root.path(), Some(&mock.origin()), &["--sarif"]), 1);
    let run = &sarif["runs"][0];
    assert_eq!(run["results"].as_array().expect("alerts").len(), 1);
    assert!(run["results"][0].to_string().contains("1.2.5"));
    assert!(run["results"][0].to_string().contains("1.2.6"));
    assert_eq!(
        run["tool"]["driver"]["rules"][0]["properties"]["security-severity"],
        "9.8"
    );
}

#[test]
fn component_audit_explains_action_scope_and_preserves_service_evidence() {
    let root = repository(&[(PATH, MANIFEST)]);
    let mut report = components_only();
    report["components"]["summary"]["gaps"] = 3.into();
    let row = &mut report["components"]["rows"][0];
    row["target"] = "github:github/codeql-action@v3".into();
    row["kind"] = "github_action".into();
    row["path"] = "init".into();
    row["version"] = Value::Null;
    let raw = "This audit has retained OSV Git ranges but no GitHub repository advisory read.";
    row["incomplete_checks"] = json!([
        {"check":"repository_advisories","reason":"github_advisories_unavailable","message":raw,"next_step":"Check the published advisories.","retry_at":null},
        {"check":"artifact_applicability","reason":"artifact_scope_unproved","message":"Repository Git findings describe source commits. Applicability to the selected action or workflow remains unproved.","next_step":"Compare the selected artifact path with the affected paths in the publisher's advisory.","retry_at":null},
        {"check":"repository_ancestry","reason":"invalid_events","advisory_id":"CVE-2021-32638","message":"The OSV Git range check is incomplete for this commit.","next_step":"Check the affected commits.","retry_at":null}
    ]);
    let mock = server(&serde_json::to_vec(&report).expect("report"));
    let archive = root.path().join("analysis.json");
    let output = run(
        root.path(),
        Some(&mock.origin()),
        &["--save-analysis", archive.to_str().expect("path")],
    );
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert!(stdout(&output).starts_with("Incomplete audit checks need attention"));
    for text in [
        stdout(&output),
        stdout(&offline(&archive, &["--details"])),
        stdout(&offline(&archive, &["--sarif"])),
    ] {
        for phrase in [
            "could not check this repository's GitHub advisories",
            "affect this action or workflow",
            "Compare the action or workflow path",
            "CVE-2021-32638 —",
            "whether this commit falls within",
            "Check the affected commits.",
        ] {
            assert!(text.contains(phrase), "{phrase}: {text}");
        }
        assert!(!text.contains("remains unproved") && !text.contains("invalid_events"));
        assert_eq!(text.matches("CVE-2021-32638").count(), 1);
    }
    let json = json_output(&offline(&archive, &["--json"]), 1);
    assert_eq!(
        json["components"]["rows"][0]["incomplete_checks"][0]["message"],
        raw
    );
}

#[test]
fn component_audit_does_not_claim_osv_ranges_for_an_uncovered_repository() {
    let root = repository(&[(PATH, MANIFEST)]);
    let mut report = components_only();
    report["components"]["summary"]["gaps"] = 2.into();
    let row = &mut report["components"]["rows"][0];
    row["target"] = "github:actions/setup-go".into();
    row["version"] = "6.5.0".into();
    row["incomplete_checks"] = json!([
        {"check":"repository_advisories","reason":"github_advisories_unavailable",
         "message":"This audit has retained OSV Git ranges but no GitHub repository advisory read.",
         "next_step":"Check the published advisories.","retry_at":null},
        {"check":"repository_advisories","reason":"no_retained_git_claims",
         "message":"The local OSV corpus has no Git range claims for this repository.",
         "next_step":"Check the publisher's security advisories.","retry_at":null}
    ]);
    for args in [&[][..], &["--details"], &["--sarif"]] {
        let mock = server(&serde_json::to_vec(&report).expect("report"));
        let text = stdout(&run(root.path(), Some(&mock.origin()), args));
        assert!(
            text.contains("could not check this repository's GitHub advisories"),
            "{text}"
        );
        assert!(
            text.contains("no affected commit ranges for this repository"),
            "{text}"
        );
        assert!(!text.contains("OSV supplied commit ranges"));
        assert!(!text.contains("no_retained_git_claims"));
    }
}

fn publisher_analysis(check: &str, reason: &str, id: &str) -> Value {
    let mut report = components_only();
    with_finding(&mut report);
    with_gap(&mut report, check, reason);
    let row = &mut report["components"]["rows"][0];
    row["target"] = "github:example/service@1.2.3".into();
    let finding = &mut row["findings"][0];
    finding["scope"] = "repository_release".into();
    finding["verified_remedies"] = json!([]);
    finding["fixed_in_versions"] = json!([]);
    finding["evidence"] = json!([{
        "advisory_id":"CVE-evidence","source":"osv","kind":"repository_release"
    }]);
    row["incomplete_checks"][0]["advisory_id"] = id.into();
    row["incomplete_checks"][0]["message"] =
        "No published release contains the proposed fix.".into();
    json!({
        "format":"githits-scan-analysis","schema_version":3,"writer_version":"0.8.0",
        "producer_report":report,"selected_manifests":[PATH],
        "audit_policy":{"ignore":[{"id":"GHSA-example","reason":"Reviewed for this deployment"}]}
    })
}

fn replay_components(analysis: &Value, flags: &[&str]) -> Output {
    let root = repository(&[]);
    let path = root.path().join("analysis.json");
    fs::write(&path, analysis.to_string()).expect("saved analysis");
    offline(&path, flags)
}

#[test]
fn publisher_fix_stays_visible_for_an_ignored_component_finding() {
    let analysis = publisher_analysis(
        "publisher_fix",
        "publisher_product_fix_not_published",
        "CVE-evidence",
    );
    let result = json_output(&replay_components(&analysis, &["--json"]), 0);
    assert_eq!(result["incomplete"], true);
    assert_eq!(result["actionable_incomplete"], false);
    let gap = &result["components"]["rows"][0]["incomplete_checks"][0];
    assert_eq!(gap["actionable"], false);
    assert_eq!(gap["reason"], "publisher_product_fix_not_published");
    assert_eq!(gap["advisory_id"], "CVE-evidence");
    assert_eq!(
        gap["message"],
        "No published release contains the proposed fix."
    );
    let presentation = json_output(&replay_components(&analysis, &["--presentation-json"]), 0);
    assert_eq!(presentation["audit"]["components"], result["components"]);
    for flags in [
        &[][..],
        &["--details"],
        &["--explain", "github:example/service@1.2.3"],
    ] {
        let output = replay_components(&analysis, flags);
        assert_eq!(output.status.code(), Some(0));
        let text = stdout(&output);
        assert!(text.contains("ignored: Reviewed for this deployment"));
        assert!(text.contains("CVE-evidence — No published release contains the proposed fix."));
        assert!(!text.contains("Incomplete audit checks need attention"));
        assert!(!text.contains("publisher_product_fix"));
    }
    let focused = json_output(
        &replay_components(
            &analysis,
            &["--explain", "github:example/service@1.2.3", "--json"],
        ),
        0,
    );
    assert_eq!(focused["audit_actionable_incomplete"], false);
    assert_eq!(
        &focused["audit_component_gaps"][0]["incomplete_checks"][0],
        gap
    );
    let sarif = json_output(&replay_components(&analysis, &["--sarif"]), 0);
    let run = &sarif["runs"][0];
    assert_eq!(run["results"], json!([]));
    let notes = &run["invocations"][0]["toolExecutionNotifications"];
    assert!(
        notes
            .to_string()
            .contains("No published release contains the proposed fix.")
    );
    assert!(
        notes
            .as_array()
            .expect("notes")
            .iter()
            .all(|n| n["level"] == "note")
    );
}

#[test]
fn publisher_disagreement_alone_respects_only_the_primary_ignore() {
    let mut analysis = publisher_analysis(
        "publisher_release",
        "publisher_release_disagreement",
        "CVE-evidence",
    );
    analysis["producer_report"]["components"]["rows"][0]["incomplete_checks"][0]["message"] =
        "The publisher and advisory disagree about this release.".into();
    let output = replay_components(&analysis, &[]);
    assert_eq!(output.status.code(), Some(0));
    assert!(stdout(&output).contains("The publisher and advisory disagree about this release."));
    analysis["audit_policy"]["ignore"][0]["id"] = "CVE-evidence".into();
    let result = json_output(&replay_components(&analysis, &["--json"]), 1);
    let row = &result["components"]["rows"][0];
    assert!(row["findings"][0].get("ignored").is_none());
    assert_eq!(row["incomplete_checks"][0]["actionable"], true);
}

#[test]
fn publisher_checks_require_an_exact_pair_and_unique_local_finding() {
    for (check, reason, id, actionable) in [
        (
            "publisher_fix",
            "publisher_product_fix_boundary_unproved",
            "GHSA-example",
            false,
        ),
        (
            "publisher_fix",
            "publisher_product_fix_unproved",
            "CVE-evidence",
            false,
        ),
        (
            "publisher_fix",
            "publisher_product_fix_future",
            "GHSA-example",
            true,
        ),
        (
            "publisher_release",
            "publisher_product_fix_unproved",
            "GHSA-example",
            true,
        ),
        (
            "repository_ancestry",
            "invalid_events",
            "GHSA-example",
            true,
        ),
        (
            "publisher_fix",
            "publisher_product_fix_unproved",
            "CVE-2026-1234",
            true,
        ),
        (
            "publisher_fix",
            "publisher_product_fix_unproved",
            "missing",
            true,
        ),
    ] {
        let analysis = publisher_analysis(check, reason, id);
        let result = json_output(
            &replay_components(&analysis, &["--json"]),
            i32::from(actionable),
        );
        assert_eq!(result["actionable_incomplete"], actionable);
    }
    let mut analysis = publisher_analysis(
        "publisher_fix",
        "publisher_product_fix_unproved",
        "CVE-evidence",
    );
    let components = &mut analysis["producer_report"]["components"];
    let mut other = components["rows"][0].clone();
    other["id"] = "other".into();
    other["incomplete_checks"] = json!([]);
    components["rows"].as_array_mut().expect("rows").push(other);
    components["summary"]["observations"] = 2.into();
    components["rows"][0]["findings"] = json!([]);
    let result = json_output(&replay_components(&analysis, &["--json"]), 1);
    assert_eq!(result["actionable_incomplete"], true);
}

#[test]
fn publisher_checks_without_a_unique_link_remain_actionable() {
    let mut analysis = publisher_analysis(
        "publisher_fix",
        "publisher_product_fix_unproved",
        "CVE-evidence",
    );
    let mut unlinked = analysis.clone();
    unlinked["producer_report"]["components"]["rows"][0]["incomplete_checks"][0]
        .as_object_mut()
        .expect("gap")
        .remove("advisory_id");
    let components = &mut analysis["producer_report"]["components"];
    components["summary"]["findings"] = 2.into();
    let findings = components["rows"][0]["findings"]
        .as_array_mut()
        .expect("findings");
    let mut other = findings[0].clone();
    other["advisory_id"] = "GHSA-other".into();
    findings.push(other);
    analysis["audit_policy"]["ignore"]
        .as_array_mut()
        .expect("ignores")
        .push(json!({"id":"GHSA-other","reason":"Reviewed separately"}));
    for case in [unlinked, analysis] {
        let result = json_output(&replay_components(&case, &["--json"]), 1);
        assert_eq!(
            result["components"]["rows"][0]["incomplete_checks"][0]["actionable"],
            true
        );
    }
}

#[test]
fn publisher_ignore_does_not_clear_an_independent_failure_on_the_same_usage() {
    let mut analysis = publisher_analysis(
        "publisher_fix",
        "publisher_product_fix_unproved",
        "GHSA-example",
    );
    let components = &mut analysis["producer_report"]["components"];
    components["summary"]["gaps"] = 2.into();
    components["rows"][0]["incomplete_checks"]
        .as_array_mut()
        .expect("checks")
        .push(json!({
            "check":"repository_ancestry","reason":"invalid_events","advisory_id":"GHSA-example",
            "message":"The affected commits could not be checked.","next_step":"","retry_at":null
        }));
    let result = json_output(&replay_components(&analysis, &["--json"]), 1);
    let gaps = &result["components"]["rows"][0]["incomplete_checks"];
    assert_eq!(gaps[0]["actionable"], false);
    assert_eq!(gaps[1]["actionable"], true);
    assert_eq!(result["actionable_incomplete"], true);
}

#[test]
fn publisher_inventory_replay_uses_the_stored_ignore_for_sarif_severity() {
    let mut analysis = publisher_analysis(
        "publisher_fix",
        "publisher_product_fix_not_published",
        "CVE-evidence",
    );
    analysis["selected_manifests"] = json!([]);
    analysis["skipped_components"] = json!([]);
    for (code, level) in [(0, "note"), (1, "warning")] {
        let sarif = json_output(&replay_components(&analysis, &["--sarif"]), code);
        let notes = &sarif["runs"][0]["invocations"][0]["toolExecutionNotifications"];
        let usage = notes
            .as_array()
            .expect("notifications")
            .iter()
            .find(|note| {
                note["message"]["text"]
                    .as_str()
                    .expect("notification text")
                    .contains("No published release contains the proposed fix.")
            })
            .expect("publisher diagnostic");
        assert_eq!(usage["level"], level);
        analysis["audit_policy"]["ignore"] = json!([]);
    }
}

#[test]
fn audit_sarif_action_uses_exact_local_declaration() {
    let source = "schema_version: 1\ncomponents:\n  - id: other\n    target: 'github:org/action@v2'\n    kind: github_action\n    path: init\n  - id: service\n    target: 'github:org/action@v2'\n    kind: github_action\n    path: init\n";
    let r = repository(&[(PATH, source)]);
    let archive = r.path().join("analysis.json");
    let mut report = components_only();
    with_finding(&mut report);
    let row = &mut report["components"]["rows"][0];
    row["target"] = "github:org/action@v2".into();
    row["version"] = Value::Null;
    row["kind"] = "github_action".into();
    row["path"] = "init".into();
    row["findings"][0]["scope"] = "repository_commit".into();
    let mut other = row.clone();
    other["id"] = "other".into();
    other["findings"] = json!([]);
    report["components"]["rows"]
        .as_array_mut()
        .expect("rows")
        .push(other);
    report["components"]["summary"]["observations"] = 2.into();
    let mock = server(&serde_json::to_vec(&report).expect("fixture"));
    let doc = json_output(
        &run(
            r.path(),
            Some(&mock.origin()),
            &[
                "--sarif",
                "--save-analysis",
                archive.to_str().expect("path"),
            ],
        ),
        1,
    );
    fs::write(r.path().join(PATH), MANIFEST).expect("replace component manifest");
    assert_eq!(doc, json_output(&offline(&archive, &["--sarif"]), 1));
    let physical = &doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"];
    assert_eq!(physical["artifactLocation"]["uri"], PATH);
    assert_eq!(
        physical["region"],
        json!({"startLine":8,"startColumn":14,"endLine":8,"endColumn":34})
    );
}

#[test]
fn audit_triage_component_does_not_offer_affected_release() {
    let root = repository(&[(PATH, MANIFEST)]);
    let mut report = components_only();
    with_finding(&mut report);
    let f = &mut report["components"]["rows"][0]["findings"][0];
    f["fixed_in_versions"] = json!(["1.2.3"]);
    f["verified_remedies"] = json!([]);
    for flags in [&[][..], &["--sarif"][..]] {
        let mock = server(&serde_json::to_vec(&report).expect("fixture"));
        let output = run(root.path(), Some(&mock.origin()), flags);
        assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
        let text = stdout(&output);
        assert!(
            text.contains("also lists the affected version 1.2.3 as a fix"),
            "{text}"
        );
        assert!(
            !text.contains("Publisher-reported fixes: 1.2.3")
                && !text.contains("Verify project compatibility")
        );
    }
}

#[test]
fn component_preview_separates_findings_from_incomplete_checks_without_losing_evidence() {
    let mut report = components_only();
    with_finding(&mut report);
    let components = &mut report["components"];
    let row = &mut components["rows"][0];
    row["target"] = "github:example/service".into();
    let mut checks: Vec<_> = (0..5).map(|i| json!({
        "check":"repository_ancestry","reason":"diverged_git_fix_boundary",
        "message":format!("Could not verify branch {i}."), "next_step":"Check the release notes.",
        "advisory_id":format!("GHSA-branch-{i}"), "retry_at":null
    })).collect();
    checks.push(json!({"check":"repository_release","reason":"invalid_range",
        "message":"The advisory does not give a usable version range.", "advisory_id":"GHSA-example",
        "next_step":"Review affected versions.", "retry_at":null}));
    checks.push(json!({"check":"repository_release","reason":"future_check",
        "message":"The publisher withdrew the release notes.", "next_step":"Check the archive.", "retry_at":null}));
    row["incomplete_checks"] = checks.into();
    components["summary"]["gaps"] = 7.into();

    for flags in [vec![], vec!["--details"]] {
        let output = replay_components(&report, &flags);
        assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
        let text = stdout(&output);
        let (findings, checks) = text
            .split_once("Incomplete checks")
            .expect("separate section");
        assert!(findings.contains("GHSA-example (CVSS 7.2)"), "{text}");
        assert!(
            checks.contains("The publisher withdrew the release notes.")
                && checks.contains("Check the archive."),
            "{text}"
        );
        assert!(!checks.contains("diverged_git_fix_boundary") && !checks.contains("future_check"));
        if flags.is_empty() {
            assert_eq!(checks.matches("commit history").count(), 1, "{text}");
            assert!(
                checks.contains("affected versions") && checks.contains("--details"),
                "{text}"
            );
            assert!(!checks.contains("GHSA-branch-"), "{text}");
        } else {
            assert_eq!(checks.matches("Could not verify branch").count(), 5);
            assert!(
                checks
                    .contains("GHSA-example — The advisory does not give a usable version range.")
            );
        }
    }
}

#[test]
fn component_preview_groups_only_above_five_and_preserves_retry_times_and_fix_ids() {
    let mut report = components_only();
    with_gap(
        &mut report,
        "repository_release",
        "go_module_tags_not_checked",
    );
    let gap = report["components"]["rows"][0]["incomplete_checks"][0].clone();
    for count in [5, 6] {
        let mut gaps = vec![gap.clone(); count];
        gaps[0]["retry_at"] = "2026-10-10T12:00:00Z".into();
        gaps[0]["message"] = "Waiting for a tag lookup.".into();
        gaps[1]["check"] = "publisher_fix".into();
        gaps[1]["reason"] = "publisher_product_fix_boundary_unproved".into();
        gaps[1]["advisory_id"] = "GHSA-patch".into();
        report["components"]["rows"][0]["incomplete_checks"] = gaps.into();
        report["components"]["summary"]["gaps"] = count.into();
        let output = replay_components(&report, &[]);
        let text = stdout(&output);
        assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
        assert!(
            text.contains("Waiting for a tag lookup.") && text.contains("2026-10-10T12:00:00Z")
        );
        assert_eq!(text.contains("Use --details"), count > 5, "{text}");
        assert_eq!(
            text.contains("Go module checks are incomplete"),
            count > 5,
            "{text}"
        );
        assert_eq!(
            text.contains("could not verify a fixed version for GHSA-patch"),
            count > 5,
            "{text}"
        );
        assert!(text.contains("GHSA-patch") && !text.contains("another found a match"));
    }
}
