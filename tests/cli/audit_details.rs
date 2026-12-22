//! Compact maintenance visibility in the real audit binary.
use super::*;
use crate::support::audit::{clean, findings};
use serde_json::{Value, json};

#[test]
fn audit_explains_advisory_source_coverage_gaps() {
    let mut report = clean();
    report["coverage"]["vulnerabilities"]["checked_count"] = 0.into();
    report["coverage"]["vulnerabilities"]["unknown_count"] = 2.into();
    report["summary"]["incomplete_checks"] = 2.into();
    report["unknowns"]["vulnerabilities"] = json!([
        {"coordinate":{"registry":"npm","name":"demo","version":"1.0.0"},
         "paths":["package-lock.json"],"check":"vulnerabilities","status":"non_affecting",
         "reasons":["source_not_assessed", "source_unavailable"],"advisory_ids":[]},
        {"coordinate":{"registry":"vcpkg","name":"fmt","version":"12.2.1"},
         "paths":["vcpkg.json"],"check":"vulnerabilities","status":"unknown",
         "reasons":["unsupported_native_corpus", "source_incomplete"],"advisory_ids":[]}
    ]);
    let api = server(&serde_json::to_vec(&report).expect("report"));
    let output = run(
        repo().path(),
        Some(&api.origin()),
        &["--details", "--no-color"],
    );
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    let text = prose(&stdout(&output));
    assert!(
        text.contains("Vulnerability coverage: a source needed for this check was unavailable")
            && text.contains("a source provided incomplete information for this check")
            && text
                .contains("the service did not assess the release's source for related advisories"),
        "{text}"
    );
    assert!(
        text.contains("the service completed 0 of 2 package checks"),
        "{text}"
    );
    assert!(
        text.contains("the service has no package-version advisory data for this registry"),
        "{text}"
    );
    assert!(
        !text.contains("source_not_assessed")
            && !text.contains("source_unavailable")
            && !text.contains("source_incomplete")
            && !text.contains("vulnerabilities unknown")
            && !text.contains("non_affecting")
            && !text.contains("unsupported_native_corpus"),
        "{text}"
    );

    let api = server(&serde_json::to_vec(&report).expect("report"));
    let compact = run(repo().path(), Some(&api.origin()), &["--no-color"]);
    assert_eq!(compact.status.code(), Some(1));
    let text = prose(&stdout(&compact));
    assert!(
        text.contains("npm:demo@1.0.0") && text.contains("vcpkg:fmt@12.2.1"),
        "{text}"
    );
    assert!(!text.contains("0 of 2 package checks"), "{text}");

    let mut partial = report.clone();
    partial["unknowns"]["vulnerabilities"]
        .as_array_mut()
        .expect("gaps")
        .pop();
    let api = server(&serde_json::to_vec(&partial).expect("report"));
    let compact = run(repo().path(), Some(&api.origin()), &["--no-color"]);
    assert!(stdout(&compact).contains("0 of 2 package checks"));

    let api = server(&serde_json::to_vec(&report).expect("report"));
    let output = run(repo().path(), Some(&api.origin()), &["--json"]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    let document: serde_json::Value = serde_json::from_slice(&output.stdout).expect("audit JSON");
    assert!(
        document["issues"]
            .as_array()
            .expect("issues")
            .iter()
            .any(|issue| { issue["status"] == "non_affecting" && issue["actionable"] == true })
    );
}

fn open_advisory_unknowns() -> Value {
    let gap = |check, reason| {
        json!({"check":check,"reason":reason,"message":"An advisory check was incomplete.",
            "next_step":"","retry_at":null})
    };
    let row = |name, ids: Value, gaps: Value| {
        json!({"coordinate":{"registry":"npm","name":name,"version":"1.0.0"},
            "paths":["package-lock.json"],"check":"vulnerabilities","status":"unknown",
            "reasons":["source_not_assessed"],"advisory_ids":ids,"coverage_gaps":gaps})
    };
    let mut individual = gap("release_source", "source_not_assessed");
    individual["advisory_id"] = "GHSA-source".into();
    let mut overlap = individual.clone();
    overlap["advisory_id"] = "GHSA-overlap".into();
    let mut capped = gap("artifact_applicability", "artifact_scope_unproved");
    capped["advisory_count"] = 34.into();
    capped["sample_advisory_ids"] = json!(["GHSA-sample", "GHSA-overlap", "GHSA-sample"]);
    let mut uncapped = gap("artifact_applicability", "artifact_scope_unproved");
    uncapped["advisory_count"] = 1.into();
    uncapped["sample_advisory_ids"] = json!(["GHSA-complete"]);
    let demo = row(
        "demo",
        json!(["GHSA-overlap", "GHSA-legacy"]),
        json!([individual, capped, uncapped, overlap]),
    );
    let mut peer = demo.clone();
    peer["coordinate"]["name"] = "peer".into();
    let mut fully_named = demo.clone();
    fully_named["coordinate"]["name"] = "fully-named".into();
    fully_named["coverage_gaps"][1]["advisory_count"] = 2.into();
    let mut fully_named_peer = fully_named.clone();
    fully_named_peer["coordinate"]["name"] = "fully-named-peer".into();
    fully_named_peer["coverage_gaps"][1]["advisory_count"] = 1.into();
    let mut unnamed = gap("release_source", "source_not_assessed");
    unnamed["message"] =
        "There is no structured ID here, even with GHSA-prose in the message.".into();
    let mut no_ids = row("no-ids", json!([]), json!([unnamed]));
    no_ids["coverage_gaps"][0]["future_field"] = json!({"advisory_id":"GHSA-future"});
    no_ids["coverage_gaps"][0]["diverged_fix_boundary"] = Value::Null;
    json!([demo, peer, fully_named, fully_named_peer, no_ids])
}

fn audit_json(output: &Output) -> Value {
    assert_eq!(output.status.code(), Some(1), "{}", stderr(output));
    serde_json::from_slice(&output.stdout).expect("audit JSON")
}

fn assert_legacy_issue_presentation(archive: &Path, mut saved: Value) {
    let legacy = archive.with_file_name("before-structured-gaps.json");
    for unknown in saved["producer_report"]["unknowns"]["vulnerabilities"]
        .as_array_mut()
        .expect("vulnerability unknowns")
    {
        unknown
            .as_object_mut()
            .expect("unknown row")
            .remove("coverage_gaps");
    }
    fs::write(&legacy, saved.to_string()).expect("legacy analysis");
    let without_note = |text: &str| {
        assert_eq!(text.matches("An advisory check was incomplete.").count(), 1);
        text.lines()
            .filter(|line| line.trim() != "An advisory check was incomplete.")
            .collect::<Vec<_>>()
            .join("\n")
    };
    for flags in [&["--no-color"][..], &["--details", "--no-color"][..]] {
        let output = offline(archive, flags);
        assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
        let reference = offline(&legacy, flags);
        assert_eq!(reference.status.code(), Some(1), "{}", stderr(&reference));
        let human = stdout(&output);
        assert_eq!(without_note(&human), stdout(&reference).trim_end());
        assert_eq!(human.matches("Vulnerability coverage: the service did not assess the release's source for related advisories").count(), 2);
        assert!(prose(&human).contains("advisories: GHSA-legacy, GHSA-overlap"));
    }
    let explain = |path: &Path| {
        let output = offline(path, &["--explain", "npm:demo@1.0.0", "--no-color"]);
        assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
        stdout(&output)
    };
    assert_eq!(without_note(&explain(archive)), explain(&legacy).trim_end());
    let notices = |path: &Path| {
        audit_json(&offline(path, &["--sarif"]))["runs"][0]["invocations"][0]
            ["toolExecutionNotifications"]
            .clone()
    };
    assert_eq!(notices(archive), notices(&legacy));
}

#[test]
fn audit_open_advisories_survive_live_save_and_replay() {
    let mut report = clean();
    report["summary"]["dependencies"] = 5.into();
    report["summary"]["incomplete_checks"] = 5.into();
    report["summary"]["vulnerabilities"] = 1.into();
    report["findings"]["vulnerabilities"] = findings()["findings"]["vulnerabilities"].clone();
    report["coverage"]["vulnerabilities"]["candidates_count"] = 5.into();
    report["coverage"]["vulnerabilities"]["checked_count"] = 0.into();
    report["coverage"]["vulnerabilities"]["unknown_count"] = 5.into();
    report["coverage"]["outdated"]["candidates_count"] = 5.into();
    report["coverage"]["outdated"]["checked_count"] = 5.into();
    for facet in report["lifecycle"]["coverage"]
        .as_object_mut()
        .expect("lifecycle facets")
        .values_mut()
    {
        *facet = crate::support::audit::facet(5, 5, 0, 0, 0, "npm");
    }
    report["unknowns"]["vulnerabilities"] = open_advisory_unknowns();
    let root = repo();
    let archive = root.path().join("analysis.json");
    let mock = server(report.to_string().as_bytes());
    let live = audit_json(&run(
        root.path(),
        Some(&mock.origin()),
        &["--json", "--save-analysis", archive.to_str().expect("path")],
    ));
    assert_eq!(mock.requests().len(), 3);
    assert_eq!(live["schema_version"], 3);
    assert_eq!(live["actionable_incomplete"], true);
    assert_eq!(live["incomplete"], true);
    assert_eq!(live["vulnerabilities"][0]["advisory"], "GHSA-demo");
    let issues = live["issues"].as_array().expect("issues");
    let counts: Vec<_> = issues
        .iter()
        .filter_map(|issue| issue.get("unnamed_advisory_count"))
        .collect();
    assert_eq!(counts, [&json!(32), &json!(32)]);
    let packages = |names: Value| {
        issues
            .iter()
            .find(|issue| issue["check"] == "vulnerabilities" && issue["packages"] == names)
            .expect("vulnerability issue")
    };
    let advisories = json!([
        "GHSA-complete",
        "GHSA-legacy",
        "GHSA-overlap",
        "GHSA-sample",
        "GHSA-source"
    ]);
    for package in ["npm:demo@1.0.0", "npm:peer@1.0.0"] {
        assert_eq!(
            packages(json!([package])),
            &json!({
                "actionable":true,"check":"vulnerabilities","status":"unknown",
                "reason":"the service did not assess the release's source for related advisories",
                "packages":[package],"files":["package-lock.json"],"advisories":advisories,
                "unnamed_advisory_count":32,"registries":["npm"]
            })
        );
    }
    let fully_named = packages(json!([
        "npm:fully-named-peer@1.0.0",
        "npm:fully-named@1.0.0"
    ]));
    assert_eq!(fully_named["advisories"], advisories);
    assert!(fully_named.get("unnamed_advisory_count").is_none());
    let no_ids = packages(json!(["npm:no-ids@1.0.0"]));
    assert!(no_ids.get("advisories").is_none());
    assert!(no_ids.get("unnamed_advisory_count").is_none());

    let saved: Value = serde_json::from_slice(&fs::read(&archive).expect("archive")).expect("JSON");
    assert_eq!(saved["schema_version"], 2);
    let checks = &saved["producer_report"]["unknowns"]["vulnerabilities"][0]["coverage_gaps"];
    assert_eq!(
        *checks,
        report["unknowns"]["vulnerabilities"][0]["coverage_gaps"]
    );
    let unnamed_check =
        &saved["producer_report"]["unknowns"]["vulnerabilities"][4]["coverage_gaps"][0];
    assert!(unnamed_check.get("future_field").is_none());
    assert!(unnamed_check.get("diverged_fix_boundary").is_none());
    let mut replay = audit_json(&offline(&archive, &["--json"]));
    assert_eq!(replay["analysis"]["producer_schema_version"], 6);
    replay.as_object_mut().expect("report").remove("analysis");
    assert_eq!(replay, live);

    let presentation = audit_json(&offline(&archive, &["--presentation-json"]));
    assert_eq!(presentation["audit"]["issues"], live["issues"]);
    let explanation = audit_json(&offline(
        &archive,
        &["--explain", "npm:demo@1.0.0", "--json"],
    ));
    assert_eq!(explanation["audit_issues"], live["issues"]);
    assert_legacy_issue_presentation(&archive, saved);
}

#[test]
fn audit_open_advisories_accept_raw_and_legacy_producer_versions() {
    let root = repo();
    let path = root.path().join("report.json");
    let mut native = clean();
    native["unknowns"]["vulnerabilities"] = json!([open_advisory_unknowns()[0]]);
    let mut current = combined(native.clone());
    fs::write(&path, current.to_string()).expect("v6 result");
    let expected = audit_json(&offline(&path, &["--json"]))["issues"].clone();
    current["schema_version"] = 5.into();
    current["lifecycle"]
        .as_object_mut()
        .expect("lifecycle")
        .remove("upstream_support");
    fs::write(&path, current.to_string()).expect("v5 result");
    assert_eq!(audit_json(&offline(&path, &["--json"]))["issues"], expected);
    let mut compact: Value =
        serde_json::from_slice(include_bytes!("../fixtures/audit/go-remediation-v4.json"))
            .expect("v4 fixture");
    compact["unknowns"]["vulnerabilities"] = native["unknowns"]["vulnerabilities"].clone();
    fs::write(&path, compact.to_string()).expect("v4 result");
    let report = audit_json(&offline(&path, &["--json"]));
    assert_eq!(report["analysis"]["producer_schema_version"], 4);
    let named_issue = |issues: &Value| {
        issues
            .as_array()
            .expect("issues")
            .iter()
            .find(|issue| issue.get("advisories").is_some())
            .expect("named issue")
            .clone()
    };
    assert_eq!(named_issue(&expected)["unnamed_advisory_count"], 32);
    assert_eq!(
        named_issue(&expected)["advisories"],
        json!([
            "GHSA-complete",
            "GHSA-legacy",
            "GHSA-overlap",
            "GHSA-sample",
            "GHSA-source"
        ])
    );
    assert_eq!(named_issue(&report["issues"]), named_issue(&expected));

    native["unknowns"]["vulnerabilities"][0]
        .as_object_mut()
        .expect("unknown row")
        .remove("coverage_gaps");
    write_legacy_analysis(&path, &native);
    let legacy = audit_json(&offline(&path, &["--json"]));
    assert_eq!(legacy["analysis"]["producer_schema_version"], 3);
    let issue = named_issue(&legacy["issues"]);
    assert_eq!(issue["advisories"], json!(["GHSA-legacy", "GHSA-overlap"]));
    assert!(issue.get("unnamed_advisory_count").is_none());
}

#[test]
fn audit_details_expands_maintenance_without_hiding_security_or_gaps() {
    let report = findings();

    let compact_root = repo();
    let compact_server = server(&serde_json::to_vec(&report).expect("report"));
    let compact = run(
        compact_root.path(),
        Some(&compact_server.origin()),
        &["--quiet", "--no-color"],
    );
    assert_eq!(compact.status.code(), Some(1), "{}", stderr(&compact));
    assert!(stderr(&compact).is_empty(), "{:?}", stderr(&compact));
    assert_eq!(compact_server.requests().len(), 3);
    let compact_text = stdout(&compact);
    for text in [
        "GHSA-demo",
        "Incomplete checks",
        "Coverage notes",
        "external-path",
        "1 package warning, 1 outdated version, 1 duplicate package",
        "--details",
    ] {
        assert!(compact_text.contains(text), "{text}: {compact_text}");
    }
    for heading in ["Outdated versions", "Duplicate versions"] {
        assert!(!compact_text.contains(heading), "{heading}: {compact_text}");
    }

    let detailed_root = repo();
    let detailed_server = server(&serde_json::to_vec(&report).expect("report"));
    let detailed = run(
        detailed_root.path(),
        Some(&detailed_server.origin()),
        &["--quiet", "--no-color", "--details"],
    );
    assert_eq!(detailed.status.code(), Some(1), "{}", stderr(&detailed));
    assert!(stderr(&detailed).is_empty(), "{:?}", stderr(&detailed));
    assert_eq!(detailed_server.requests().len(), 3);
    let detailed_text = stdout(&detailed);
    for text in [
        "Package warnings",
        "Outdated versions",
        "Duplicate versions",
        "use the maintained package",
        "tool@3.0.0",
        "web/package-lock.json",
    ] {
        assert!(detailed_text.contains(text), "{text}: {detailed_text}");
    }
    assert!(!detailed_text.contains("--details"), "{detailed_text}");
}
