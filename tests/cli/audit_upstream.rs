//! Version boundaries for the same selected releases, with and without support evidence.
use super::*;
use crate::support::audit::{combined_decisions, pypi_not_applicable};
use serde_json::{Value, json};

fn package_case() -> (Value, Value) {
    let lines = serde_json::from_slice(include_bytes!("../fixtures/audit/upstream-support.json"))
        .expect("package support lines");
    (combined_decisions(), lines)
}

fn component_case() -> (Value, Value) {
    let mut case: Value =
        serde_json::from_slice(include_bytes!("../fixtures/audit/upstream-components.json"))
            .expect("component support lines");
    let mut report = combined(clean());
    report["components"] = case["components"].take();
    (report, case["upstream_support"].take())
}

fn failed_schedule_case() -> (Value, Value) {
    let lines = serde_json::from_slice(include_bytes!("../fixtures/audit/upstream-failed.json"))
        .expect("dedicated schedule lookup failure");
    (combined(pypi_not_applicable()), lines)
}

fn upstream_report((mut report, lines): (Value, Value), gap: Option<&str>) -> Value {
    report["lifecycle"]["upstream_support"] = lines;
    if let Some(reason) = gap {
        report["lifecycle"]["upstream_support_gap"] = json!({
            "source": "https://endoflife.date/api/v1/products/full",
            "reason": reason
        });
    }
    acknowledge_default_release_age(&mut report);
    report
}

#[test]
fn audit_upstream_legacy_replay_keeps_native_evidence_and_exit_policy() {
    let root = repo();
    let path = root.path().join("analysis.json");
    for ((mut report, _), format, code) in [(package_case(), 2, 1), (component_case(), 3, 0)] {
        report["schema_version"] = 5.into();
        report["lifecycle"]
            .as_object_mut()
            .expect("lifecycle")
            .remove("upstream_support");
        let archive = json!({
            "format":"githits-scan-analysis", "schema_version":format, "writer_version":"0.8.0",
            "producer_report":report, "selected_manifests":[]
        });
        fs::write(&path, archive.to_string()).expect("archive");
        let facts = offline(&path, &["--json"]);
        assert_eq!(facts.status.code(), Some(code), "{}", stderr(&facts));
        let facts: Value = serde_json::from_slice(&facts.stdout).expect("audit JSON");
        assert_eq!(facts["analysis"]["producer_schema_version"], 5);
        assert_eq!(facts["lifecycle"], report["lifecycle"]);
        let sarif = offline(&path, &["--sarif"]);
        assert_eq!(sarif.status.code(), Some(code), "{}", stderr(&sarif));
        let doc: Value = serde_json::from_slice(&sarif.stdout).expect("SARIF");
        let results = doc["runs"][0]["results"].as_array().expect("alerts");
        assert_eq!(results.len(), usize::from(format == 2));
    }
}

#[test]
fn audit_upstream_unrequested_version_writes_no_analysis() {
    let mut report = upstream_report(package_case(), None);
    report["schema_version"] = 7.into();
    let root = repo();
    let path = root.path().join("analysis.json");
    let mock = raw_server(report.to_string().as_bytes());
    let output = run(
        root.path(),
        Some(&mock.origin()),
        &["--save-analysis", path.to_str().expect("path")],
    );
    assert_eq!(output.status.code(), Some(3), "{}", stderr(&output));
    let message = prose(&stderr(&output));
    for expected in [
        "schema version 7",
        "newer Scan release",
        "was not saved",
        "req-audit-result",
    ] {
        assert!(message.contains(expected), "{message}");
    }
    assert_eq!(output.stdout, [] as [u8; 0]);
    assert!(!path.exists());
    let requests = mock.requests();
    assert_eq!(requests.len(), 3);
    assert!(crate::support::head(&requests[0]).contains("report_version=6&"));
}

fn replay(report: &Value, flags: &[&str], code: i32) -> String {
    let root = repo();
    let path = root.path().join("report.json");
    fs::write(&path, report.to_string()).expect("report");
    let result = offline(&path, flags);
    assert_eq!(result.status.code(), Some(code), "{}", stderr(&result));
    stdout(&result)
}

#[test]
fn audit_upstream_details_hint_keeps_source_evidence_discoverable() {
    let (_, lines) = package_case();
    let mut report = clean();
    for facet in report["lifecycle"]["coverage"]
        .as_object_mut()
        .expect("lifecycle facets")
        .values_mut()
    {
        *facet = crate::support::audit::facet(2, 2, 0, 0, 0, "npm");
    }
    let report = upstream_report((combined(report), lines), None);
    let compact = replay(&report, &[], 0);
    let details = replay(&report, &["--details"], 0);
    assert!(compact.contains("Use --details"), "{compact}");
    assert!(!compact.contains("observed 2026"), "{compact}");
    assert!(details.contains("observed 2026"), "{details}");
}

#[test]
fn audit_upstream_target_and_selected_support_survive_saved_analysis() {
    let report = upstream_report(package_case(), None);
    let root = repo();
    let path = root.path().join("save.json");
    let mock = raw_server(report.to_string().as_bytes());
    let live = run(
        root.path(),
        Some(&mock.origin()),
        &["--save-analysis", path.to_str().expect("path")],
    );
    assert_eq!(live.status.code(), Some(1), "{}", stderr(&live));
    assert_eq!(mock.requests().len(), 3);
    for text in [
        stdout(&live),
        replay(&report, &["--details"], 1),
        stdout(&offline(&path, &[])),
    ] {
        let text = prose(&text);
        for expected in [
            "1.1.1",
            "unsupported since 2026-09-01",
            "2.0.0",
            "deprecated",
            "Upstream security support",
        ] {
            assert!(text.contains(expected), "{expected}: {text}");
        }
        assert!(!text.contains("end_of_life") && !text.contains("security fixes until"));
    }
    let stored: Value = serde_json::from_slice(&fs::read(&path).expect("save")).expect("JSON");
    assert_eq!(stored["schema_version"], 2);
    assert_eq!(stored["producer_report"]["lifecycle"], report["lifecycle"]);
    let facts: Value =
        serde_json::from_str(&replay(&report, &["--presentation-json"], 1)).expect("facts");
    assert_eq!(facts["audit"]["lifecycle"], report["lifecycle"]);
    let sarif: Value = serde_json::from_str(&replay(&report, &["--sarif"], 1)).expect("SARIF");
    assert!(
        sarif["runs"][0]["results"][0]["message"]["text"]
            .as_str()
            .expect("alert")
            .contains("unsupported since 2026-09-01")
    );
    let explanation = replay(&report, &["--explain", "npm:demo@1.0.0"], 1);
    assert!(
        prose(&explanation).contains("unsupported since 2026-09-01"),
        "{explanation}"
    );
}

#[test]
fn audit_upstream_without_advisories_groups_usage_and_keeps_gaps_informational() {
    let report = upstream_report(component_case(), None);
    let text = prose(&replay(&report, &[], 0));
    assert_eq!(text.matches("pypi:demo 1 —").count(), 1, "{text}");
    assert!(text.contains("out-of-date schedule"), "{text}");
    assert!(text.contains("client (npm:runtime@1.0.0)"), "{text}");
    assert!(text.contains("web (pypi:Demo@1.0.0)"), "{text}");
    assert_eq!(
        text.matches("security fixes ended 2026-09-01").count(),
        1,
        "{text}"
    );
    for expected in [
        "1.0.0",
        "1.1.1",
        "2026-09-01",
        "out of date",
        "disagree",
        "no security end date",
    ] {
        assert!(text.contains(expected), "{expected}: {text}");
    }
    let details = prose(&replay(&report, &["--details"], 0));
    assert!(
        details.contains("reports an end date of 2027-09-01"),
        "{details}"
    );
    for absent in [
        "observed 2026",
        "client (npm:runtime@1.0.0) —",
        "security_date_unknown",
        "line_absent",
        "component_ids",
        "unknown",
    ] {
        assert!(!text.contains(absent), "{text}");
    }
    let run: Value = serde_json::from_str(&replay(&report, &["--sarif"], 0)).expect("SARIF");
    assert_eq!(run["runs"][0]["results"], json!([]));
    let notes = run["runs"][0]["invocations"][0]["toolExecutionNotifications"].to_string();
    assert_eq!(notes.matches("pypi:demo 1 —").count(), 1, "{notes}");
}

#[test]
fn audit_upstream_catalogue_gap_is_reported_once_and_retained() {
    for (case, reason, expected) in [
        (
            failed_schedule_case(),
            "lookup_failed",
            "could not read the support catalogue",
        ),
        (
            (combined(clean()), json!([])),
            "lookup_failed",
            "could not read the support catalogue",
        ),
        (
            (combined(clean()), json!([])),
            "schedule_unavailable",
            "first catalogue refresh",
        ),
    ] {
        let report = upstream_report(case, Some(reason));
        let text = prose(&replay(&report, &[], 0));
        assert_eq!(text.matches(expected).count(), 1, "{text}");
        assert!(!text.contains(reason));
        let facts: Value = serde_json::from_str(&replay(&report, &["--json"], 0)).expect("JSON");
        assert_eq!(facts["lifecycle"], report["lifecycle"]);
        assert_eq!(facts["summary"]["vulnerabilities"], 0);
    }
}

#[test]
fn audit_upstream_rejects_malformed_evidence_and_mixed_identity() {
    let report = upstream_report(package_case(), None);
    for gap in [Value::Null, json!({})] {
        let mut bad = report.clone();
        bad["lifecycle"]["upstream_support_gap"] = gap;
        assert_eq!(replay(&bad, &[], 2), "");
    }
    for (field, value) in [
        ("repository_url", Value::Null),
        ("repository_url", json!("https://example.org/demo")),
        ("selected", Value::Null),
        ("status_evidence", json!([])),
        ("ends_on", json!(false)),
    ] {
        let mut bad = report.clone();
        bad["lifecycle"]["upstream_support"][0][field] = value;
        assert_eq!(replay(&bad, &[], 2), "");
    }
    let mut bad = report;
    bad["lifecycle"]
        .as_object_mut()
        .expect("map")
        .remove("upstream_support");
    assert_eq!(replay(&bad, &[], 2), "");
}

#[test]
fn audit_upstream_undated_claims_keep_source_and_do_not_invent_dates() {
    let mut report = upstream_report(failed_schedule_case(), None);
    for (status, claim, stale, expected) in [
        (
            "end_of_life",
            "end_of_life",
            false,
            "security fixes have ended",
        ),
        ("end_of_life", "end_of_life", true, "schedule out of date"),
        (
            "unknown",
            "supported",
            true,
            "current security support is unconfirmed",
        ),
    ] {
        let line = &mut report["lifecycle"]["upstream_support"][0];
        line["status"] = status.into();
        line["stale"] = stale.into();
        line["gaps"][0]["reason"] = "security_date_unknown".into();
        line["status_evidence"] = json!([{"status":claim,"source":"https://example.org/releases","authority":"publisher","method":"manual","observed_at":"2026-09-15T00:00:00Z","revision":null}]);
        let text = prose(&replay(&report, &[], 0));
        assert!(
            text.contains(expected)
                && !text.contains("https://example.org/releases")
                && !text.contains("no security end date"),
            "{text}"
        );
        let details = prose(&replay(&report, &["--details"], 0));
        assert!(
            details.contains("https://example.org/releases") && details.contains("observed 2026"),
            "{details}"
        );
        assert!(
            !text.contains("ended 2026")
                && !text.contains("until 2026")
                && !text.contains("security_date_unknown"),
            "{text}"
        );
        let facts: Value = serde_json::from_str(&replay(&report, &["--json"], 0)).expect("facts");
        assert_eq!(facts["lifecycle"], report["lifecycle"]);
    }
}

#[test]
fn audit_upstream_matches_only_exact_subject_target_and_advice_paths() {
    let mut report = upstream_report(package_case(), None);
    let lines = &mut report["lifecycle"]["upstream_support"];
    lines[0]["selected"][0]["paths"] = json!(["elsewhere/package-lock.json"]);
    lines[0]["targets"] = json!(["1.1.1", "1.2.0"]);
    let mut wrong = lines[1].clone();
    wrong["registry"] = "pypi".into();
    wrong["targets"] = json!(["1.1.1"]);
    wrong["selected"] = json!([]);
    lines.as_array_mut().expect("lines").push(wrong);
    report["findings"]["vulnerabilities"][0]["verified_remedies"] = json!(["1.1.1", "1.2.0"]);
    let old = &mut report["findings"]["outdated"][0];
    old["paths"] = json!(["package-lock.json", "web/package-lock.json"]);
    old["routine_update"] = json!({"status":"recommended","paths":["package-lock.json"],"target_version":"1.2.0","age_status":"eligible","published_at":"2026-10-01T00:00:00Z"});
    let text = prose(&replay(&report, &[], 1));
    let sarif: Value = serde_json::from_str(&replay(&report, &["--sarif"], 1)).expect("SARIF");
    assert!(
        sarif["runs"][0]["invocations"][0]["toolExecutionNotifications"]
            .to_string()
            .contains(
                "npm:demo@1.0.0 — Routine update 1.2.0 in package-lock.json — security fixes ended"
            )
    );
    assert!(
        text.contains("Routine update 1.2.0 in package-lock.json — security fixes ended"),
        "{text}"
    );
    assert!(
        text.contains("unsupported since 2026-09-01") && !text.contains("Fix npm:demo@1.1.1"),
        "{text}"
    );
    assert!(
        text.contains("Fix npm:demo@1.2.0 — security fixes ended")
            && !text.contains("Fix npm:demo@1.1.0")
            && !text.contains("Installed 1.0.0")
            && !text.contains("npm:demo@1.0.0 — no longer"),
        "{text}"
    );
}

#[test]
fn audit_upstream_target_only_lines_include_resolved_additions() {
    let mut report = upstream_report(package_case(), None);
    let lines = &mut report["lifecycle"]["upstream_support"];
    lines[0]["selected"] = json!([]);
    lines[1]["selected"] =
        json!([{"version":"2.0.0","paths":["package-lock.json"],"component_ids":[]}]);
    let change = &mut report["remediation"]["recommendations"][0]["changes"][0];
    change["added_dependencies"] = json!([{
        "registry":"npm","name":"child","authored_name":"alias","requested_requirement":"^1","requirement_status":"recorded",
        "scope":"prod","selection_basis":"registry","selected_version":"1.0.0",
        "coordinates":[{"registry":"npm","name":"child","version":"1.0.0","advisory_status":"checked","advisory_ids":[]}],"issues":[]
    }]);
    let mut child = report["lifecycle"]["upstream_support"][0].clone();
    child["name"] = "child".into();
    child["targets"] = json!(["1.0.0"]);
    report["lifecycle"]["upstream_support"]
        .as_array_mut()
        .expect("lines")
        .push(child);
    let text = prose(&replay(&report, &[], 1));
    assert!(
        text.contains("adds npm:child@1.0.0 — security fixes ended"),
        "{text}"
    );
    assert!(text.contains("unsupported since 2026-09-01"), "{text}");
}

#[test]
fn audit_upstream_inventory_eol_is_only_a_sarif_notice() {
    let report = upstream_report(component_case(), None);
    let saved = json!({"format":"githits-scan-analysis","schema_version":3,"writer_version":"0.8.0",
        "producer_report":report,"selected_manifests":[],"skipped_components":[]});
    let doc: Value = serde_json::from_str(&replay(&saved, &["--sarif"], 0)).expect("SARIF");
    assert_eq!(doc["runs"][0]["results"], json!([]));
    let notes = doc["runs"][0]["invocations"][0]["toolExecutionNotifications"].to_string();
    assert_eq!(notes.matches("pypi:demo 1 —").count(), 1, "{notes}");
}

#[test]
fn audit_upstream_supported_component_has_separately_scoped_unsupported_fix() {
    let mut report = upstream_report(component_case(), None);
    let lines = &mut report["lifecycle"]["upstream_support"];
    lines[0]["targets"] = json!(["1.1.1"]);
    lines[1]["status"] = "supported".into();
    lines[1]["ends_on"] = "2027-07-01".into();
    lines[1]["security_evidence"] = json!([{"source":"https://example.org/demo","authority":"publisher","method":"integration","observed_at":"2026-10-14T12:00:00Z","revision":null,"ends_on":"2027-07-01"}]);
    lines[1]["gaps"] = json!([]);
    report["components"]["summary"]["findings"] = 2.into();
    report["components"]["rows"][4]["findings"] = json!([{
        "advisory_id":"GHSA-example","aliases":[],"related_advisory_ids":[],
        "summary":"Example","severity_score":null,"severity_type":null,"scope":"package_version",
        "fixed_in_versions":[],"verified_remedies":["1.1.1"],"matched_ranges":[],"evidence":[]
    }]);
    let mut second = report["components"]["rows"][4]["findings"][0].clone();
    second["advisory_id"] = "GHSA-other".into();
    report["components"]["rows"][4]["findings"]
        .as_array_mut()
        .expect("findings")
        .push(second);
    let root = repo();
    fs::write(
        root.path().join("githits-components.yml"),
        "schema_version: 1\ncomponents:\n  - id: jobs\n    target: pypi:demo@2.0.0\n",
    )
    .expect("manifest");
    let path = root.path().join("archive");
    let mock = raw_server(report.to_string().as_bytes());
    let live = run(
        root.path(),
        Some(&mock.origin()),
        &["--save-analysis", path.to_str().expect("path")],
    );
    assert_eq!(live.status.code(), Some(1), "{}", stderr(&live));
    let stored: Value = serde_json::from_slice(&fs::read(&path).expect("archive")).expect("JSON");
    assert_eq!(stored["schema_version"], 3);
    assert_eq!(stored["producer_report"]["lifecycle"], report["lifecycle"]);
    let text = prose(&stdout(&offline(&path, &["--details"])));
    assert!(
        text.contains("jobs (pypi:demo@2.0.0)") && !text.contains("security fixes until"),
        "{text}"
    );
    assert!(
        text.contains("Fix 1.1.1 — security fixes ended 2026-09-01"),
        "{text}"
    );
    assert!(!text.contains("client (npm:runtime@1.0.0) —"), "{text}");
    let note = "Fix 1.1.1 — security fixes ended 2026-09-01";
    for rendered in [&text, &prose(&stdout(&live))] {
        assert_eq!(rendered.matches(note).count(), 1, "{rendered}");
        assert!(rendered.contains("GHSA-example") && rendered.contains("GHSA-other"));
    }
    let doc: Value = serde_json::from_slice(&offline(&path, &["--sarif"]).stdout).expect("SARIF");
    let alerts = doc["runs"][0]["results"].as_array().expect("results");
    assert_eq!(alerts.len(), 2);
    for alert in alerts {
        assert!(
            alert["message"]["text"]
                .as_str()
                .expect("message")
                .contains(note)
        );
    }
    let mut archive = stored;
    archive["producer_report"]["lifecycle"]["upstream_support"]
        .as_array_mut()
        .expect("lines")
        .remove(1);
    archive["producer_report"]["components"]["rows"][4]["target"] = "pypi:Demo@2.0.0".into();
    let text = prose(&replay(&archive, &["--details"], 1));
    assert!(
        text.contains("Fix 1.1.1 — security fixes ended 2026-09-01"),
        "{text}"
    );
}

#[test]
fn audit_upstream_unmapped_and_missing_target_never_imply_support() {
    let mut report = upstream_report(package_case(), None);
    report["lifecycle"]["upstream_support"][0]["targets"] = json!([]);
    let text = prose(&replay(&report, &[], 1));
    assert!(
        text.contains("no security support assessment for the target"),
        "{text}"
    );
    assert!(!text.contains("unsupported") && !text.contains("Fix npm:demo@1.1.1"));
    report["lifecycle"]["upstream_support"] = json!([]);
    let text = prose(&replay(&report, &[], 1));
    assert!(
        !text.contains("security support") && !text.contains("security fixes"),
        "{text}"
    );
}

#[test]
fn audit_upstream_rejects_positional_gap() {
    let mut report = upstream_report(package_case(), None);
    report["lifecycle"]["upstream_support_gap"] = json!(["schedule", "lookup_failed"]);
    assert_eq!(replay(&report, &[], 2), "");
}
#[test]
fn audit_upstream_rejects_positional_override() {
    let mut report = upstream_report(package_case(), None);
    report["lifecycle"]["upstream_support"][0]["security_evidence"][0]["override"] =
        json!(["a", "b", "c"]);
    assert_eq!(replay(&report, &[], 2), "");
}
#[test]
fn audit_upstream_rejects_ambiguous_targets() {
    let mut report = upstream_report(package_case(), None);
    report["lifecycle"]["upstream_support"][1]["targets"] = json!(["1.1.1"]);
    assert_eq!(replay(&report, &[], 2), "");
}
#[test]
fn audit_upstream_supported_target_is_not_a_caveat() {
    let mut report = fixture();
    report["remediation"] =
        serde_json::from_slice(include_bytes!("../fixtures/audit/remediation.json"))
            .expect("remediation");
    let mut report = upstream_report((combined(report), package_case().1), None);
    let line = &mut report["lifecycle"]["upstream_support"][0];
    line["status"] = "supported".into();
    line["ends_on"] = "2027-07-01".into();
    line["security_evidence"][0]["ends_on"] = "2027-07-01".into();
    let doc: Value =
        serde_json::from_str(&replay(&report, &["--presentation-json"], 1)).expect("presentation");
    let action = &doc["remediation"]["recommendations"][0];
    assert!(
        !action["compact_summary"]
            .as_str()
            .expect("summary")
            .contains("support")
    );
    assert_eq!(action["details_recommended"], false);
    assert_eq!(doc["audit"]["lifecycle"], report["lifecycle"]);
    for flags in [
        &[][..],
        &["--details"],
        &["--sarif"],
        &["--explain", "npm:demo@1.0.0"],
    ] {
        let text = replay(&report, flags, 1);
        assert!(
            !text.contains("security fixes until")
                && !text.contains("no security support assessment")
                && !text.contains("Upstream security support"),
            "{text}"
        );
    }
}
#[test]
fn audit_upstream_undated_target_preserves_conflict_and_eol() {
    let mut report = upstream_report(package_case(), None);
    for (status, expected) in [
        ("end_of_life", "target is unsupported"),
        (
            "conflicting",
            "target — sources disagree about security support",
        ),
    ] {
        let line = &mut report["lifecycle"]["upstream_support"][0];
        line["ends_on"] = Value::Null;
        line["security_evidence"] = json!([]);
        line["status"] = status.into();
        line["status_evidence"] = json!([{"status":"end_of_life","source":"https://example.org/demo","authority":"publisher","method":"manual","observed_at":"2026-10-14T12:00:00Z","revision":null}]);
        if status == "conflicting" {
            let mut other = line["status_evidence"][0].clone();
            other["status"] = "supported".into();
            other["source"] = "https://example.org/other".into();
            line["status_evidence"]
                .as_array_mut()
                .expect("claims")
                .push(other);
        }
        let text = prose(&replay(&report, &[], 1));
        assert!(text.contains(expected), "{text}");
        assert!(
            !text.contains("https://example.org/other") && !text.contains("observed 2026"),
            "{text}"
        );
        if status == "conflicting" {
            let text = prose(&replay(&report, &["--details"], 1));
            assert!(
                text.contains("reports ongoing security fixes")
                    && text.contains("reports that security fixes ended"),
                "{text}"
            );
        }
    }
}

#[test]
fn audit_upstream_additions_do_not_hide_results() {
    let mut report = upstream_report(package_case(), Some("lookup_failed"));
    let lifecycle = &mut report["lifecycle"];
    lifecycle["upstream_support_gap"]["extra"] = true.into();
    lifecycle["upstream_support"][0]["future_field"] = json!({"a":1});
    lifecycle["upstream_support"][0]["gaps"] =
        json!([{"source":"https://example.org/demo","reason":"line_absent","extra":1}]);
    let text = prose(&replay(&report, &[], 1));
    assert!(text.contains("target is unsupported — security fixes ended 2026-09-01 (the schedule does not list this release line)"), "{text}");
}
#[test]
fn audit_upstream_mixed_fresh_and_stale_end_dates() {
    let mut report = upstream_report(component_case(), None);
    let line = &mut report["lifecycle"]["upstream_support"][1];
    line["status"] = "end_of_life".into();
    line["ends_on"] = "2026-09-01".into();
    let text = prose(&replay(&report, &[], 0));
    assert!(
        text.contains("Upstream security fixes have ended for selected releases")
            && text.contains("schedule out of date"),
        "{text}"
    );
}
#[test]
fn audit_upstream_known_schedule_gaps_explain_target_warnings() {
    let mut report = upstream_report(package_case(), None);
    report["lifecycle"]["upstream_support"][1]["gaps"] =
        json!([{"source":"https://example.org/demo","reason":"line_absent"}]);
    let doc: Value = serde_json::from_str(&replay(&report, &["--sarif"], 1)).expect("SARIF");
    let notes = doc["runs"][0]["invocations"][0]["toolExecutionNotifications"].to_string();
    assert!(
        notes.contains("Latest 2.0.0 — the schedule does not list this release line"),
        "{notes}"
    );
}
#[test]
fn audit_upstream_outdated_preview_has_its_own_heading() {
    let text = prose(&replay(&upstream_report(package_case(), None), &[], 1));
    assert!(text.contains("Latest releases npm:demo@1.0.0"), "{text}");
}

#[test]
fn audit_upstream_undated_support_is_silent_and_still_recorded() {
    let mut report = upstream_report(failed_schedule_case(), None);
    let line = &mut report["lifecycle"]["upstream_support"][0];
    line["status"] = "supported".into();
    line["gaps"][0]["reason"] = "security_date_unknown".into();
    line["status_evidence"] = json!([{"status":"supported","source":"https://example.org/releases","authority":"publisher","method":"manual","observed_at":"2026-09-15T00:00:00Z","revision":null}]);
    for flags in [&[][..], &["--details"], &["--sarif"]] {
        let text = replay(&report, flags, 0);
        assert!(
            !text.contains("security fixes")
                && !text.contains("security end date")
                && !text.contains("Upstream security support")
                && !text.contains("example.org/releases"),
            "{text}"
        );
    }
    let doc: Value = serde_json::from_str(&replay(&report, &["--json"], 0)).expect("facts");
    assert_eq!(doc["lifecycle"], report["lifecycle"]);
}

#[test]
fn audit_upstream_alternatives_show_each_unsupported_fix_once() {
    let mut report = upstream_report(package_case(), None);
    let versions = json!(["1.1.1", "1.2.0", "1.3.0"]);
    report["lifecycle"]["upstream_support"][0]["targets"] = versions.clone();
    report["findings"]["vulnerabilities"][0]["verified_remedies"] = versions;
    let records = report["remediation"]["recommendations"]
        .as_array_mut()
        .expect("recommendations");
    let mut alternative = records[0].clone();
    alternative["changes"][0]["target_version"] = "1.2.0".into();
    records.push(alternative);
    for flags in [&[][..], &["--details"]] {
        let text = prose(&replay(&report, flags, 1));
        assert_eq!(
            text.matches("unsupported since 2026-09-01").count(),
            2,
            "{text}"
        );
        assert_eq!(text.matches("Fix npm:demo@").count(), 1, "{text}");
        assert!(
            text.contains("Fix npm:demo@1.3.0 — security fixes ended"),
            "{text}"
        );
    }
}

#[test]
fn audit_triage_affected_target_support_keeps_warning_without_fix_label() {
    let mut report = upstream_report(package_case(), None);
    report["lifecycle"]["upstream_support"][0]["targets"] = json!(["1.0.0"]);
    report["findings"]["vulnerabilities"][0]["verified_remedies"] = json!(["1.0.0"]);
    for flags in [["--details"], ["--sarif"]] {
        let text = prose(&replay(&report, &flags, 1));
        assert!(
            text.contains("also lists the affected version 1.0.0 as a verified fix"),
            "{text}"
        );
        assert!(
            !text.contains("Fix npm:demo@1.0.0")
                && text.contains("no longer receives security fixes"),
            "{text}"
        );
    }
}
