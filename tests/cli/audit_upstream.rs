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
    report["schema_version"] = 6.into();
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
    for ((report, _), format, code) in [(package_case(), 2, 1), (component_case(), 3, 0)] {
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
    // These payloads stage distinct adoption cases. The v5 client rejects the
    // envelope before parsing any of the support evidence.
    for report in [
        upstream_report(package_case(), None),
        upstream_report(failed_schedule_case(), Some("lookup_failed")),
        upstream_report(component_case(), None),
        upstream_report((combined(clean()), json!([])), Some("schedule_unavailable")),
        upstream_report((combined(clean()), json!([])), Some("lookup_failed")),
    ] {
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
            "schema version 6",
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
        assert!(crate::support::head(&requests[0]).contains("report_version=5&"));
    }
}
