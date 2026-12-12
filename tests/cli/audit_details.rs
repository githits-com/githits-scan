//! Compact maintenance visibility in the real audit binary.
use super::*;
use crate::support::audit::{clean, findings};
use serde_json::json;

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
