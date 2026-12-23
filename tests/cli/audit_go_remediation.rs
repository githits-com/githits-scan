//! Saved Go remediation evidence through the normal offline audit entry point.

use super::*;
use serde_json::{Value, json};

const RAISED: &str = "v0.63.0";
const COMPATIBLE: &str = "v0.62.0";
const PATH: &str = "services/api/go.mod";
const PACKAGE: &str = "go:golang.org/x/net";

fn report() -> Value {
    serde_json::from_slice(include_bytes!("../fixtures/audit/go-remediation.json"))
        .expect("saved Go analysis")
}

fn remediation(archive: &mut Value) -> &mut Value {
    &mut archive["producer_report"]["remediation"]
}

fn saved_output(archive: &Value, flags: &[&str]) -> Output {
    let dir = repo();
    let file = dir.path().join("go-analysis.json");
    std::fs::write(&file, serde_json::to_vec(archive).expect("fixture JSON"))
        .expect("write fixture");
    offline(&file, flags)
}

fn replay(archive: &Value, flags: &[&str]) -> Output {
    let output = saved_output(archive, flags);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    output
}

fn human_reports(archive: &Value) -> [String; 3] {
    [
        &[][..],
        &["--details"][..],
        &["--explain", "go:golang.org/x/net@v0.35.0"][..],
    ]
    .map(|flags| prose(&stdout(&replay(archive, flags))))
}

fn compatible(combined: &Value, target: &str) -> Value {
    let mut option = combined.clone();
    option["checks"]["parent_search"] = "completed".into();
    option["limitations"] = json!([]);
    option["search_details"] = json!([]);
    let change = &mut option["changes"][0];
    change["target_version"] = target.into();
    change["reasons"]
        .as_array_mut()
        .expect("reasons")
        .truncate(1);
    let branches = change["added_dependencies"]
        .as_array_mut()
        .expect("branches");
    branches.truncate(1);
    branches[0]["selected_version"] = "v0.58.0".into();
    branches[0]["coordinates"][0]["version"] = "v0.58.0".into();
    option
}

fn complete(remediation: &mut Value) {
    remediation["status"] = "completed".into();
    remediation["limits"]["reasons"] = json!([]);
}

#[test]
fn audit_go_remediation_combined_fix_keeps_exact_release_and_search_evidence() {
    for text in human_reports(&report()) {
        for expected in [
            "v0.35.0 -> v0.63.0 and set go 1.26.0 in services/api/go.mod",
            "currently go 1.22.0",
            "required by golang.org/x/net@v0.63.0",
            "Selecting upgrade versions for go:golang.org/x/net@v0.35.0",
            "requires golang.org/x/net v0.35.0 [services/api/go.mod]",
        ] {
            assert!(text.contains(expected), "missing {expected} in {text}");
        }
        assert!(text.contains(
            "For services/api/go.mod, Go selected golang.org/x/crypto@v0.59.0, golang.org/x/sys@v0.50.0, golang.org/x/term@v0.48.0, golang.org/x/text@v0.44.0. The advisory check found no matches."
        ), "{text}");
        for hidden in [
            "domain_sampling",
            "parent_candidate_limit",
            "eligible",
            "as a new dependency",
            "Choose either",
        ] {
            assert!(!text.contains(hidden), "{text}");
        }
        assert!(!text.contains("Candidate upgrade"), "{text}");
    }
}

#[test]
fn audit_go_remediation_competing_fixes_keep_producer_order_and_each_advisory_result() {
    for (compatible_target, raised_target) in [(COMPATIBLE, RAISED), (RAISED, COMPATIBLE)] {
        let mut archive = report();
        let data = remediation(&mut archive);
        let mut combined = data["recommendations"][0].clone();
        let mut keep_go = compatible(&combined, compatible_target);
        let change = &mut combined["changes"][0];
        change["target_version"] = raised_target.into();
        change["reasons"][1]["requester"]["version"] = raised_target.into();
        change["conflicting_target_versions"] = json!([compatible_target]);
        keep_go["changes"][0]["conflicting_target_versions"] = json!([raised_target]);
        combined["limitations"]
            .as_array_mut()
            .expect("limits")
            .push("incompatible_recommendations".into());
        keep_go["limitations"] = json!(["incompatible_recommendations"]);
        data["recommendations"] = json!([keep_go, combined]);
        for text in human_reports(&archive) {
            assert!(text.contains("Choose either golang.org/x/net"), "{text}");
            let first_action = text
                .find(&format!("{PACKAGE} v0.35.0 -> {compatible_target}"))
                .expect("compatible action");
            let second_action = text
                .find(&format!("{PACKAGE} v0.35.0 -> {raised_target}"))
                .expect("combined action");
            assert!(first_action < second_action, "{text}");
            let first = &text[first_action..second_action];
            let second = &text[second_action..];
            assert!(
                first.contains(
                    "Go selected golang.org/x/crypto@v0.58.0. The advisory check found no matches."
                ),
                "{text}"
            );
            assert!(
                second
                    .contains("Go selected golang.org/x/crypto@v0.59.0, golang.org/x/sys@v0.50.0"),
                "{text}"
            );
            assert!(
                second.contains("golang.org/x/text@v0.44.0. The advisory check found no matches."),
                "{text}"
            );
            assert!(!first.contains("v0.59.0"), "{text}");
            assert!(!second.contains("v0.58.0"), "{text}");
            assert!(!first.contains("set go"), "{text}");
            assert!(second.contains("set go 1.26.0"), "{text}");
        }

        let json = replay(&archive, &["--json"]);
        let compact: Value = serde_json::from_slice(&json.stdout).expect("compact audit");
        let choices = compact["remediation"]["recommendations"]
            .as_array()
            .expect("choices");
        assert_eq!(
            choices[0]["changes"][0]["target_version"],
            compatible_target
        );
        assert_eq!(choices[1]["changes"][0]["target_version"], raised_target);
        for (index, choice) in choices.iter().enumerate() {
            assert_eq!(
                choice["changes"][0]["added_dependencies"],
                archive["producer_report"]["remediation"]["recommendations"][index]["changes"][0]["added_dependencies"]
            );
        }
        assert_eq!(
            choices[1]["changes"][0]["reasons"][1],
            json!({"code":"go_directive_required"})
        );
    }
}

#[test]
fn audit_go_remediation_compatible_fix_alone_and_older_report_need_no_directive_edit() {
    let mut archive = report();
    let data = remediation(&mut archive);
    let option = compatible(&data["recommendations"][0], RAISED);
    data["recommendations"] = json!([option]);
    complete(data);
    for legacy in [false, true] {
        if legacy {
            let data = remediation(&mut archive);
            let option = data["recommendations"][0].as_object_mut().expect("option");
            option.remove("search_details");
            option.remove("search_detail_status");
            let change = option.get_mut("changes").expect("changes")[0]
                .as_object_mut()
                .expect("change");
            change.remove("added_dependencies");
            change.remove("reasons");
        }
        for text in human_reports(&archive) {
            assert!(
                text.contains("go:golang.org/x/net v0.35.0 -> v0.63.0"),
                "{text}"
            );
            assert_eq!(
                text.contains("golang.org/x/crypto@v0.58.0"),
                !legacy,
                "{text}"
            );
            assert!(
                ["set go", "Choose either", "Upgrade search"]
                    .iter()
                    .all(|hidden| !text.contains(hidden)),
                "{text}"
            );
        }
    }
}

#[test]
fn audit_go_remediation_failed_branch_names_the_exact_dependency_without_disabling_the_fix() {
    let mut archive = report();
    let record = &mut remediation(&mut archive)["recommendations"][0];
    let mut branch = record["changes"][0]["added_dependencies"][0].clone();
    branch["selected_version"] = Value::Null;
    branch["coordinates"] = json!([]);
    branch["issues"] = json!([{
        "operation": "go_project", "reason": "go_dependency_manifest_unavailable",
        "path": PATH,
        "package": {"registry": "go", "name": "golang.org/x/crypto", "version": "v0.58.0"},
        "http_status": 503,
        "independent_checks": [{
            "registry": "go", "name": "golang.org/x/text", "version": "v0.43.0",
            "advisory_status": "affected", "advisory_ids": ["GO-EXAMPLE-TEXT"]
        }]
    }]);
    let current = record["subject"].clone();
    record["search_details"]
        .as_array_mut()
        .expect("details")
        .push(json!({
            "kind": "added_dependency",
            "witness": {
                "coordinate": {"registry": "go", "name": "golang.org/x/net", "version": COMPATIBLE},
                "source": {"coordinate": current, "path": PATH}
            },
            "added_dependency": branch
        }));
    for text in human_reports(&archive) {
        assert!(
            text.contains("v0.35.0 -> v0.63.0 and set go 1.26.0"),
            "{text}"
        );
        assert!(text.contains("Go module graph check for go:golang.org/x/crypto@v0.58.0 in services/api/go.mod — the dependency's go.mod could not be read (HTTP 503)."), "{text}");
        assert!(
            text.contains("Go selected golang.org/x/crypto@v0.59.0, golang.org/x/sys@v0.50.0"),
            "{text}"
        );
        assert!(text.contains("Advisory check for go:golang.org/x/text@v0.43.0 found applicable advisories (GO-EXAMPLE-TEXT)."), "{text}");
        assert!(
            !text.contains("Go selected golang.org/x/crypto@v0.58.0"),
            "{text}"
        );
    }
    let record = &mut remediation(&mut archive)["recommendations"][0];
    record["changes"] = json!([]);
    record["outcome"] = "indeterminate".into();
    record["addressed_finding_refs"] = json!([]);
    record["remaining_finding_refs"] = json!([0]);
    record["remaining_occurrence_refs"] = json!([0]);
    record["checks"]["advisories"] = "not_assessed".into();
    record["checks"]["requirements"] = "not_assessed".into();
    for text in human_reports(&archive) {
        assert!(
            text.contains("the dependency's go.mod could not be read (HTTP 503)"),
            "{text}"
        );
        assert!(!text.contains("set go 1.26.0"), "{text}");
    }
    let record = &mut remediation(&mut archive)["recommendations"][0];
    let replay_issue = &mut record["search_details"][1]["added_dependency"]["issues"][0];
    replay_issue["package"]["name"] = "golang.org/x/net".into();
    replay_issue["package"]["version"] = COMPATIBLE.into();
    replay_issue["name"] = "golang.org/x/crypto".into();
    replay_issue
        .as_object_mut()
        .expect("issue")
        .remove("http_status");
    for text in human_reports(&archive) {
        assert!(
            text.contains(
                "Go module graph check for go:golang.org/x/crypto in services/api/go.mod"
            ),
            "{text}"
        );
        assert!(
            !text.contains("Go module graph check for go:golang.org/x/net"),
            "{text}"
        );
    }

    let record = &mut remediation(&mut archive)["recommendations"][0];
    let replay_issue = &mut record["search_details"][1]["added_dependency"]["issues"][0];
    replay_issue["name"] = "".into();
    replay_issue["reason"] = "invalid_go_requirement".into();
    for text in human_reports(&archive) {
        assert!(text.contains("Go module graph check for go:golang.org/x/net@v0.62.0 in services/api/go.mod — the project contains an invalid Go module requirement."), "{text}");
        assert!(!text.contains("graph check for go: in"), "{text}");
    }

    let record = &mut remediation(&mut archive)["recommendations"][0];
    let replay_issue = &mut record["search_details"][1]["added_dependency"]["issues"][0];
    *replay_issue = json!({
        "operation": "go_project", "reason": "go_project_mvs_selected_different_version",
        "path": PATH,
        "package": {"registry": "go", "name": "golang.org/x/net", "version": COMPATIBLE},
        "selected_versions": ["v0.64.0"]
    });
    for text in human_reports(&archive) {
        assert!(text.contains("the project selects a different version of this module. The Go project selected v0.64.0."), "{text}");
    }
}

#[test]
fn audit_go_remediation_does_not_pair_different_occurrences() {
    let mut archive = report();
    let data = remediation(&mut archive);
    let mut combined = data["recommendations"][0].clone();
    let mut keep_go = compatible(&combined, COMPATIBLE);
    let second_path = "workers/cleanup/go.mod";
    let mut occurrence = data["trace"]["occurrences"][0].clone();
    occurrence["path"] = second_path.into();
    data["trace"]["occurrences"]
        .as_array_mut()
        .expect("occurrences")
        .push(occurrence);
    keep_go["occurrence_refs"] = json!([1]);
    let change = &mut keep_go["changes"][0];
    change["occurrence_refs"] = json!([1]);
    change["paths"] = json!([second_path]);
    change["conflicting_target_versions"] = json!([RAISED]);
    combined["changes"][0]["conflicting_target_versions"] = json!([COMPATIBLE]);
    data["recommendations"] = json!([keep_go, combined]);
    for text in human_reports(&archive) {
        assert!(!text.contains("Choose either"), "{text}");
        assert!(text.contains(second_path), "{text}");
        assert!(
            text.contains("set go 1.26.0 in services/api/go.mod"),
            "{text}"
        );
    }
}

fn report_v4() -> Value {
    serde_json::from_slice(include_bytes!("../fixtures/audit/go-remediation-v4.json"))
        .expect("saved version 4 report")
}

#[test]
fn audit_go_remediation_v4_replays_exact_scoped_stop_and_competing_fixes() {
    let mut report = report_v4();
    let data = &mut report["remediation"];
    let mut combined = data["recommendations"][0].clone();
    let mut keep_go = compatible(&combined, COMPATIBLE);
    keep_go
        .as_object_mut()
        .expect("recommendation")
        .remove("search_details");
    keep_go["changes"][0]["conflicting_target_versions"] = json!([RAISED]);
    combined["changes"][0]["conflicting_target_versions"] = json!([COMPATIBLE]);
    combined["causes"] = json!([{
        "kind": "unavailable", "operation": "request",
        "reason": "checked_occurrence_changed_by_other_recommendation",
        "next_action": "none_available",
        "witness": {
            "owner": {"name": "example.test/consumer", "version": "v1.0.0"},
            "owner_role": "third_party", "kind": "dependency", "basis": "manifest",
            "path": PATH, "dependency_name": "golang.org/x/net",
            "requested_requirement": "v0.35.0", "requirement_status": "recorded"
        }
    }]);
    data["recommendations"] = json!([keep_go, combined]);
    let sarif: Value =
        serde_json::from_slice(&replay(&report, &["--sarif"]).stdout).expect("SARIF");
    assert!(
        sarif["runs"][0]["results"]
            .to_string()
            .contains("Choose either golang.org/x/net v0.62.0 or v0.63.0")
    );

    let mut split = report.clone();
    split["remediation"]["recommendations"][0]["addressed_finding_refs"] = json!([]);
    let split_doc: Value =
        serde_json::from_slice(&replay(&split, &["--sarif"]).stdout).expect("SARIF");
    assert!(
        split_doc["runs"][0]["invocations"]
            .to_string()
            .contains("Choose either golang.org/x/net")
    );
    for text in human_reports(&report) {
        let first = text.find("v0.35.0 -> v0.62.0").expect("compatible action");
        let second = text.find("v0.35.0 -> v0.63.0").expect("combined action");
        assert!(first < second, "{text}");
        assert!(text.contains("Choose either golang.org/x/net v0.62.0 or v0.63.0"));
        assert!(text[second..].contains("set go 1.26.0 in services/api/go.mod"));
        assert!(text[first..second].contains("golang.org/x/crypto@v0.58.0"));
        assert!(text[second..].contains("golang.org/x/crypto@v0.59.0"));
        assert!(text.contains("Selecting upgrade versions for go:golang.org/x/net@v0.35.0"));
        assert!(text.contains("requires golang.org/x/net v0.35.0 [services/api/go.mod]"));
        assert!(!text.contains("detailed search explanations for the incomplete upgrade search"));
        assert!(text.contains("Another recommendation changes a dependency used by this check. example.test/consumer@v1.0.0 requires golang.org/x/net v0.35.0 [services/api/go.mod]."));
        assert!(!text.contains("domain_sampling"));
    }
    let output = replay(&report, &["--json"]);
    let facts: Value = serde_json::from_slice(&output.stdout).expect("fact JSON");
    assert_eq!(facts["analysis"]["producer_schema_version"], 4);
    assert!(facts["analysis"].get("archive_schema_version").is_none());
    assert!(facts["analysis"].get("writer_version").is_none());
    assert!(facts.get("lifecycle").is_none());
    assert!(facts["summary"].get("lifecycle").is_none());
    assert!(
        facts["summary"]
            .get("retained_lifecycle_warnings")
            .is_none()
    );
    let scope = &facts["remediation"]["scope_causes"][0];
    assert_eq!(scope["findings"][0]["advisory"], "GO-EXAMPLE-NET");
    assert_eq!(scope["causes"][0]["witness"]["eligible"], 28);
    let record = &facts["remediation"]["recommendations"][0];
    assert!(record.get("blockers").is_none());
    assert_eq!(
        record["causes"],
        report["remediation"]["recommendations"][0]["causes"]
    );
}

#[test]
fn audit_go_remediation_v4_explains_unselected_path_and_supplied_actions() {
    let mut report = report_v4();
    let subject = report["remediation"]["recommendations"][0]["subject"].clone();
    report["remediation"]["path_explanations"] = json!([{
        "finding_refs": [0],
        "changes": [{"coordinate": subject, "target_version": COMPATIBLE, "paths": [PATH]}],
        "state": "unverified",
        "causes": [{
            "kind": "unavailable", "operation": "go_project",
            "reason": "go_dependency_manifest_unavailable", "next_action": "retry_after_provider_recovers",
            "witness": {
                "coordinate": {"registry": "go", "name": "golang.org/x/net", "version": COMPATIBLE},
                "issue": {
                    "operation": "go_project", "reason": "go_dependency_manifest_unavailable",
                    "path": PATH, "http_status": 503,
                    "package": {"registry": "go", "name": "golang.org/x/crypto", "version": "v0.58.0"}
                }
            }
        }, {
            "kind": "unavailable", "operation": "source", "reason": "unbound_request",
            "next_action": "supply_project_input",
            "witness": {"source": {"coordinate": subject, "path": PATH}}
        }, {
            "kind": "unavailable", "operation": "closure",
            "reason": "dependency_list_unavailable", "next_action": "none_available",
            "witness": {
                "dependency": {"registry": "npm", "name": "example-helper", "selected_version": "1.2.0"},
                "issue": {"operation": "closure", "reason": "dependency_list_unavailable"}
            }
        }, {
            "kind": "unavailable", "operation": "catalog",
            "reason": "catalog_not_held", "next_action": "none_available",
            "witness": {
                "package": {"registry": "npm", "name": "example-helper"},
                "issue": {"operation": "catalog", "reason": "catalog_not_held"}
            }
        }, {
            "kind": "blocker", "operation": "advisories",
            "reason": "added_coordinate_affected", "next_action": "none_available",
            "witness": {"issue": {
                "coordinate": {"registry": "go", "name": "golang.org/x/text", "version": "v0.43.0"},
                "advisory_ids": ["GO-EXAMPLE-TEXT"]
            }}
        }]
    }]);

    for text in human_reports(&report) {
        assert!(
            text.contains("v0.35.0 -> v0.63.0 and set go 1.26.0"),
            "{text}"
        );
        assert!(
            text.contains(
                "Candidate go:golang.org/x/net@v0.35.0 -> v0.62.0 in services/api/go.mod."
            )
        );
        assert!(text.contains(
            "Go module graph check for go:golang.org/x/crypto@v0.58.0 in services/api/go.mod"
        ));
        assert!(text.contains("could not be read (HTTP 503)."));
        assert!(text.contains("Retry the check after the provider recovers."));
        assert!(
            text.contains(
                "Dependency source for go:golang.org/x/net@v0.35.0 [services/api/go.mod]"
            )
        );
        assert!(text.contains(
            "Supply the project input identified by the check, then run the audit again."
        ));
        assert!(text.contains(
            "The advisory check for go:golang.org/x/text@v0.43.0 found GO-EXAMPLE-TEXT."
        ));
        assert!(text.contains(
            "Dependency check for npm:example-helper — the dependency list was unavailable"
        ));
        assert!(text.contains("Registry version catalog lookup for npm:example-helper — no version catalog was available."));
        assert_eq!(text.matches("Retry the check").count(), 1);
    }
}

#[test]
fn audit_go_remediation_v4_keeps_deprecation_and_reports_omitted_decisions() {
    let mut report = report_v4();
    let mut coordinate = report["findings"]["vulnerabilities"][0]["coordinate"].clone();
    coordinate["version"] = "v0.36.0".into();
    report["findings"]["vulnerabilities"] = json!([]);
    report["findings"]["deprecated"] = json!([{
        "coordinate": coordinate, "paths": [PATH], "reason": "Use the replacement package."
    }]);
    report["summary"]["vulnerabilities"] = 0.into();
    report["summary"]["deprecated"] = 1.into();
    let data = &mut report["remediation"];
    data["status"] = "not_needed".into();
    data["recommendations"] = json!([]);
    data["scope_causes"] = json!([]);
    data["limits"]["reasons"] = json!([]);

    let default = prose(&stdout(&replay(&report, &[])));
    assert!(default.contains("1 deprecated release"), "{default}");
    assert!(default.contains("go:golang.org/x/net@v0.36.0 — Use the replacement package."));
    assert!(!default.contains("Fix guidance"), "{default}");
    let json: Value = serde_json::from_slice(&replay(&report, &["--json"]).stdout).expect("facts");
    assert_eq!(json["summary"]["deprecated"], 1);
    assert_eq!(json["deprecation_coverage"]["checked_count"], 1);
    assert!(json.get("lifecycle").is_none());

    let mut report = report_v4();
    report["remediation"]["limits"]["omitted_path_explanations"] = 2.into();
    let limited = prose(&stdout(&replay(&report, &[])));
    assert!(limited.contains("Some candidate or search explanations were omitted because the report reached its size limit."));
}

#[test]
fn audit_go_remediation_v4_distinguishes_deprecation_collection_from_an_unanswered_check() {
    let mut report = report_v4();
    let coordinate = report["findings"]["vulnerabilities"][0]["coordinate"].clone();
    report["findings"]["vulnerabilities"] = json!([]);
    report["summary"]["vulnerabilities"] = 0.into();
    let data = &mut report["remediation"];
    data["status"] = "not_needed".into();
    data["recommendations"] = json!([]);
    data["scope_causes"] = json!([]);
    data["limits"]["reasons"] = json!([]);

    report["coverage"]["deprecation"]["checked_count"] = 0.into();
    report["coverage"]["deprecation"]["not_applicable_count"] = 1.into();
    report["coverage"]["deprecation"]["not_applicable_registries"] = json!(["pypi"]);
    let output = saved_output(&report, &["--details"]);
    assert_eq!(output.status.code(), Some(0), "{}", stdout(&output));
    assert!(stdout(&output).contains("Deprecation checks do not apply to 1 dependency (pypi)."));

    report["coverage"]["deprecation"]["not_applicable_count"] = 0.into();
    report["coverage"]["deprecation"]["not_applicable_registries"] = json!([]);
    report["coverage"]["deprecation"]["not_collected_count"] = 1.into();
    report["coverage"]["deprecation"]["not_collected_registries"] = json!(["go"]);
    report["summary"]["incomplete_checks"] = 1.into();
    report["unknowns"]["metadata"] = json!([{
        "coordinate": coordinate, "paths": [PATH], "check": "deprecation",
        "status": "not_collected", "reason": null
    }]);
    let output = saved_output(&report, &["--details"]);
    assert_eq!(output.status.code(), Some(0), "{}", stdout(&output));
    assert!(
        stdout(&output).contains("Deprecation checks were not collected for 1 dependency (go).")
    );

    report["coverage"]["deprecation"]["not_collected_count"] = 0.into();
    report["coverage"]["deprecation"]["not_collected_registries"] = json!([]);
    report["coverage"]["deprecation"]["unknown_count"] = 1.into();
    report["unknowns"]["metadata"][0]["status"] = "unknown".into();
    report["unknowns"]["metadata"][0]["reason"] = "lookup_failed".into();
    let output = replay(&report, &["--json"]);
    let facts: Value = serde_json::from_slice(&output.stdout).expect("audit facts");
    assert_eq!(facts["incomplete"], true);
    assert_eq!(facts["actionable_incomplete"], true);
}

#[test]
fn audit_go_remediation_v4_rejects_missing_compact_evidence() {
    let mut report = report_v4();
    report["remediation"]
        .as_object_mut()
        .expect("remediation")
        .remove("scope_causes");
    let output = saved_output(&report, &[]);
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    assert_eq!(output.stdout, [] as [u8; 0]);
}

#[test]
fn audit_go_remediation_v4_requires_complete_deprecation_coverage() {
    let mut report = report_v4();
    report["coverage"]["deprecation"] = json!({"candidates_count": 1, "checked_count": 1});
    let output = saved_output(&report, &[]);
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    assert_eq!(output.stdout, [] as [u8; 0]);
}

fn shared_go_verification() -> Value {
    json!({
        "outcome": "resolved",
        "scopes": [{
            "outcome": "resolved",
            "change_refs": [0],
            "paths": [PATH],
            "edits": [{
                "kind": "project_setting", "path": PATH, "selector": "go",
                "previous": "1.22.0", "proposed": "1.26.0"
            }]
        }]
    })
}

#[test]
fn audit_go_remediation_shared_directive_appears_once_in_v3_and_v4() {
    for mut saved in [report(), report_v4()] {
        let remediation = if saved.get("producer_report").is_some() {
            remediation(&mut saved)
        } else {
            &mut saved["remediation"]
        };
        remediation["recommendations"][0]["project_verification"] = shared_go_verification();
        for text in human_reports(&saved) {
            assert!(
                text.contains("v0.35.0 -> v0.63.0 and set go 1.26.0"),
                "{text}"
            );
            assert!(
                text.contains("required by golang.org/x/net@v0.63.0"),
                "{text}"
            );
            assert_eq!(text.matches("1.26.0").count(), 1, "{text}");
            assert!(
                text.contains("Project verification found a solution"),
                "{text}"
            );
        }
        let output = replay(&saved, &["--json"]);
        let facts: Value = serde_json::from_slice(&output.stdout).expect("audit facts");
        let record = &facts["remediation"]["recommendations"][0];
        assert_eq!(record["project_verification"], shared_go_verification());
        assert_eq!(
            record["changes"][0]["reasons"][1]["code"],
            "go_directive_required"
        );
        if saved.get("producer_report").is_some() {
            assert_eq!(record["blockers"], json!([]));
        }
    }
}

#[test]
fn audit_go_remediation_keeps_a_distinct_verified_directive_visible() {
    let mut report = report_v4();
    let mut verification = shared_go_verification();
    verification["scopes"][0]["edits"][0]["proposed"] = "1.26.1".into();
    report["remediation"]["recommendations"][0]["project_verification"] = verification;
    for text in human_reports(&report) {
        assert!(text.contains("and set go 1.26.0"), "{text}");
        assert!(
            text.contains("the go setting in services/api/go.mod from 1.22.0 to 1.26.1"),
            "{text}"
        );
    }
}

#[test]
fn audit_go_remediation_v4_keeps_rejected_verification_with_its_own_changes() {
    let mut report = report_v4();
    let subject = report["remediation"]["recommendations"][0]["subject"].clone();
    let mut verification = shared_go_verification();
    verification["outcome"] = "incomplete".into();
    verification["scopes"][0]["outcome"] = "incomplete".into();
    verification["scopes"][0]["edits"][0]["proposed"] = "1.25.0".into();
    verification["scopes"][0]["reason"] = json!({
        "code": "project_input_missing",
        "message": "A replacement manifest was unavailable for this candidate."
    });
    report["remediation"]["path_explanations"] = json!([{
        "finding_refs": [0],
        "changes": [{"coordinate": subject, "target_version": COMPATIBLE, "paths": [PATH]}],
        "state": "unverified",
        "causes": [{"kind": "unavailable", "operation": "source", "reason": "unbound_request",
            "next_action": "none_available", "witness": {"paths":[PATH]}}],
        "project_verification": verification
    }]);
    for text in human_reports(&report) {
        let (selected, rejected) = text
            .split_once("Candidate go:golang.org/x/net@v0.35.0 -> v0.62.0")
            .expect("exact rejected candidate");
        assert!(selected.contains("and set go 1.26.0"), "{text}");
        assert!(!selected.contains("1.25.0"), "{text}");
        assert!(
            rejected.contains("the go setting in services/api/go.mod from 1.22.0 to 1.25.0"),
            "{text}"
        );
        assert!(
            rejected.contains("A replacement manifest was unavailable"),
            "{text}"
        );
    }
    let output = replay(&report, &["--json"]);
    let facts: Value = serde_json::from_slice(&output.stdout).expect("audit facts");
    assert_eq!(
        facts["remediation"]["path_explanations"][0]["candidates"][0]["project_verification"],
        verification
    );
    report["remediation"]["path_explanations"][0]["project_verification"]["scopes"][0]["change_refs"] =
        json!([1]);
    let invalid = saved_output(&report, &[]);
    assert_eq!(invalid.status.code(), Some(2), "{}", stderr(&invalid));
}
