//! Search details retained by historical audit reports across offline output paths.
use super::audit_remediation::{execute_report, human_report, json_report};
use super::*;
use serde_json::{Value, json};

fn input() -> Value {
    let mut value = fixture();
    value["remediation"] =
        serde_json::from_slice(include_bytes!("../fixtures/audit/remediation.json"))
            .expect("remediation");
    let r = &mut value["remediation"]["recommendations"][0];
    r["search_detail_status"] = "retained".into();
    r["search_details"] = json!([{
        "kind":"unavailable","operation":"release","reasons":["lookup_failed"],
        "witness":{"coordinate":{"registry":"npm","name":"example-parent","version":"3.0.0"},"acquisition":"lookup_failed","private_unused_id":"omit"}
    }]);
    value["remediation"]["limits"]["omitted_search_details"] = 1.into();
    value
}
fn json_output(output: &Output) -> Value {
    assert_eq!(output.status.code(), Some(1), "{}", stderr(output));
    serde_json::from_slice(&output.stdout).expect("document")
}
#[test]
fn audit_search_binary_legacy_analysis_preserves_evidence_across_outputs() {
    let root = repo();
    let archive = root.path().join("analysis.json");
    let mut report = input();
    report["remediation"]["recommendations"][0]["search_details"]
        .as_array_mut()
        .expect("search details")
        .extend([json!({
            "kind": "unavailable", "operation": "source", "reasons": ["introduction_not_recorded"],
            "witness": {"coordinate": {"registry": "npm", "name": "demo", "version": "1.0.0"}}
        }), json!({
            "kind": "unavailable", "operation": "boundary", "reasons": ["new_dependency_not_checked"],
            "witness": {}
        })]);
    write_legacy_analysis(&archive, &report);
    let replay = json_output(&offline(&archive, &["--presentation-json"]));
    let facts = json_output(&offline(&archive, &["--json"]));
    assert_eq!(replay["audit"], facts);
    let record = &facts["remediation"]["recommendations"][0];
    assert_eq!(record["search_detail_status"], "retained");
    assert_eq!(
        record["search_details"][0]["witness"]["coordinate"]["name"],
        "example-parent"
    );
    assert_eq!(facts["remediation"]["limits"]["omitted_search_details"], 1);
    assert_eq!(
        record["search_details"][1]["reasons"][0],
        "introduction_not_recorded"
    );
    let explanation = &replay["remediation"]["recommendations"][0]["search_explanations"][0];
    assert_eq!(explanation["search_detail_index"], 0);
    let summary = explanation["summary"].as_str().expect("summary");
    for flags in [
        vec!["--details", "--no-color"],
        vec!["--explain", "npm:demo@1.0.0", "--no-color"],
    ] {
        let output = offline(&archive, &flags);
        assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
        assert!(
            prose(&stdout(&output)).contains(&prose(summary)),
            "{}",
            stdout(&output)
        );
        assert_eq!(
            stdout(&output).matches("\n    Upgrade search:\n").count(),
            1
        );
        assert!(stdout(&output).contains("\n      Release metadata for "));
        assert!(prose(&stdout(&output)).contains(
            "Dependency source for npm:demo@1.0.0: how the dependency was introduced is not recorded."
        ));
        assert!(prose(&stdout(&output)).contains("the service did not check a new dependency"));
        assert!(!stdout(&output).contains("new_dependency_not_checked"));
        assert!(!stdout(&output).contains("introduction_not_recorded"));
        assert!(!stdout(&output).contains("lookup_failed"));
    }
    assert!(!facts.to_string().contains("private_unused_id"));
}

fn unbound_input() -> Value {
    let mut value = input();
    let record = &mut value["remediation"]["recommendations"][0];
    record["checks"]["requirements"] = "unchecked".into();
    record["changes"][0]["strategy"] = "unknown".into();
    record["limitations"] = json!(["unbound_request", "parent_evidence_incomplete"]);
    record["search_details"] = json!([{
        "kind": "unavailable",
        "operation": "source",
        "reasons": ["unbound_request"],
        "witness": {
            "coordinate": record["subject"].clone(),
            "observation": {
                "name": "demo",
                "path": "package-lock.json",
                "status": "unbound_request",
                "requested_requirement": "^1.0",
                "requirement_status": "recorded"
            }
        }
    }]);
    value
}

#[test]
fn audit_search_links_no_copy_to_the_recorded_requirement_in_both_text_modes() {
    let value = unbound_input();
    let compact = execute_report(&value, &["--quiet", "--no-color"]);
    assert_eq!(compact.status.code(), Some(1), "{}", stderr(&compact));
    let compact = prose(&stdout(&compact));
    assert!(compact.contains("A declaration in package-lock.json requires demo ^1.0. The report could not link it to a locked copy."), "{compact}");
    assert_eq!(compact.matches("to a locked copy").count(), 1, "{compact}");
    assert!(
        !compact.contains("Upgrade search") && !compact.contains("unbound_request"),
        "{compact}"
    );
    let detailed = human_report(&value);
    assert!(
        detailed.contains("Upgrade search:")
            && detailed.contains("demo requires ^1.0 [package-lock.json]"),
        "{detailed}"
    );
    assert!(
        !detailed.contains("unbound_request") && !detailed.contains("unfamiliar reason"),
        "{detailed}"
    );
    let facts = json_report(&value);
    assert_eq!(
        facts["remediation"]["recommendations"][0]["search_details"][0]["reasons"],
        json!(["unbound_request"])
    );
}

#[test]
fn audit_search_default_combines_metadata_with_the_declaration_and_keeps_a_distinct_cap() {
    let mut value = unbound_input();
    value["remediation"]["recommendations"][0]["checks"]["parent_search"] = "limited".into();
    for cap in [false, true] {
        if cap {
            let record = &mut value["remediation"]["recommendations"][0];
            record["limitations"]
                .as_array_mut()
                .expect("limitations")
                .push("parent_candidate_limit".into());
            let coordinate = record["subject"].clone();
            record["search_details"]
                .as_array_mut()
                .expect("search details")
                .push(json!({
                    "kind": "stopped",
                    "stage": "domain_sampling",
                    "reason": "parent_candidate_limit",
                    "witness": {"coordinate": coordinate, "budget_scope": "local"}
                }));
        }
        let output = execute_report(&value, &["--quiet", "--no-color"]);
        assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
        let report = prose(&stdout(&output));
        assert!(
            report.contains("Missing dependency information limited the upgrade search, including a declaration in package-lock.json that requires demo ^1.0 and could not be linked to a locked copy."),
            "{report}"
        );
        assert_eq!(
            report.matches("linked to a locked copy").count(),
            1,
            "{report}"
        );
        assert!(!report.contains("metadata needed to check"), "{report}");
        assert!(!report.contains("could not finish checking"), "{report}");
        assert_eq!(
            report.contains("reached its limit for checking upgrades"),
            cap,
            "{report}"
        );
    }
}

#[test]
fn audit_search_supported_upgrade_keeps_its_reported_unbound_declaration() {
    let mut value = unbound_input();
    let record = &mut value["remediation"]["recommendations"][0];
    record["checks"]["requirements"] = "matched".into();
    record["checks"]["parent_search"] = "limited".into();
    record["changes"][0]["strategy"] = "upgrade".into();
    let report = compact_text(&value);
    assert!(
        report.contains("Upgrade: npm:demo 1.0.0 -> 1.1.1"),
        "{report}"
    );
    assert!(report.contains("A declaration in package-lock.json requires demo ^1.0. The report could not link it to a locked copy."), "{report}");
    assert!(
        !report.contains("The service lacked evidence")
            && !report.contains("Upgrade search example"),
        "{report}"
    );
}

#[test]
fn audit_search_labels_unbound_declaration_without_a_candidate() {
    let mut value = unbound_input();
    let record = &mut value["remediation"]["recommendations"][0];
    make_indeterminate(record);
    record["limitations"] = json!(["unbound_request"]);
    let report = compact_text(&value);
    let expected =
        "Upgrade search example — A declaration in package-lock.json requires demo ^1.0.";
    assert!(report.contains(expected), "{report}");
    let document = json_output(&execute_report(&value, &["--presentation-json", "--quiet"]));
    let summary = document["remediation"]["recommendations"][0]["compact_summary"]
        .as_str()
        .expect("compact summary");
    assert!(summary.contains(expected), "{summary}");
}

#[test]
fn audit_search_combined_declaration_stays_beside_its_candidate() {
    let mut value = unbound_input();
    let record = &mut value["remediation"]["recommendations"][0];
    record["checks"]["parent_search"] = "limited".into();
    let mut other = record.clone();
    other["checks"]["parent_search"] = "completed".into();
    other["changes"][0]["target_version"] = "1.2.0".into();
    other["limitations"] = json!([]);
    other["search_details"] = json!([]);
    value["remediation"]["recommendations"]
        .as_array_mut()
        .expect("alternatives")
        .push(other);
    let report = compact_text(&value);
    let first = report
        .find("Candidate: npm:demo 1.0.0 -> 1.1.1")
        .expect("first candidate");
    let declaration = report
        .find("Missing dependency information limited the upgrade search")
        .expect("declaration");
    let second = report
        .find("Candidate: npm:demo 1.0.0 -> 1.2.0")
        .expect("second candidate");
    assert!(first < declaration && declaration < second, "{report}");
}

#[test]
fn audit_search_default_keeps_the_generic_metadata_limit_without_a_concrete_declaration() {
    let mut value = unbound_input();
    let record = &mut value["remediation"]["recommendations"][0];
    record["checks"]["parent_search"] = "limited".into();
    record["search_detail_status"] = "not_retained".into();
    record["search_details"] = json!([]);
    record["limitations"] = json!([
        "unbound_request",
        "parent_evidence_incomplete",
        "parent_candidate_limit"
    ]);
    let other = record.clone();
    value["remediation"]["recommendations"]
        .as_array_mut()
        .expect("recommendations")
        .push(other);
    let output = execute_report(&value, &["--quiet", "--no-color"]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    let report = prose(&stdout(&output));
    assert_eq!(
        report
            .matches(
                "GitHits lacked evidence for some upgrades to packages that request this dependency"
            )
            .count(),
        1,
        "{report}"
    );
    assert_eq!(
        report
            .matches("reached its limit for checking upgrades")
            .count(),
        1,
        "{report}"
    );
    assert!(!report.contains("including a declaration"), "{report}");
}

#[test]
fn audit_search_compact_keeps_aggregate_and_losing_lookup_separate() {
    let mut value = input();
    let record = &mut value["remediation"]["recommendations"][0];
    record["checks"]["parent_search"] = "limited".into();
    record["limitations"] = json!(["assignment_limit", "parent_evidence_incomplete"]);
    record["search_details"][0]["reasons"] = json!(["exact_release_lookup_timed_out"]);
    record["search_details"][0]["witness"]["acquisition"] = "exact_release_lookup_timed_out".into();
    let mut blocker: Value =
        serde_json::from_slice(include_bytes!("../fixtures/audit/blocker.json")).expect("blocker");
    blocker["dependency_name"] = "demo".into();
    record["blockers"] = json!([blocker]);
    record["checks"]["requirements"] = "blocked".into();

    let candidate = json_output(&execute_report(&value, &["--json", "--quiet"]));
    assert_eq!(
        candidate["remediation"]["recommendations"][0]["checks"]["requirements"],
        "blocked"
    );
    let report = compact_text(&value);
    assert!(
        report.contains("express@5.1.0 requires demo ^0.7.1"),
        "{report}"
    );
    assert_search_limit_and_example(&report);

    make_indeterminate(&mut value["remediation"]["recommendations"][0]);
    assert_search_limit_and_example(&compact_text(&value));
    let document = json_output(&execute_report(&value, &["--presentation-json", "--quiet"]));
    let summary = document["remediation"]["recommendations"][0]["compact_summary"]
        .as_str()
        .expect("compact summary");
    assert_search_limit_and_example(summary);
}

#[test]
fn audit_search_prefers_the_displayed_candidate_and_requester() {
    let value = candidate_request_example_input();
    let report = compact_text(&value);
    let example = report
        .split_once("Upgrade search example — ")
        .expect("example")
        .1;
    assert!(
        example.starts_with("While checking npm:demo@1.1.1, the service could not verify whether this conditional requirement applies. express@5.1.0 requires demo ^0.7.1 [package-lock.json]."),
        "{report}"
    );

    for (field, different) in [
        ("/witness/request_checks/0/target/version", "1.1.0"),
        (
            "/witness/request_checks/0/clauses/0/request/owner/version",
            "5.0.0",
        ),
        (
            "/witness/request_checks/0/clauses/0/request/path",
            "other/package-lock.json",
        ),
        (
            "/witness/request_checks/0/clauses/0/request/kind",
            "development",
        ),
        (
            "/witness/request_checks/0/clauses/0/effective_membership/status",
            "matched",
        ),
        ("/reasons/0", "lookup_failed"),
        ("/operation", "request"),
    ] {
        let mut unrelated = value.clone();
        let detail = &mut unrelated["remediation"]["recommendations"][0]["search_details"][1];
        *detail.pointer_mut(field).expect("request field") = different.into();
        let report = compact_text(&unrelated);
        assert!(
            report.contains("Upgrade search example — Candidate npm:demo@1.2.0"),
            "{report}"
        );
    }

    let mut required = value;
    required["remediation"]["recommendations"][0]["search_details"][1]["witness"]["request_checks"]
        [0]["clauses"][0]["participation"]["status"] = "required".into();
    let report = compact_text(&required);
    assert!(report.contains("Upgrade search example — express@5.1.0 requires demo ^0.7.1 [package-lock.json]; requirement was not compared with npm:demo@1.1.1"), "{report}");
}

fn candidate_request_example_input() -> Value {
    let mut value = input();
    let record = &mut value["remediation"]["recommendations"][0];
    let alternatives: Value =
        serde_json::from_slice(include_bytes!("../fixtures/audit/added-dependencies.json"))
            .expect("earlier search obstacles");
    let mut blocker: Value =
        serde_json::from_slice(include_bytes!("../fixtures/audit/blocker.json")).expect("blocker");
    blocker["dependency_name"] = "demo".into();
    record["blockers"] = json!([blocker.clone()]);
    record["checks"]["requirements"] = "blocked".into();
    record["checks"]["parent_search"] = "limited".into();
    record["search_details"] = json!([
        alternatives["search_details"][0],
        unchecked_candidate_request(&blocker)
    ]);

    value
}

fn unchecked_candidate_request(request: &Value) -> Value {
    json!({
        "kind":"unavailable", "operation":"membership",
        "reasons":["native_applicability_not_checked"],
        "witness":{"request_checks":[{
            "owner":request["owner"], "path":request["path"], "dependency_name":request["dependency_name"],
            "target":{"registry":"npm","name":"demo","version":"1.1.1"},
            "result":"unchecked",
            "clauses":[{
                "request":request,
                "effective_membership":{"status":"unchecked","reason":"native_applicability_not_checked"},
                "participation":{"status":"conditional"}
            }]
        }]}
    })
}

#[test]
fn audit_search_combined_card_labels_obstacles_from_separate_alternatives() {
    let mut value = input();
    let record = &mut value["remediation"]["recommendations"][0];
    let mut candidate = record.clone();
    candidate["checks"]["requirements"] = "blocked".into();
    candidate["checks"]["parent_search"] = "limited".into();
    candidate["search_details"][0]["witness"]["coordinate"]["name"] = "other-parent".into();
    make_indeterminate(record);
    value["remediation"]["recommendations"]
        .as_array_mut()
        .expect("alternatives")
        .push(candidate);

    let output = execute_report(&value, &["--quiet", "--no-color"]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    let report = stdout(&output);
    let candidate = report.find("Candidate: npm:demo").expect("candidate");
    for package in ["example-parent", "other-parent"] {
        let label =
            format!("\n    Upgrade search example — Release metadata for npm:{package}@3.0.0");
        let at = report.find(&label).expect("labeled example");
        assert!(candidate < at, "{report}");
    }
}

fn make_indeterminate(record: &mut Value) {
    record["outcome"] = "indeterminate".into();
    record["changes"] = json!([]);
    record["blockers"] = json!([]);
    record["addressed_finding_refs"] = json!([]);
    record["remaining_finding_refs"] = json!([0]);
}

fn compact_text(value: &Value) -> String {
    let output = execute_report(value, &["--quiet", "--no-color"]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert!(output.stderr.is_empty(), "{:?}", stderr(&output));
    prose(&stdout(&output))
}

fn assert_search_limit_and_example(text: &str) {
    let limit = "The service reached its limit for checking combinations of dependency upgrades.";
    let evidence =
        "GitHits lacked evidence for some upgrades to packages that request this dependency.";
    let example = "Upgrade search example — Release metadata for npm:example-parent@3.0.0: the registry lookup timed out.";
    assert_eq!(text.matches(limit).count(), 1, "{text}");
    assert_eq!(text.matches(evidence).count(), 1, "{text}");
    assert_eq!(text.matches(example).count(), 1, "{text}");
    assert!(text.find(limit) < text.find(example), "{text}");
    assert!(text.find(evidence) < text.find(example), "{text}");
    assert!(!text.contains("exact_release_lookup_timed_out"), "{text}");
}

#[test]
fn audit_search_compact_leads_with_unresolved_title_and_known_request() {
    let mut value = input();
    value["findings"]["vulnerabilities"][0]["summary"] = "Demo is unmaintained\n".into();
    value["findings"]["vulnerabilities"][0]["fixed_in_versions"] = json!([]);
    let record = &mut value["remediation"]["recommendations"][0];
    let supported = record.clone();
    make_indeterminate(record);
    record["search_details"] = json!([
        {"kind":"future_kind"},
        {"kind":"unavailable","operation":"request","reasons":["request_binding_not_established"],
         "witness":{"request":{
            "owner":{"name":"example-parent","version":"2.0.0"}, "owner_role":"third_party",
            "path":"package-lock.json", "kind":"dependency", "dependency_name":"authored-alias",
            "requested_requirement":"^1", "requirement_status":"recorded", "basis":"lockfile"
         }}}
    ]);
    let report = compact_text(&value);
    let title = "Demo is unmaintained\\n";
    let request = "example-parent@2.0.0 requires authored-alias ^1 [package-lock.json]";
    let cause = "the service could not establish which dependency this requirement applies to";
    assert_eq!(report.matches(title).count(), 1, "{report}");
    assert!(
        report.contains(request) && report.contains(cause),
        "{report}"
    );
    assert!(report.find(title) < report.find(request), "{report}");
    assert!(
        !report.contains("cannot interpret")
            && !report.contains("request_binding_not_established")
            && !report.contains("Still unresolved: GHSA-demo"),
        "{report}"
    );
    let document = json_output(&execute_report(&value, &["--presentation-json", "--quiet"]));
    let summary = document["remediation"]["recommendations"][0]["compact_summary"]
        .as_str()
        .expect("compact summary");
    assert!(
        summary.contains(request) && summary.contains(cause),
        "{summary}"
    );
    value["remediation"]["recommendations"]
        .as_array_mut()
        .expect("alternatives")
        .push(supported);
    let report = compact_text(&value);
    assert!(
        report.contains("Upgrade: npm:demo 1.0.0 -> 1.1.1"),
        "{report}"
    );
    assert!(!report.contains(title), "{report}");
}

#[test]
fn audit_search_compact_explains_why_details_were_omitted() {
    let mut value = input();
    let record = &mut value["remediation"]["recommendations"][0];
    make_indeterminate(record);
    record["checks"]["parent_search"] = "limited".into();
    record["search_details"] = json!([]);
    record["search_detail_status"] = "not_retained".into();
    value["remediation"]["limits"]["reasons"] = json!(["output_limit"]);
    let report = compact_text(&value);
    assert!(
        report.contains("The report size limit left out detailed explanations for this search."),
        "{report}"
    );
    assert!(
        !report.contains("registry lookup") && !report.contains("output_limit"),
        "{report}"
    );
}

#[test]
fn audit_search_binary_explains_unchecked_new_dependency() {
    let root = repo();
    let archive = root.path().join("analysis.json");
    let mut saved: Value =
        serde_json::from_slice(include_bytes!("../fixtures/audit/analysis.json")).expect("archive");
    let record = &mut saved["producer_report"]["remediation"]["recommendations"][0];
    record["search_detail_status"] = "retained".into();
    let detail = json!({
        "kind": "unavailable",
        "operation": "boundary",
        "reasons": ["new_dependency_not_checked"],
        "witness": {}
    });
    record["search_details"] = json!([detail]);
    fs::write(&archive, serde_json::to_vec(&saved).expect("JSON")).expect("archive");

    let summary = "Dependency relationship: a new dependency was not checked.";
    let output = offline(&archive, &["--explain", "npm:demo@1.0.0", "--no-color"]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    let text = stdout(&output);
    assert!(prose(&text).contains(summary), "{text}");
    assert!(!text.contains("new_dependency_not_checked"), "{text}");

    let view = json_output(&offline(&archive, &["--presentation-json"]));
    assert_eq!(
        view["remediation"]["recommendations"][0]["search_explanations"][0]["summary"],
        summary
    );
    assert_eq!(
        view["audit"]["remediation"]["recommendations"][0]["search_details"][0],
        detail
    );
}
#[test]
fn audit_search_binary_malformed_evidence_preserves_existing_output() {
    let root = repo();
    let path = root.path().join("keep.json");
    fs::write(&path, "keep existing output").expect("output");
    let mut value = input();
    value["remediation"]["recommendations"][0]["search_details"][0]["reasons"] = json!([]);
    let mock = server(&serde_json::to_vec(&value).expect("report"));
    let output = run(
        root.path(),
        Some(&mock.origin()),
        &[
            "--presentation-json",
            "--output",
            path.to_str().expect("path"),
        ],
    );
    assert_eq!(output.status.code(), Some(3), "{}", stderr(&output));
    assert_eq!(output.stdout, [] as [u8; 0]);
    assert_eq!(
        fs::read_to_string(&path).expect("output"),
        "keep existing output"
    );
    assert_eq!(mock.requests().len(), 3);
    let archive = root.path().join("invalid-analysis.json");
    let mut saved: Value =
        serde_json::from_slice(include_bytes!("../fixtures/audit/analysis.json")).expect("archive");
    saved["producer_report"]["remediation"]["recommendations"][0]["search_detail_status"] =
        "retained".into();
    fs::write(&archive, serde_json::to_vec(&saved).expect("bytes")).expect("archive");
    let output = offline(
        &archive,
        &[
            "--presentation-json",
            "--output",
            path.to_str().expect("path"),
        ],
    );
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    assert_eq!(output.stdout, [] as [u8; 0]);
    assert_eq!(
        fs::read_to_string(path).expect("output"),
        "keep existing output"
    );
}

#[test]
fn audit_search_translates_verified_request_causes_on_candidates() {
    for (reason, cause) in [
        (
            "request_binding_not_established",
            "the service could not establish which dependency this requirement applies to",
        ),
        (
            "source_selector",
            "the service could not verify this requirement from package versions alone",
        ),
    ] {
        let mut value = input();
        let record = &mut value["remediation"]["recommendations"][0];
        let mut blocker: Value =
            serde_json::from_slice(include_bytes!("../fixtures/audit/blocker.json"))
                .expect("blocker");
        blocker["reason"] = reason.into();
        blocker["dependency_name"] = "demo".into();
        record["blockers"] = json!([blocker]);
        record["checks"]["requirements"] = "blocked".into();
        record["search_details"] = json!([]);
        record["search_detail_status"] = "not_retained".into();

        let report = compact_text(&value);
        assert!(
            report.contains("express@5.1.0 requires demo ^0.7.1 [package-lock.json]"),
            "{report}"
        );
        assert!(report.to_lowercase().contains(cause), "{report}");
        assert!(!report.contains("unfamiliar reason"), "{report}");
        assert!(!report.contains(reason), "{report}");
    }
}
