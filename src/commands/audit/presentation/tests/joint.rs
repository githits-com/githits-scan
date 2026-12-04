use super::*;

fn joint_report() -> Value {
    let mut report: Value = serde_json::from_slice(include_bytes!(
        "../../../../../tests/fixtures/audit/graph.json"
    ))
    .expect("graph");
    let check: Value = serde_json::from_slice(include_bytes!(
        "../../../../../tests/fixtures/audit/joint-request-check.json"
    ))
    .expect("request check");
    report["remediation"]["recommendations"][0]["request_checks"] = json!([check]);
    report
}

#[test]
fn audit_joint_request_check_needs_exact_required_source_local_evidence() {
    let valid = joint_report();
    assert_eq!(plan(&project(&valid)).checked_together.len(), 1);
    let root = "/remediation/recommendations/0";
    let row = "request_checks/0";
    let clause = "request_checks/0/clauses/0";
    for (field, replacement) in [
        (format!("{row}/result"), json!("blocked")),
        (format!("{row}/result"), json!("future_result")),
        (format!("{row}/owner/version"), Value::Null),
        (format!("{row}/target/registry"), json!("other")),
        (format!("{clause}/request/basis"), json!("lockfile")),
        (format!("{clause}/request/owner/version"), json!("2.0.0")),
        (format!("{clause}/request/owner_role"), json!("project")),
        (
            format!("{clause}/request/path"),
            json!("other/package-lock.json"),
        ),
        (
            format!("{clause}/request/requirement_status"),
            json!("withheld"),
        ),
        (format!("{clause}/binding"), json!("possible")),
        (format!("{clause}/declaration_capture"), json!("incomplete")),
        (
            format!("{clause}/participation/status"),
            json!("conditional"),
        ),
        (
            format!("{clause}/effective_membership"),
            json!({"status":"unchecked", "reason":"request_binding_not_established"}),
        ),
        (
            format!("{clause}/effective_membership/strength"),
            json!("preference"),
        ),
        ("changes/0/target_version".into(), json!("1.1.2")),
        ("changes/1/target_version".into(), json!("2.2.0")),
        ("changes/0/paths".into(), json!(["other/package-lock.json"])),
    ] {
        let mut report = valid.clone();
        *report
            .pointer_mut(&format!("{root}/{field}"))
            .expect("test field") = replacement;
        assert!(
            plan(&project(&report)).checked_together.is_empty(),
            "{field}"
        );
    }
    for field in ["binding", "declaration_capture"] {
        let mut report = valid.clone();
        report
            .pointer_mut(&format!("{root}/{clause}"))
            .and_then(Value::as_object_mut)
            .expect("clause")
            .remove(field);
        assert!(
            plan(&project(&report)).checked_together.is_empty(),
            "{field}"
        );
    }
    let mut ambiguous = valid;
    let changes = ambiguous
        .pointer_mut(&format!("{root}/changes"))
        .and_then(Value::as_array_mut)
        .expect("changes");
    let mut other_requester = changes[1].clone();
    other_requester["registry"] = json!("other");
    changes.push(other_requester);
    assert_eq!(
        plan(&project(&ambiguous)).checked_together,
        Vec::<String>::new()
    );
}

#[test]
fn audit_joint_request_check_keeps_distinct_ranges_and_paths() {
    let mut report = joint_report();
    let trace = &mut report["remediation"]["trace"]["occurrences"];
    let mut second_copy = trace[0].clone();
    second_copy["coordinate"]["version"] = json!("1.0.1");
    let occurrences = trace.as_array_mut().expect("occurrences");
    let second_index = occurrences.len();
    occurrences.push(second_copy);
    let record = &mut report["remediation"]["recommendations"][0];
    let changes = record["changes"].as_array_mut().expect("changes");
    let mut second_change = changes[0].clone();
    second_change["from_version"] = json!("1.0.1");
    second_change["occurrence_refs"] = json!([second_index]);
    changes.push(second_change);
    for change in record["changes"].as_array_mut().expect("changes") {
        change["paths"] = json!(["package-lock.json", "other/package-lock.json"]);
    }
    let check = record["request_checks"][0].clone();
    let mut same_path = check.clone();
    same_path["clauses"][0]["request"]["requested_requirement"] = json!(">=1.1.0");
    let mut other_path = check.clone();
    other_path["path"] = json!("other/package-lock.json");
    other_path["clauses"][0]["request"]["path"] = json!("other/package-lock.json");
    let checks = json!([check, check, same_path, other_path]);
    record["request_checks"] = checks.clone();
    let view = project(&report);
    let plan = plan(&view);
    assert_eq!(plan.checked_together.len(), 3);
    assert!(plan.checked_together[1].contains("requires alias >=1.1.0"));
    assert!(plan.checked_together[2].ends_with("[other/package-lock.json]."));
    assert_eq!(
        serde_json::to_value(view).expect("audit facts")["remediation"]["recommendations"][0]["request_checks"],
        checks
    );
}

#[test]
fn audit_joint_request_check_explains_incomplete_comparison_with_its_source() {
    let mut report = joint_report();
    let record = &mut report["remediation"]["recommendations"][0];
    record["checks"]["deprecated_target"] = json!(false);
    record["changes"][1]["deprecated_target"] = json!(false);
    let initial = serde_json::to_value(Document::new(&project(&report))).expect("presentation");
    assert_eq!(
        initial["remediation"]["recommendations"][0]["details_recommended"],
        false
    );
    let check = &mut report["remediation"]["recommendations"][0]["request_checks"][0];
    check["result"] = json!("unchecked");
    let clause = &mut check["clauses"][0];
    clause["binding"] = json!("possible");
    clause["declaration_capture"] = json!("incomplete");
    clause["participation"]["status"] = json!("conditional");
    clause["effective_membership"] = json!({
        "status":"unchecked", "reason":"request_binding_not_established",
    });
    let checks = &mut report["remediation"]["recommendations"][0]["request_checks"];
    let duplicate = checks[0].clone();
    checks.as_array_mut().expect("checks").push(duplicate);
    let view = project(&report);
    let plan = plan(&view);
    assert_eq!(plan.checked_together, Vec::<String>::new());
    let details = plan.checks.join("\n");
    assert_eq!(
        details
            .matches("npm:demo@1.1.1 [package-lock.json]")
            .count(),
        1
    );
    assert!(details.contains("parent@2.1.0 requires alias ^1.1.0 [package-lock.json]"));
    assert_eq!(
        details
            .matches("could not establish which dependency")
            .count(),
        1
    );
    assert!(details.contains("conditional request"));
    assert!(details.contains("dependency declarations for this request are incomplete"));
    assert!(!details.contains("request_binding_not_established"));
    let document = serde_json::to_value(Document::new(&view)).expect("presentation");
    assert_eq!(
        document["remediation"]["recommendations"][0]["details_recommended"],
        true
    );
    assert_eq!(
        document["audit"]["remediation"]["recommendations"][0]["request_checks"],
        report["remediation"]["recommendations"][0]["request_checks"]
    );
}

#[test]
fn audit_joint_request_check_uses_check_name_then_canonical_name_when_request_unnamed() {
    let mut report = joint_report();
    report["remediation"]["recommendations"][0]["request_checks"][0]["clauses"][0]["request"]
        .as_object_mut()
        .expect("request")
        .remove("dependency_name");
    let view = project(&report);
    assert!(plan(&view).checked_together[0].contains("requires alias ^1.1.0"));
    report["remediation"]["recommendations"][0]["request_checks"][0]["dependency_name"] =
        Value::Null;
    assert!(plan(&project(&report)).checked_together[0].contains("requires demo ^1.1.0"));
}

#[test]
fn audit_joint_request_check_only_collapses_matching_replacement_evidence() {
    let mut report = joint_report();
    let reasons: Vec<Value> = serde_json::from_slice(include_bytes!(
        "../../../../../tests/fixtures/audit/change-reasons.json"
    ))
    .expect("reasons");
    let mut reason = reasons[1].clone();
    let mut distinct = reason["replacement_requests"][0].clone();
    distinct["requested_requirement"] = json!("~1.1.1");
    reason["replacement_requests"]
        .as_array_mut()
        .expect("requests")
        .push(distinct);
    report["remediation"]["recommendations"][0]["changes"][1]["reasons"] = json!([reason]);
    let plan = plan(&project(&report));
    let explanation = &plan.changes[1].reasons[0];
    assert!(explanation.summary.contains("accepts npm:demo@1.1.1"));
    assert_eq!(plan.checked_together.len(), 1);
    assert_eq!(
        explanation.evidence,
        [
            "original request: parent@2.0.0 requires alias <1.1 [package-lock.json]",
            "replacement request: parent@2.1.0 requires alias ~1.1.1 [package-lock.json]",
        ]
    );
}
