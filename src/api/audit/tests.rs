use super::*;

const NATIVE: &[u8] = include_bytes!("../../../tests/fixtures/audit/native-findings.json");

fn remove_projection_key(value: &mut serde_json::Value, path: &str, key: &str) {
    value
        .pointer_mut(path)
        .expect("projection object")
        .as_object_mut()
        .expect("object")
        .remove(key);
}

fn expected_projection(mut value: serde_json::Value) -> serde_json::Value {
    for key in ["schema_version", "notices", "future_marker"] {
        value.as_object_mut().expect("root object").remove(key);
    }
    remove_projection_key(&mut value, "/summary", "future_marker");
    remove_projection_key(
        &mut value,
        "/findings/vulnerabilities/0/coordinate",
        "future_marker",
    );
    remove_projection_key(
        &mut value,
        "/findings/vulnerabilities/0",
        "related_advisory_ids",
    );
    remove_projection_key(&mut value, "/findings/vulnerabilities/0", "matched_ranges");

    if let Some(remediation) = value.get_mut("remediation") {
        remove_projection_key(remediation, "/trace", "future_marker");
        remove_projection_key(remediation, "/trace/occurrences/0", "private_unused_id");
        remove_projection_key(remediation, "/limits", "memberships_checked");
    }
    value
}

fn serialize_projection(bytes: &[u8]) -> serde_json::Value {
    let report = Report::from_bytes(bytes).expect("native report");
    serde_json::to_value(&report.data).expect("serialized projection")
}

fn bundled_report() -> serde_json::Value {
    use serde_json::{Value, json};

    let mut report: Value = serde_json::from_slice(NATIVE).expect("native fixture");
    report["bundled"] = json!({
        "groups": [
            {
                "coordinate": {"name":"parent", "registry":"npm", "version":"1.0.0"},
                "platform":"future-platform",
                "artifact_path":"parent-1.0.0.tgz",
                "artifact_digest":"future-digest:abc123",
                "component":"runtime",
                "component_version":"9.1",
                "scope":"locked_artifact",
                "match_basis":"future-match-basis",
                "member_paths":["package/runtime.js"],
                "inputs":[{"path":"package-lock.json", "libc":["future-libc"]}],
                "advisory_ids":["GHSA-1111-2222-3333"],
                "advisory_count":1
            },
            {
                "coordinate": {"name":"parent", "registry":"npm", "version":"1.0.0"},
                "platform":"any",
                "artifact_path":"parent-1.0.0-universal.tgz",
                "artifact_digest":"sha256:abc123",
                "component":"runtime",
                "component_version":"9.1",
                "scope":"selected_component",
                "match_basis":"verified_nested_package",
                "member_paths":["package/runtime.js"],
                "component_observation_ids":["observation-1"],
                "advisory_ids":["GHSA-4444-5555-6666"],
                "advisory_count":1
            },
            {
                "coordinate": {"name":"parent", "registry":"npm", "version":"1.0.0"},
                "platform":"future-platform",
                "artifact_path":"parent-1.0.0-empty.tgz",
                "artifact_digest":"future-digest:empty",
                "component":"runtime",
                "component_version":"9.1",
                "scope":"future-scope",
                "match_basis":"future-match-basis",
                "member_paths":[],
                "inputs":[],
                "component_observation_ids":[],
                "advisory_ids":[],
                "advisory_count":0
            }
        ],
        "coverage": {
            "requested_platforms": null,
            "supported_platforms":["any", "future-platform"],
            "checked_artifacts":[{
                "coordinate":{"name":"parent", "registry":"npm", "version":"1.0.0"},
                "platform":"future-platform",
                "artifact_path":"parent-1.0.0.tgz",
                "artifact_digest":"future-digest:abc123",
                "status":"future-coverage-status"
            }],
            "unchecked_formats":["future-lock-format"],
            "gaps":[{
                "coordinate":{"name":"parent", "registry":"npm", "version":"1.0.0"},
                "artifact_path":"parent-1.0.0-missing.tgz",
                "check":"archive-analysis",
                "reason":"future-gap-reason",
                "message":"Archive analysis is incomplete.",
                "next_step":"Check the archive again.",
                "retry_at":null
            }]
        }
    });
    report["bundled"]["future_marker"] = json!(true);
    report["bundled"]["groups"][0]["future_marker"] = json!("ignored");
    report["bundled"]["coverage"]["future_marker"] = json!("ignored");
    report["bundled"]["coverage"]["gaps"][0]["future_marker"] = json!("ignored");
    report
}

fn without_additive_bundle_fields(mut bundled: serde_json::Value) -> serde_json::Value {
    bundled
        .as_object_mut()
        .expect("bundled object")
        .remove("future_marker");
    bundled["groups"][0]
        .as_object_mut()
        .expect("group object")
        .remove("future_marker");
    bundled["coverage"]
        .as_object_mut()
        .expect("coverage object")
        .remove("future_marker");
    bundled["coverage"]["gaps"][0]
        .as_object_mut()
        .expect("gap object")
        .remove("future_marker");
    bundled
}

#[test]
fn bundled_wire_facts_round_trip() {
    use serde_json::json;

    let original = bundled_report();
    let serialized = serialize_projection(&serde_json::to_vec(&original).expect("report JSON"));
    assert_eq!(
        serialized["bundled"],
        without_additive_bundle_fields(original["bundled"].clone())
    );
    assert!(serialize_projection(NATIVE).get("bundled").is_none());

    let mut empty_groups = original;
    empty_groups["bundled"]["groups"] = json!([]);
    let empty_projection =
        serialize_projection(&serde_json::to_vec(&empty_groups).expect("report JSON"));
    assert_eq!(empty_projection["bundled"]["groups"], json!([]));
}

#[test]
fn bundled_wire_required_nullable_fields_must_be_present() {
    let original = bundled_report();
    for (parent, field) in [
        ("/bundled/coverage", "requested_platforms"),
        ("/bundled/coverage/gaps/0", "retry_at"),
    ] {
        let mut missing_required_nullable = original.clone();
        missing_required_nullable
            .pointer_mut(parent)
            .expect("field parent")
            .as_object_mut()
            .expect("object")
            .remove(field);
        assert!(
            Report::from_bytes(
                &serde_json::to_vec(&missing_required_nullable).expect("report JSON")
            )
            .is_err()
        );
    }
}

#[test]
fn audit_selected_request_checks_preserve_wire_presence_and_validation() {
    use serde_json::{Value, json};

    let mut report: Value =
        serde_json::from_slice(include_bytes!("../../../tests/fixtures/audit/graph.json"))
            .expect("graph");
    let witness: Value = serde_json::from_slice(include_bytes!(
        "../../../tests/fixtures/audit/search-witness.json"
    ))
    .expect("witness");
    let project = |input: &Value| {
        serialize_projection(&serde_json::to_vec(input).expect("report"))["remediation"]
            ["recommendations"][0]
            .clone()
    };
    let key = "/remediation/recommendations/0/request_checks";
    assert!(project(&report).get("request_checks").is_none());
    report["remediation"]["recommendations"][0]["request_checks"] = json!([]);
    assert_eq!(project(&report)["request_checks"], json!([]));

    *report.pointer_mut(key).expect("checks") = witness["request_checks"].clone();
    assert_eq!(
        project(&report)["request_checks"],
        witness["request_checks"]
    );
    let check = &mut report.pointer_mut(key).expect("checks")[0];
    check["result"] = json!("future_result");
    check["clauses"][0]["binding"] = json!("bound");
    check["clauses"][0]["declaration_capture"] = json!("complete");
    check["clauses"][0]["unused_detail"] = json!(true);
    let projected = &project(&report)["request_checks"][0];
    assert_eq!(projected["result"], "future_result");
    let clause = &projected["clauses"][0];
    assert_eq!(clause["binding"], "bound");
    assert_eq!(clause["declaration_capture"], "complete");
    assert!(clause.get("unused_detail").is_none());

    report.pointer_mut(key).expect("checks")[0]["clauses"][0]["effective_membership"] =
        json!({"status":"unchecked"});
    assert!(Report::from_bytes(&serde_json::to_vec(&report).expect("report")).is_err());
}

#[test]
fn audit_saved_wire_projection_round_trips() {
    let remediation: serde_json::Value = serde_json::from_slice(include_bytes!(
        "../../../tests/fixtures/audit/remediation.json"
    ))
    .expect("remediation fixture");
    let mut original: serde_json::Value = serde_json::from_slice(NATIVE).expect("native fixture");
    original["remediation"] = remediation;
    original["future_marker"] = serde_json::json!({"ignored": true});
    original["summary"]["future_marker"] = serde_json::json!("ignored");
    original["findings"]["vulnerabilities"][0]["coordinate"]["future_marker"] =
        serde_json::json!("ignored");
    original["remediation"]["trace"]["future_marker"] = serde_json::json!("ignored");

    let expected = expected_projection(original.clone());
    let serialized = serialize_projection(
        &serde_json::to_vec(&original).expect("encoded native report with remediation"),
    );
    assert_eq!(serialized, expected);
    for path in [
        "/findings/duplicates/0/versions/1/origins/0/requested_requirement",
        "/findings/duplicates/0/versions/0/origins/0/requester/version",
        "/unknowns/resolution/0/name",
        "/unknowns/excluded_dependencies/0/version",
    ] {
        assert_eq!(
            serialized.pointer(path),
            Some(&serde_json::Value::Null),
            "{path}"
        );
    }
    for path in [
        "/findings/duplicates/0/versions/0/origins/0/attribution_basis",
        "/unknowns/resolution/0/required_path",
        "/remediation/recommendations/0/search_domain",
    ] {
        assert!(serialized.pointer(path).is_none(), "{path}");
    }

    let mut envelope = serialized.clone();
    envelope["schema_version"] = serde_json::json!(3);
    let second_projection = serialize_projection(
        &serde_json::to_vec(&envelope).expect("encoded serialized projection"),
    );
    assert_eq!(second_projection, serialized);

    let mut without_remediation: serde_json::Value =
        serde_json::from_slice(NATIVE).expect("native fixture without remediation");
    without_remediation["future_marker"] = serde_json::json!("ignored");
    without_remediation["summary"]["future_marker"] = serde_json::json!("ignored");
    without_remediation["findings"]["vulnerabilities"][0]["coordinate"]["future_marker"] =
        serde_json::json!("ignored");
    let expected_without_remediation = expected_projection(without_remediation.clone());
    let serialized_without_remediation = serialize_projection(
        &serde_json::to_vec(&without_remediation)
            .expect("encoded native report without remediation"),
    );
    assert_eq!(serialized_without_remediation, expected_without_remediation);
    assert!(serialized_without_remediation.get("remediation").is_none());
    let mut without_remediation_envelope = serialized_without_remediation.clone();
    without_remediation_envelope["schema_version"] = serde_json::json!(3);
    let second_without_remediation_projection = serialize_projection(
        &serde_json::to_vec(&without_remediation_envelope)
            .expect("encoded projection without remediation"),
    );
    assert_eq!(
        second_without_remediation_projection,
        serialized_without_remediation
    );
}

#[test]
fn audit_remediation_rejects_malformed_consumed_fields() {
    let remediation: serde_json::Value = serde_json::from_slice(include_bytes!(
        "../../../tests/fixtures/audit/remediation.json"
    ))
    .expect("remediation fixture");
    for (path, invalid) in [
        ("", serde_json::Value::Null),
        ("/recommendations/0/checks", serde_json::json!([])),
        ("/recommendations/0/finding_refs", serde_json::json!(["0"])),
        ("/trace/status", serde_json::json!(7)),
    ] {
        let mut v: serde_json::Value = serde_json::from_slice(NATIVE).expect("base");
        v["remediation"] = remediation.clone();
        *v["remediation"].pointer_mut(path).expect("path") = invalid;
        assert!(
            Report::from_bytes(&serde_json::to_vec(&v).expect("json")).is_err(),
            "{path}"
        );
    }
}

#[test]
fn audit_remediation_required_fields_and_optional_nulls_fail_closed() {
    let data: serde_json::Value = serde_json::from_slice(include_bytes!(
        "../../../tests/fixtures/audit/remediation.json"
    ))
    .expect("fixture");
    for (path, field) in [
        ("", "status"),
        ("", "recommendations"),
        ("", "trace"),
        ("", "limits"),
        ("/recommendations/0", "subject"),
        ("/recommendations/0", "finding_refs"),
        ("/recommendations/0", "changes"),
        ("/recommendations/0", "blockers"),
        ("/recommendations/0", "checks"),
        ("/recommendations/0", "remaining_finding_refs"),
        ("/recommendations/0/checks", "native_resolution"),
        ("/recommendations/0/changes/0", "strategy"),
        ("/trace", "status"),
        ("/limits", "omitted_occurrences"),
    ] {
        let mut v: serde_json::Value = serde_json::from_slice(NATIVE).expect("base");
        v["remediation"] = data.clone();
        v["remediation"]
            .pointer_mut(path)
            .expect("path")
            .as_object_mut()
            .expect("object")
            .remove(field);
        assert!(
            Report::from_bytes(&serde_json::to_vec(&v).expect("json")).is_err(),
            "{path}/{field}"
        );
    }
    for path in [
        "/recommendations/0/search_domain",
        "/recommendations/0/changes/0/availability_source",
        "/recommendations/0/changes/0/prerelease_target",
    ] {
        let mut v: serde_json::Value = serde_json::from_slice(NATIVE).expect("base");
        v["remediation"] = data.clone();
        let (parent, field) = path.rsplit_once('/').expect("path");
        v["remediation"].pointer_mut(parent).expect("parent")[field] = serde_json::Value::Null;
        assert!(
            Report::from_bytes(&serde_json::to_vec(&v).expect("json")).is_err(),
            "{path}"
        );
    }
}

#[test]
fn audit_native_fixture_decodes_current_contract() {
    let report = Report::from_bytes(NATIVE).expect("native fixture");
    assert_eq!(report.data.summary.lifecycle, Some(1));
    let lifecycle = report.data.lifecycle.as_ref().expect("native lifecycle");
    assert_eq!(lifecycle.findings[0].kind, "deprecated");
    assert_eq!(
        lifecycle.findings[0].observations[0].affected[0]
            .coordinate
            .name,
        "demo"
    );
    assert!(
        crate::audit::assess(&report, &crate::config::Audit::default())
            .unverified
            .is_empty()
    );
}

#[test]
fn audit_native_unsupported_and_malformed_versions_fail_closed() {
    for version in [0, 1, 2, 6, u64::MAX] {
        let bytes = serde_json::to_vec(
            &serde_json::json!({"schema_version":version,"opaque":"must not escape"}),
        )
        .expect("JSON");
        let error = Report::from_bytes(&bytes).expect_err("unsupported");
        assert!(
            matches!(error, ApiError::UnsupportedAuditVersion { version: actual, .. } if actual == version)
        );
        assert!(error.to_string().contains("requires version 5"));
        assert!(!error.to_string().contains("must not escape"));
    }
    for bytes in [
        b"{}".as_slice(),
        br#"{"schema_version":-1}"#,
        br#"{"schema_version":"3"}"#,
        br#"{"schema_version":3}"#,
        b"[1]",
    ] {
        assert!(Report::from_bytes(bytes).is_err());
    }
}

#[test]
fn audit_objects_reject_positional_arrays_and_accept_additional_fields() {
    let mut value: serde_json::Value = serde_json::from_slice(NATIVE).expect("fixture");
    value["lifecycle"]["findings"][0]["observations"][0]["affected"][0]["coordinate"] =
        serde_json::json!(["demo", "npm", "1.0.0"]);
    assert!(Report::from_bytes(&serde_json::to_vec(&value).expect("JSON")).is_err());
    let mut value: serde_json::Value = serde_json::from_slice(NATIVE).expect("fixture");
    value["lifecycle"]["findings"][0]["new_metadata"] = serde_json::json!({"do_not_forward":true});
    value["lifecycle"]["findings"][0]["kind"] = "future_kind".into();
    let report =
        Report::from_bytes(&serde_json::to_vec(&value).expect("JSON")).expect("open vocabulary");
    assert!(
        crate::audit::assess(&report, &crate::config::Audit::default())
            .unverified
            .is_empty()
    );
    let projected = serde_json::to_value(&report.data).expect("projection");
    assert_eq!(projected["lifecycle"]["findings"][0]["kind"], "future_kind");
    assert!(
        projected["lifecycle"]["findings"][0]
            .get("new_metadata")
            .is_none()
    );
}

#[test]
fn audit_report_consumes_compact_fields_and_requires_nullable_slots() {
    let report = Report::from_bytes(NATIVE).expect("native");
    assert_eq!(
        report.data.findings.duplicates[0].versions[0].origins[0]
            .requested_requirement
            .as_deref(),
        Some("^1.0.0")
    );
    for (path, field) in [
        ("/findings/vulnerabilities/0", "summary"),
        ("/findings/vulnerabilities/0", "severity_score"),
        ("/findings/duplicates/0/versions/0/origins/0", "requester"),
        (
            "/findings/duplicates/0/versions/0/origins/0",
            "requested_requirement",
        ),
        (
            "/findings/duplicates/0/versions/0/origins/0/requester",
            "version",
        ),
        ("/lifecycle/findings/0", "version"),
        ("/lifecycle/findings/0/observations/0", "reason"),
        ("/lifecycle/findings/0/observations/0", "replacement"),
        ("/lifecycle/findings/0/observations/0", "source_version"),
        ("/lifecycle/findings/0/observations/0", "observed_at"),
        ("/unknowns/resolution/0", "name"),
        ("/unknowns/excluded_dependencies/0", "version"),
    ] {
        let mut v: serde_json::Value = serde_json::from_slice(NATIVE).expect("fixture");
        v.pointer_mut(path)
            .expect("path")
            .as_object_mut()
            .expect("object")
            .remove(field);
        assert!(
            Report::from_bytes(&serde_json::to_vec(&v).expect("json")).is_err(),
            "{path}/{field}"
        );
    }
}

#[test]
fn audit_report_rejects_wrong_containers_without_closing_additive_vocabulary() {
    for path in [
        "/summary",
        "/findings",
        "/coverage",
        "/unknowns",
        "/lifecycle",
        "/lifecycle/findings/0",
        "/lifecycle/findings/0/observations/0",
        "/lifecycle/coverage/deprecation",
        "/findings/duplicates/0/versions/0/origins/0/requester",
    ] {
        let mut v: serde_json::Value = serde_json::from_slice(NATIVE).expect("fixture");
        *v.pointer_mut(path).expect("path") = serde_json::json!([]);
        assert!(
            Report::from_bytes(&serde_json::to_vec(&v).expect("json")).is_err(),
            "{path}"
        );
    }
    let mut v: serde_json::Value = serde_json::from_slice(NATIVE).expect("fixture");
    v["findings"]["duplicates"][0]["versions"][0]["origins"][0]["status"] = "future_origin".into();
    v["findings"]["outdated"][0]["change_type"] = "future_delta".into();
    v["future_inventory"] = serde_json::json!({"native_id":"must not escape"});
    let report = Report::from_bytes(&serde_json::to_vec(&v).expect("json")).expect("open fields");
    assert!(
        crate::audit::assess(&report, &crate::config::Audit::default())
            .unverified
            .is_empty(),
        "{:?}",
        crate::audit::assess(&report, &crate::config::Audit::default()).unverified
    );
}

#[test]
fn audit_report_optional_attribution_basis_rejects_wrong_types() {
    for basis in [
        serde_json::json!(7),
        serde_json::json!(true),
        serde_json::json!([]),
        serde_json::json!({}),
    ] {
        let mut value: serde_json::Value = serde_json::from_slice(NATIVE).expect("fixture");
        value["findings"]["duplicates"][0]["versions"][0]["origins"][0]["attribution_basis"] =
            basis;
        assert!(Report::from_bytes(&serde_json::to_vec(&value).expect("json")).is_err());
    }
}

#[test]
fn audit_report_required_path_rejects_wrong_types() {
    for invalid in [
        serde_json::json!(7),
        serde_json::json!(true),
        serde_json::json!([]),
        serde_json::json!({}),
    ] {
        let mut value: serde_json::Value = serde_json::from_slice(NATIVE).expect("fixture");
        value["unknowns"]["resolution"] = serde_json::json!([{"path":"Cargo.toml","name":null,"reason":"required_input_not_supplied","required_path":invalid}]);
        assert!(Report::from_bytes(&serde_json::to_vec(&value).expect("json")).is_err());
    }
}

#[test]
fn audit_native_facet_fields_are_required_and_correctly_typed() {
    for (field, invalid) in [
        ("not_applicable_count", serde_json::Value::Null),
        ("not_applicable_count", serde_json::json!(-1)),
        ("not_applicable_count", serde_json::json!("2")),
        ("not_applicable_registries", serde_json::Value::Null),
        ("not_applicable_registries", serde_json::json!({})),
        ("not_applicable_registries", serde_json::json!([1])),
    ] {
        let mut value = crate::test_support::audit::pypi_not_applicable();
        value["lifecycle"]["coverage"]["deprecation"][field] = invalid;
        assert!(Report::from_bytes(&serde_json::to_vec(&value).expect("JSON")).is_err());
    }
    for field in [
        "not_applicable_count",
        "not_applicable_registries",
        "unknown_count",
    ] {
        let mut value = crate::test_support::audit::pypi_not_applicable();
        value["lifecycle"]["coverage"]["deprecation"]
            .as_object_mut()
            .expect("facet")
            .remove(field);
        assert!(Report::from_bytes(&serde_json::to_vec(&value).expect("JSON")).is_err());
    }
}

#[test]
fn audit_native_keeps_compact_reports_out_of_the_live_job_path() {
    let v4 = include_bytes!("../../../tests/fixtures/audit/go-remediation-v4.json");
    assert!(Report::from_bytes(v4).is_ok());
    assert!(matches!(
        Report::from_job(v4, 0),
        Err(ApiError::UnsupportedAuditVersion { version: 4, .. })
    ));
}
