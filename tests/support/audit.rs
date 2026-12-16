//! Minimal authored native audit evidence, shared by pure and binary regressions.

/// Source-qualified findings, common evidence gaps and useful duplicate origins.
pub fn findings() -> serde_json::Value {
    serde_json::from_slice(include_bytes!("../fixtures/audit/native-findings.json"))
        .expect("native fixture")
}

/// Acknowledge the default release age on a fixture used as an online result.
pub fn acknowledge_default_release_age(report: &mut serde_json::Value) {
    report["minimum_release_age_days"] = 3.into();
}

/// Pair a native lifecycle fixture with compact decisions for a live job result.
/// Substantive legacy blocker or search evidence needs a historical replay test.
pub fn combined(mut report: serde_json::Value) -> serde_json::Value {
    use serde_json::json;

    assert_eq!(report["schema_version"], 3);
    report["schema_version"] = 6.into();
    if let Some(lifecycle) = report["lifecycle"].as_object_mut() {
        lifecycle.insert("upstream_support".into(), json!([]));
    }
    let status = if report["findings"]["vulnerabilities"] == json!([]) {
        "not_needed"
    } else {
        "not_assessed"
    };
    let remediation = report.as_object_mut().expect("native report object")
        .entry("remediation").or_insert_with(|| json!({
            "status":status,"recommendations":[],
            "trace":{"status":"not_retained","occurrences":[],"relations":[]},
            "limits":{"reasons":[],"omitted_recommendations":0,"omitted_occurrences":0,"omitted_relations":0}
        }));
    let Some(remediation) = remediation.as_object_mut() else {
        return report;
    };
    remediation
        .entry("path_explanations")
        .or_insert_with(|| json!([]));
    remediation
        .entry("scope_causes")
        .or_insert_with(|| json!([]));
    if let Some(limits) = remediation
        .get_mut("limits")
        .and_then(serde_json::Value::as_object_mut)
    {
        for field in ["omitted_path_explanations", "omitted_scope_causes"] {
            limits.entry(field).or_insert_with(|| 0.into());
        }
    }
    for recommendation in remediation
        .get_mut("recommendations")
        .and_then(serde_json::Value::as_array_mut)
        .into_iter()
        .flatten()
        .filter_map(serde_json::Value::as_object_mut)
    {
        if recommendation.get("blockers") == Some(&json!([])) {
            recommendation.remove("blockers");
        }
        recommendation.entry("causes").or_insert_with(|| json!([]));
    }
    report
}

/// Synthetic archive variants with independent lockfile and observation bindings.
pub fn bundled() -> serde_json::Value {
    serde_json::from_slice(include_bytes!("../fixtures/audit/bundled.json"))
        .expect("bundled fixture")
}

/// Combine an existing native warning with synthetic compact decisions for its advisory.
pub fn combined_decisions() -> serde_json::Value {
    use serde_json::json;

    let mut report = findings();
    report["remediation"] =
        serde_json::from_slice(include_bytes!("../fixtures/audit/remediation.json"))
            .expect("remediation fixture");
    let mut report = combined(report);
    let subject = report["findings"]["vulnerabilities"][0]["coordinate"].clone();
    let changes = |target: &str| json!([{"coordinate":subject,"target_version":target,"paths":["package-lock.json"]}]);
    report["remediation"]["status"] = "limited".into();
    report["remediation"]["path_explanations"] = json!([
        {"finding_refs":[0],"changes":changes("2.0.0"),"state":"blocked", "causes":[{
            "kind":"blocker","operation":"request","reason":"required_request_excludes_target","next_action":"review_requirement",
            "witness":{"owner":{"name":"example-parent","version":"1.0.0"},"owner_role":"third_party",
                "path":"package-lock.json","kind":"prod","dependency_name":"demo","requested_requirement":"<2",
                "requirement_status":"recorded","basis":"exact_parent","context":{},"declaration_ref":null,"occurrence_refs":[]}
        }]},
        {"finding_refs":[0],"changes":changes("1.2.0"),"state":"unverified","causes":[{
            "kind":"unavailable","operation":"release","reason":"version_not_found","next_action":"none_available",
            "witness":{"coordinate":subject}
        }]}
    ]);
    report["remediation"]["scope_causes"] = json!([{
        "scope":{"finding_refs":[0]}, "cause":{
            "kind":"stopped","operation":"candidate_search","reason":"candidate_limit",
            "witness":{"used":4,"allowed":4,"paths":["package-lock.json"]},"next_action":"none_available"
        }
    }]);
    report["remediation"]["limits"]["omitted_path_explanations"] = 1.into();
    report
}

/// Exact native facet accounting for an authored set of selected coordinates.
pub fn facet(
    n: u64,
    checked: u64,
    unknown: u64,
    uncollected: u64,
    na: u64,
    registry: &str,
) -> serde_json::Value {
    serde_json::json!({"candidates_count":n,"checked_count":checked,"unknown_count":unknown,
        "not_collected_count":uncollected,"not_collected_registries":if uncollected==0 {vec![]} else {vec![registry]},
        "not_applicable_count":na,"not_applicable_registries":if na==0 {vec![]} else {vec![registry]}})
}

/// Complete available evidence without findings; normal collection limits remain explicit.
pub fn clean() -> serde_json::Value {
    let mut v = findings();
    for name in ["vulnerabilities", "outdated", "duplicates"] {
        v["findings"][name] = serde_json::json!([]);
    }
    for name in [
        "vulnerabilities",
        "metadata",
        "sources",
        "resolution",
        "excluded_dependencies",
    ] {
        v["unknowns"][name] = serde_json::json!([]);
    }
    for name in ["vulnerabilities", "outdated"] {
        v["coverage"][name]["checked_count"] = 2.into();
        v["coverage"][name]["unknown_count"] = 0.into();
    }
    for (name, n) in v["summary"].as_object_mut().expect("summary") {
        if name != "dependencies" {
            *n = 0.into();
        }
    }
    v["lifecycle"]["findings"] = serde_json::json!([]);
    v["lifecycle"]["unknowns"] = serde_json::json!([]);
    v["lifecycle"]["coverage"]["deprecation"] = facet(2, 2, 0, 0, 0, "npm");
    v
}

/// A genuine unsupported advisory outcome; lifecycle collection limits are independent.
pub fn unsupported() -> serde_json::Value {
    let mut v = clean();
    v["coverage"]["vulnerabilities"]["checked_count"] = 1.into();
    v["coverage"]["vulnerabilities"]["unsupported_count"] = 1.into();
    v["coverage"]["vulnerabilities"]["unsupported_registries"] = serde_json::json!(["zig"]);
    v["unknowns"]["vulnerabilities"] = serde_json::json!([{
        "coordinate":{"registry":"zig","name":"demo","version":"1.0.0"},
        "paths":["module/build.zig.zon"],"check":"vulnerabilities","status":"unsupported","reasons":[],"advisory_ids":[]}]);
    v["summary"]["incomplete_checks"] = 1.into();
    v["lifecycle"]["coverage"]["deprecation"] = facet(2, 1, 0, 1, 0, "zig");
    for name in ["withdrawal", "registry_archival", "repository_archival"] {
        v["lifecycle"]["coverage"][name]["not_collected_registries"] =
            serde_json::json!(["npm", "zig"]);
    }
    v
}

/// Explicit native PyPI deprecation applicability, without a checked-negative claim.
pub fn pypi_not_applicable() -> serde_json::Value {
    let mut v = clean();
    v["lifecycle"]["coverage"]["deprecation"] = facet(2, 0, 0, 0, 2, "pypi");
    v["lifecycle"]["coverage"]["withdrawal"] = facet(2, 2, 0, 0, 0, "pypi");
    for name in ["registry_archival", "repository_archival"] {
        v["lifecycle"]["coverage"][name] = facet(2, 0, 0, 2, 0, "pypi");
    }
    v
}
