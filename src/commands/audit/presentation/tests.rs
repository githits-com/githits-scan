//! Meaning is verified at its owner; output tests verify transport and layout.
use super::*;
use crate::commands::audit::{self, view};
use serde_json::{Value, json};

fn input() -> Value {
    let mut input: Value = serde_json::from_slice(include_bytes!(
        "../../../../tests/fixtures/audit/native-findings.json"
    ))
    .expect("report");
    input["remediation"] = serde_json::from_slice(include_bytes!(
        "../../../../tests/fixtures/audit/remediation.json"
    ))
    .expect("remediation");
    input
}
fn project(input: &Value) -> View {
    let report = crate::api::audit::Report::from_bytes(&serde_json::to_vec(input).expect("bytes"))
        .expect("report");
    audit::project(
        &report,
        Vec::new(),
        &crate::config::Audit::default(),
        None,
        audit::Format::PresentationJson,
    )
    .0
}
fn plan(view: &View) -> Plan {
    let data = match &view.remediation {
        State::Present(data) => Some(data),
        _ => None,
    }
    .expect("verified remediation required");
    Plan::new(
        &data.recommendations[0],
        &data.status,
        &context::Context::record(&data.recommendations[0]),
        ReasonDetail::Evidence,
    )
}
fn blocker() -> Value {
    serde_json::from_slice(include_bytes!(
        "../../../../tests/fixtures/audit/blocker.json"
    ))
    .expect("blocker")
}

#[test]
fn partial_parent_keeps_candidate_identity_checked_benefit_and_unresolved_impact() {
    let bytes = include_str!("../../../../tests/fixtures/audit/graph.json")
        .replace("\"demo\"", "\"example-leaf\"")
        .replace("\"parent\"", "\"example-parent\"")
        .replace("\"npm\"", "\"cargo\"")
        .replace("package-lock.json", "Cargo.lock")
        .replace("package.json", "Cargo.toml");
    let mut input: Value = serde_json::from_str(&bytes).expect("graph");
    let mut reason: Value = serde_json::from_slice::<Vec<Value>>(include_bytes!(
        "../../../../tests/fixtures/audit/change-reasons.json"
    ))
    .expect("reasons")[2]
        .clone();
    reason["dependency"]["name"] = "example-leaf".into();
    reason["dependency"]["registry"] = "cargo".into();
    reason["path"] = "Cargo.lock".into();
    reason["original_requests"][0]["path"] = "Cargo.lock".into();
    reason["original_requests"][0]["owner"]["name"] = "example-parent".into();
    let r = &mut input["remediation"]["recommendations"][0];
    r["outcome"] = "partial".into();
    r["addressed_finding_refs"] = json!([]);
    r["remaining_finding_refs"] = json!([0]);
    let mut parent = r["changes"][1].clone();
    parent["reasons"] = json!([reason]);
    parent["deprecated_target"] = false.into();
    r["checks"]["deprecated_target"] = false.into();
    r["changes"] = json!([parent]);
    let mut edit = blocker();
    edit["owner"] = json!({"name":"application","version":null});
    edit["owner_role"] = "project".into();
    edit["path"] = "Cargo.toml".into();
    edit["dependency_name"] = "example-parent".into();
    edit["reason"] = "project_request_change".into();
    edit["requested_requirement"] = "^2.0".into();
    r["blockers"] = json!([edit]);
    r["checks"]["requirements"] = "blocked".into();
    let view = project(&input);
    let plan = plan(&view);
    assert!(plan.heading.is_none());
    assert_eq!(
        plan.changes[0].summary,
        "Candidate upgrade: cargo:example-parent 2.0.0 -> 2.1.0 (partial)"
    );
    assert_eq!(
        plan.changes[0].reasons[0].summary,
        "why: removes a route to cargo:example-leaf@1.0.0"
    );
    assert_eq!(
        plan.impact,
        [
            "would address: none reported",
            "still unresolved: GHSA-example"
        ]
    );
    assert_eq!(
        plan.constraints[0].summary,
        "Applying the candidate requires updating the example-parent requirement in Cargo.toml. Current requirement: ^2.0."
    );
    assert!(
        plan.context.is_empty(),
        "checked benefit replaces redundant request context"
    );
    let mut text = Vec::new();
    audit::render::write(&view, true, &mut text, crate::style::Palette::PLAIN).expect("text");
    let text = String::from_utf8(text).expect("utf8");
    let document = serde_json::to_value(Document::new(&view)).expect("presentation");
    assert_eq!(
        document["remediation"]["recommendations"][0]["compact_summary"],
        concat!(
            "cargo:example-parent 2.0.0 -> 2.1.0. Still open: GHSA-example. ",
            "Applying the proposal requires updating the version constraint for example-parent in Cargo.toml (currently ^2.0)."
        )
    );
    // Layout/serialization consume the computed blocks without a second phrase map.
    for value in [
        &plan.changes[0].summary,
        &plan.changes[0].reasons[0].summary,
        &plan.impact[0],
        &plan.impact[1],
        &plan.constraints[0].summary,
    ] {
        assert!(
            text.split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .contains(value),
            "{text}"
        );
        assert!(
            serde_json::to_string(&document["remediation"])
                .expect("JSON")
                .contains(value)
        );
    }
}

#[test]
fn project_edits_and_preferences_are_distinct_from_requirement_exclusions() {
    for (reason, explanation) in [
        (
            "third_party_request_excludes_target",
            "Dependency requirements conflict with this candidate.",
        ),
        (
            "required_request_excludes_target",
            "Dependency requirements conflict with this candidate.",
        ),
        (
            "project_request_change",
            "applying this change requires updating the project requirement",
        ),
        (
            "project_preference_change",
            "applying this change requires updating the project preference",
        ),
        (
            "future_reason\n\u{1b}[2J",
            r"the service reported future reason\n\u{1b}[2J",
        ),
        (
            "unsupported_selector",
            "dependency requirement could not be evaluated",
        ),
    ] {
        let mut input = input();
        let mut blocker = blocker();
        blocker["reason"] = reason.into();
        input["remediation"]["recommendations"][0]["blockers"] = json!([blocker]);
        input["remediation"]["recommendations"][0]["checks"]["requirements"] = "blocked".into();
        let plan = plan(&project(&input));
        let summary = &plan.constraints[0].summary;
        assert_eq!(summary, explanation);
        assert_eq!(
            plan.constraints[0].details,
            ["express@5.1.0 requires cookie ^0.7.1 [package-lock.json]"]
        );
        assert!(!summary.contains("excludes the target"));
        assert!(
            !plan.checks.iter().any(|s| s.starts_with("requirements:")),
            "blocker already explains the requirement check"
        );
    }
}

#[test]
fn partial_impact_marks_only_overlapping_advisories_and_preserves_missing_benefit() {
    for addressed in [json!([0, 1]), json!([])] {
        let mut input = input();
        let mut second = input["findings"]["vulnerabilities"][0].clone();
        second["advisory_id"] = "GHSA-second".into();
        input["findings"]["vulnerabilities"]
            .as_array_mut()
            .expect("findings")
            .push(second);
        input["summary"]["vulnerabilities"] = 2.into();
        let r = &mut input["remediation"]["recommendations"][0];
        r["outcome"] = "partial".into();
        r["finding_refs"] = json!([0, 1]);
        r["addressed_finding_refs"] = addressed.clone();
        r["remaining_finding_refs"] = json!([0]);
        let plan = plan(&project(&input));
        let expected = if addressed == json!([]) {
            [
                "would address: none reported",
                "still unresolved: GHSA-demo",
            ]
        } else {
            [
                "would address: GHSA-demo (partly), GHSA-second",
                "still unresolved: GHSA-demo (partly)",
            ]
        };
        assert_eq!(plan.impact, expected);
    }
}

#[test]
fn prerelease_qualification_checks_both_flags_and_preserves_complete_proposals() {
    for flag in ["/checks/prerelease_target", "/changes/0/prerelease_target"] {
        for (outcome, remaining, supported) in [
            ("proposed", json!([]), true),
            ("proposed", json!([0]), false),
            ("partial", json!([0]), false),
        ] {
            let mut input = input();
            let r = &mut input["remediation"]["recommendations"][0];
            r["outcome"] = outcome.into();
            r["remaining_finding_refs"] = remaining;
            *r.pointer_mut(flag).expect("flag") = true.into();
            let plan = plan(&project(&input));
            assert_eq!(
                plan.changes[0].summary.starts_with("Suggested fix:"),
                supported,
                "{flag}, {outcome}"
            );
            assert_eq!(
                plan.changes[0]
                    .summary
                    .starts_with("Suggested fix: Upgrade npm:"),
                supported
            );
            assert!(
                plan.checks
                    .iter()
                    .chain(&plan.changes[0].details)
                    .any(|s| s.contains("prerelease"))
            );
            let compact = compact_summary(&input);
            assert_eq!(compact.starts_with("Bump "), supported);
            assert_eq!(
                compact.contains("Addresses GHSA-demo"),
                supported,
                "{compact}"
            );
            assert!(!compact.contains("Could address"), "{compact}");
            assert!(compact.contains("prerelease"));
            assert_eq!(compact.contains("Still open:"), !supported);
        }
    }
}

fn compact_summary(input: &Value) -> String {
    let view = project(input);
    serde_json::to_value(Document::new(&view)).expect("presentation")["remediation"]
        ["recommendations"][0]["compact_summary"]
        .as_str()
        .expect("compact text")
        .to_owned()
}

#[test]
fn compact_summary_preserves_partial_benefit_and_unverified_application() {
    let mut input = input();
    let r = &mut input["remediation"]["recommendations"][0];
    r["outcome"] = "partial".into();
    r["remaining_finding_refs"] = json!([0]);
    r["addressed_finding_refs"] = json!([]);
    r["changes"][0]["strategy"] = "unknown".into();
    r["changes"][0]["target_version"] = "1.2.0-rc.1".into();
    r["changes"][0]["prerelease_target"] = true.into();
    r["checks"]["requirements"] = "unchecked".into();
    r["checks"]["release_availability"] = "unverified".into();
    assert_eq!(
        compact_summary(&input),
        concat!(
            "npm:demo 1.0.0 -> 1.2.0-rc.1 (prerelease). Still open: GHSA-demo. ",
            "The report did not confirm that the proposed versions are available."
        )
    );
    let view = project(&input);
    let doc = serde_json::to_value(Document::new(&view)).expect("presentation");
    let recommendation = &doc["remediation"]["recommendations"][0];
    assert_eq!(recommendation["details_recommended"], true);
    assert_eq!(
        recommendation["checks"],
        json!([
            "The report did not confirm that the proposed versions are available. The release check gives no reason for the missing confirmation.",
            "The report does not establish whether the project's dependency requirements allow this change. The requirement check gives no reason for this gap."
        ])
    );
    assert_eq!(
        recommendation["impact"],
        json!([
            "would address: none reported",
            "still unresolved: GHSA-demo"
        ])
    );
    let checks = &mut input["remediation"]["recommendations"][0]["checks"];
    checks["release_availability"] = "observed".into();
    checks["requirements"] = "matched".into();
    assert!(
        compact_summary(&input)
            .ends_with("The report does not specify how to update this dependency.")
    );
    input["remediation"]["recommendations"][0]["changes"][0]["strategy"] = "future_strategy".into();
    assert!(
        compact_summary(&input)
            .ends_with("Scan does not recognize the update method for this dependency.")
    );
}

#[test]
fn compact_summary_attributes_an_unfamiliar_joint_update_method() {
    let mut input: Value = serde_json::from_slice(include_bytes!(
        "../../../../tests/fixtures/audit/graph.json"
    ))
    .expect("joint report");
    input["remediation"]["recommendations"][0]["changes"][1]["strategy"] = "future_strategy".into();
    let summary = compact_summary(&input);
    assert!(
        summary.ends_with("Scan does not recognize the update method for npm:parent."),
        "{summary}"
    );
}

#[test]
fn compact_summary_groups_joint_changes_with_attributable_warnings_and_coordination() {
    let mut input: Value = serde_json::from_slice(include_bytes!(
        "../../../../tests/fixtures/audit/graph.json"
    ))
    .expect("joint report");
    let r = &mut input["remediation"]["recommendations"][0];
    r["changes"][0]["prerelease_target"] = true.into();
    r["changes"][0]["target_version"] = "1.1.1-rc.1".into();
    r["limitations"] = json!([
        "checked_occurrence_changed_by_other_recommendation",
        "incompatible_recommendations"
    ]);
    assert_eq!(
        compact_summary(&input),
        concat!(
            "Bump npm:demo 1.0.0 -> 1.1.1-rc.1 (prerelease) and ",
            "npm:parent 2.0.0 -> 2.1.0 (deprecated) together in package-lock.json. ",
            "Addresses GHSA-example. ",
            "Do not combine conflicting recommendations."
        )
    );
    input["remediation"]["recommendations"][0]["checks"]["release_availability"] =
        "unverified".into();
    let summary = compact_summary(&input);
    assert!(summary.ends_with("Do not combine conflicting recommendations."));
    assert!(
        !summary.contains("confirm that the proposed versions are available"),
        "{summary}"
    );
}

#[test]
fn compact_summary_names_conflicting_requests_in_a_joint_candidate() {
    let mut input: Value = serde_json::from_slice(include_bytes!(
        "../../../../tests/fixtures/audit/graph.json"
    ))
    .expect("joint report");
    let r = &mut input["remediation"]["recommendations"][0];
    let mut constraint = blocker();
    constraint["dependency_name"] = "demo".into();
    constraint["requested_requirement"] = "~1.0".into();
    r["blockers"] = json!([constraint]);
    r["checks"]["requirements"] = "blocked".into();
    r["checks"]["release_availability"] = "unverified".into();
    assert_eq!(
        compact_summary(&input),
        concat!(
            "npm:demo 1.0.0 -> 1.1.1 and npm:parent 2.0.0 -> 2.1.0 (deprecated) together. ",
            "Upgrade conflict on a requirement ",
            "(express@5.1.0 requires demo ~1.0 [package-lock.json])."
        )
    );
    let r = &mut input["remediation"]["recommendations"][0];
    let mut second = r["blockers"][0].clone();
    second["owner"]["name"] = "other".into();
    second["requested_requirement"] = ">=1, <1.1".into();
    r["blockers"].as_array_mut().expect("requests").push(second);
    r["changes"][1]["conflicting_target_versions"] = json!(["2.2.0", "2.3.0"]);
    r["changes"][1]["strategy"] = "override".into();
    let summary = compact_summary(&input);
    assert!(
        summary.contains(concat!(
            "npm:parent 2.0.0 -> 2.1.0 (",
            "conflicts with selecting parent 2.2.0 or 2.3.0, deprecated, override proposal)"
        )),
        "{summary}"
    );
    assert!(
        summary.contains(concat!(
            "Upgrade conflict on requirements (express@5.1.0 requires demo ~1.0 [package-lock.json]) ",
            "and (other@5.1.0 requires demo >=1, <1.1 [package-lock.json])."
        )),
        "{summary}"
    );
}

#[test]
fn displayed_context_controls_compression_without_changing_impact_meaning() {
    let view = project(&input());
    let data = match &view.remediation {
        State::Present(data) => Some(data),
        _ => None,
    }
    .expect("verified remediation required");
    let r = &data.recommendations[0];
    let own = Plan::new(
        r,
        &data.status,
        &context::Context::record(r),
        ReasonDetail::Summary,
    );
    let other = view::Finding {
        package: "npm:other@1".into(),
        ..view::Finding::default()
    };
    let selected = context::Context::selected(&[&other]);
    let different = Plan::new(r, &data.status, &selected, ReasonDetail::Summary);
    assert!(own.impact.is_empty() && own.files.is_empty());
    assert_eq!(different.impact, ["would address: GHSA-demo"]);
    assert_eq!(
        different.files,
        r.changes[0].data.paths.iter().cloned().collect()
    );
}

#[test]
fn material_missing_planning_states_have_displayable_messages_without_recommendations() {
    let mut view = project(&input());
    for state in [State::Unavailable, State::Unverified] {
        view.remediation = state;
        let document = Document::new(&view);
        assert_eq!(document.remediation.messages.len(), 1);
        assert!(document.remediation.recommendations.is_empty());
        assert_eq!(document.remediation.limits, [] as [String; 0]);
    }
    view.vulnerabilities.clear();
    view.remediation = State::Unavailable;
    assert_eq!(Document::new(&view).remediation.messages, [] as [String; 0]);
    let mut input = input();
    input["remediation"]["recommendations"] = json!([]);
    let mut view = project(&input);
    assert!(messages(&view)[0].contains("does not establish that no mitigation exists"));
    view.vulnerabilities.clear();
    assert_eq!(messages(&view), [] as [String; 0]);
    if let State::Present(data) = &mut view.remediation {
        data.limits.reasons.push("planning_deadline".into());
    }
    assert_eq!(
        Document::new(&view).remediation.limits,
        ["planning limit: mitigation planning time limit reached"]
    );
}

#[test]
fn outcomes_without_changes_explain_what_was_not_established() {
    for outcome in ["indeterminate", "partial", "proposed"] {
        let mut input = input();
        let r = &mut input["remediation"]["recommendations"][0];
        r["outcome"] = outcome.into();
        r["changes"] = json!([]);
        let view = project(&input);
        let plan = plan(&view);
        assert!(plan.heading.is_none());
        let text = plan.outcome.expect("explanation");
        assert_ne!(text, outcome);
        assert!(
            text.contains(if outcome == "indeterminate" {
                "no further reason was supplied"
            } else {
                "without any changes"
            }),
            "{text}"
        );
        assert!(compact_summary(&input).starts_with(&text));
    }
}

#[test]
fn indeterminate_outcome_never_refers_to_suppressed_detail_blocks() {
    let mut input = input();
    let r = &mut input["remediation"]["recommendations"][0];
    r["outcome"] = "indeterminate".into();
    r["changes"] = json!([]);
    r["limitations"] = json!(["withdrawal_not_observed"]);
    let plan = plan(&project(&input));
    assert!(plan.constraints.is_empty() && plan.limitations.is_empty());
    assert_eq!(
        plan.outcome.as_deref(),
        Some("The service could not determine a mitigation; no further reason was supplied.")
    );
}

#[test]
fn indeterminate_checks_are_retained_without_claiming_no_reason_was_supplied() {
    for (field, value) in [
        ("parent_search", json!("limited")),
        ("withdrawal", json!("future_value")),
        ("native_resolution", json!("future_value")),
        ("catalog_freshness", json!("future_value")),
        ("availability_source", json!("future_value")),
        ("preference_differences", json!(1)),
        ("prerelease_target", json!(true)),
        ("deprecated_target", json!(true)),
    ] {
        let mut input = input();
        let r = &mut input["remediation"]["recommendations"][0];
        r["outcome"] = "indeterminate".into();
        r["changes"] = json!([]);
        r["checks"][field] = value;
        let plan = plan(&project(&input));
        assert!(
            !plan.checks.is_empty(),
            "{field} must have a visible qualification"
        );
        if field == "preference_differences" {
            assert_eq!(
                plan.checks,
                ["Some dependency requests have different version preferences."]
            );
            assert!(compact_summary(&input).contains(&plan.checks[0]));
        }
        assert_eq!(
            plan.outcome.as_deref(),
            Some("The service could not determine a mitigation.")
        );
    }
}

#[test]
fn explanation_blocks_escape_untrusted_controls_and_omit_opaque_evidence() {
    let mut input = input();
    let mut blocker = blocker();
    blocker["owner"]["name"] = "owner\n\u{1b}[2J <&|>".into();
    blocker["reason"] = "project_request_change".into();
    blocker["context"] = json!({"private":"must not appear"});
    input["remediation"]["recommendations"][0]["blockers"] = json!([blocker]);
    let plan = plan(&project(&input));
    let text = &plan.constraints[0].details[0];
    assert!(text.contains("owner\\n\\u{1b}[2J <&|>"), "{text}");
    assert!(!text.contains(['\n', '\u{1b}']));
    let json = serde_json::to_string(&plan).expect("JSON");
    assert!(!json.contains("must not appear"));
}

#[test]
fn advisory_check_explanations_distinguish_unsupported_missing_and_future_results() {
    for (status, explanation) in [
        (
            "unsupported",
            "target advisories: advisory checking is not supported for this target",
        ),
        (
            "unknown",
            "The report does not establish whether known advisories affect the proposed versions. The advisory check gives no reason for this gap.",
        ),
        (
            "future_value",
            "target advisories: the service returned an unfamiliar check result; see JSON for the supplied value",
        ),
    ] {
        let mut input = input();
        input["remediation"]["recommendations"][0]["checks"]["advisories"] = status.into();
        let view = project(&input);
        let plan = plan(&view);
        assert!(plan.checks.iter().any(|check| check == explanation));
        assert!(plan.heading.is_none());
        assert!(plan.changes[0].summary.starts_with("Candidate"));
        let facts = serde_json::to_value(&view).expect("facts");
        assert_eq!(
            facts["remediation"]["recommendations"][0]["checks"]["advisories"],
            status
        );
    }
}

#[test]
fn raw_unfamiliar_codes_stay_in_facts_and_reason_labels_are_readable() {
    for field in ["/limitations", "/blockers", "/changes/0/strategy"] {
        let mut input = input();
        let r = &mut input["remediation"]["recommendations"][0];
        let value = match field {
            "/limitations" => json!(["future_code"]),
            "/blockers" => {
                let mut blocker = blocker();
                blocker["reason"] = "future_code".into();
                blocker["requirement_status"] = "future_code".into();
                json!([blocker])
            }
            _ => json!("future_code"),
        };
        *r.pointer_mut(field).expect("field") = value;
        input["remediation"]["limits"]["reasons"] = json!(["future_code"]);
        let view = project(&input);
        let document = serde_json::to_value(Document::new(&view)).expect("presentation");
        let text = serde_json::to_string(&document["remediation"]).expect("blocks");
        assert!(!text.contains("future_code"), "{text}");
        assert!(text.contains("the service reported future code"), "{text}");
        assert!(
            serde_json::to_string(&document["audit"])
                .expect("facts")
                .contains("future_code")
        );
    }
}

#[test]
fn undetermined_strategy_and_applicability_stay_candidates_with_specific_explanations() {
    for strategy in ["unknown", "future_strategy"] {
        let mut input = input();
        let r = &mut input["remediation"]["recommendations"][0];
        r["changes"][0]["strategy"] = strategy.into();
        r["checks"]["requirements"] = "unchecked".into();
        let mut blocker = blocker();
        blocker["reason"] = "native_applicability_not_checked".into();
        r["blockers"] = json!([blocker]);
        r["limitations"] = json!(["native_applicability_not_checked"]);
        let view = project(&input);
        let plan = plan(&view);
        assert!(plan.heading.is_none());
        assert!(plan.changes[0].summary.starts_with("Candidate"));
        let text = serde_json::to_string(&plan).expect("blocks");
        assert!(
            text.contains(
                "whether the dependency requirements apply to this project was not checked"
            ),
            "{text}"
        );
        assert_eq!(
            text.contains("unfamiliar"),
            strategy == "future_strategy",
            "{text}"
        );
        if strategy == "unknown" {
            assert!(plan.changes[0].details[0].contains("does not specify how to apply them"));
        }
        assert_eq!(
            plan.limitations.len(),
            0,
            "constraint already explains applicability"
        );
        assert_eq!(
            serde_json::to_value(&view).expect("facts")["remediation"]["recommendations"][0]["changes"]
                [0]["strategy"],
            strategy
        );
    }
    let mut input = input();
    input["remediation"]["recommendations"][0]["limitations"] =
        json!(["native_applicability_not_checked", "represented_routes_cut"]);
    let plan = plan(&project(&input));
    assert!(
        plan.limitations[0]
            .contains("whether the dependency requirements apply to this project was not checked")
    );
    assert!(plan.limitations[1].contains("dependency routes recorded in this report"));
}

#[test]
fn external_advisory_groups_keep_local_first_and_item_scoped_partial_impact() {
    let mut input = input();
    let original = input["findings"]["vulnerabilities"][0].clone();
    for (package, advisory, file) in [
        ("omega", "GHSA-a", "package-lock.json"),
        ("omega", "GHSA-z", "package-lock.json"),
        ("omega", "GHSA-a", "other/package-lock.json"),
        ("alpha", "GHSA-alpha", "package-lock.json"),
    ] {
        let mut finding = original.clone();
        finding["coordinate"]["name"] = package.into();
        finding["advisory_id"] = advisory.into();
        finding["paths"] = json!([file]);
        input["findings"]["vulnerabilities"]
            .as_array_mut()
            .expect("findings")
            .push(finding);
    }
    input["summary"]["vulnerabilities"] = 5.into();
    let r = &mut input["remediation"]["recommendations"][0];
    r["outcome"] = "partial".into();
    r["finding_refs"] = json!([0, 1, 2, 3, 4]);
    r["addressed_finding_refs"] = json!([0, 1, 2, 3, 4]);
    r["remaining_finding_refs"] = json!([1]);
    let view = project(&input);
    let plan = plan(&view);
    assert_eq!(
        plan.impact,
        [
            "would address: GHSA-demo; npm:alpha@1.0.0 — GHSA-alpha; npm:omega@1.0.0 — GHSA-a (partly), GHSA-z",
            "still unresolved: npm:omega@1.0.0 — GHSA-a (partly)",
        ]
    );
    assert_eq!(plan.impact[0].matches("npm:omega").count(), 1);
    assert!(!plan.impact[0].contains("GHSA-z (partly)"));
    assert!(!plan.impact.iter().any(|s| s.contains('\n')));
    let mut output = Vec::new();
    audit::render::write(&view, false, &mut output, crate::style::Palette::PLAIN).expect("text");
    let output = String::from_utf8(output).expect("utf8");
    for outcome in [
        "Would address: npm:omega@1.0.0 — GHSA-a (partly) in other/package-lock.json.",
        "Still unresolved: npm:omega@1.0.0 — GHSA-a (partly) in package-lock.json.",
        "Would address: npm:omega@1.0.0 — GHSA-z in package-lock.json.",
    ] {
        assert!(output.contains(outcome), "{output}");
    }
    let facts = serde_json::to_value(&view).expect("facts");
    assert_eq!(
        facts["remediation"]["recommendations"][0]["addressed_findings"]
            .as_array()
            .expect("findings")
            .len(),
        5
    );
}

#[test]
fn constraint_groups_keep_inbound_and_outbound_conflicts_and_distinct_causes() {
    let mut input = input();
    let mut inbound = blocker();
    inbound["owner"] = json!({"name":"current-parent", "version":"1.0.0"});
    inbound["dependency_name"] = "example-parent".into();
    inbound["requested_requirement"] = "^1.0".into();
    inbound["reason"] = "required_request_excludes_target".into();
    let mut outbound = inbound.clone();
    outbound["owner"] = json!({"name":"example-parent", "version":"2.0.0"});
    outbound["dependency_name"] = "example-child".into();
    outbound["requested_requirement"] = ">=2.0".into();
    let mut applicability = inbound.clone();
    applicability["reason"] = "native_applicability_not_checked".into();
    let mut coordination = inbound.clone();
    coordination["reason"] = "checked_occurrence_changed_by_other_recommendation".into();
    coordination["other_target_versions"] = json!(["3.0.0"]);
    let mut other_version = coordination.clone();
    other_version["other_target_versions"] = json!(["4.0.0"]);
    let r = &mut input["remediation"]["recommendations"][0];
    r["changes"][0]["name"] = "example-parent".into();
    r["changes"][0]["target_version"] = "2.0.0".into();
    r["checks"]["requirements"] = "blocked".into();
    r["blockers"] = json!([
        inbound,
        outbound,
        applicability,
        coordination,
        other_version
    ]);
    r["limitations"] = json!([
        "native_applicability_not_checked",
        "checked_occurrence_changed_by_other_recommendation",
        "parent_candidate_limit"
    ]);
    input["remediation"]["limits"]["reasons"] = json!(["parent_candidate_limit"]);
    let view = project(&input);
    let plan = plan(&view);
    assert_eq!(
        plan.constraints.len(),
        3,
        "different causes must stay separate"
    );
    assert_eq!(
        plan.constraints[0].summary,
        "Dependency requirements conflict with this candidate."
    );
    assert_eq!(
        plan.constraints[0].details,
        [
            "current-parent@1.0.0 requires example-parent ^1.0 [package-lock.json]",
            "example-parent@2.0.0 requires example-child >=2.0 [package-lock.json]",
        ]
    );
    assert_eq!(plan.constraints[1].details.len(), 1);
    assert_eq!(
        plan.constraints[2].details.len(),
        1,
        "unscoped versions do not duplicate the same visible request"
    );
    assert_eq!(
        plan.limitations.len(),
        1,
        "only matching displayed explanations are suppressed"
    );
    assert!(plan.limitations[0].contains("limit for checking"));
    let document = serde_json::to_value(Document::new(&view)).expect("presentation");
    assert!(
        !serde_json::to_string(&document["remediation"])
            .expect("blocks")
            .contains("3.0.0")
    );
    assert_eq!(
        document["audit"]["remediation"]["recommendations"][0]["blockers"][3]["other_target_versions"],
        json!(["3.0.0"])
    );
    assert_eq!(
        document["remediation"]["limits"]
            .as_array()
            .expect("shared limits")
            .len(),
        1
    );
}

#[test]
fn repeated_limit_explanations_keep_first_appearance_and_all_raw_codes() {
    let mut input = input();
    let codes = json!([
        "future_a",
        "assignment_limit",
        "future_b",
        "assignment_limit"
    ]);
    input["remediation"]["recommendations"][0]["limitations"] = codes.clone();
    input["remediation"]["limits"]["reasons"] = codes.clone();
    let view = project(&input);
    let document = serde_json::to_value(Document::new(&view)).expect("presentation");
    for messages in [
        &document["remediation"]["recommendations"][0]["limitations"],
        &document["remediation"]["limits"],
    ] {
        let messages = messages.as_array().expect("limits");
        assert_eq!(messages.len(), 3);
        assert!(messages[0].as_str().expect("text").contains("future a"));
        assert!(messages[2].as_str().expect("text").contains("future b"));
        assert!(
            messages[1]
                .as_str()
                .expect("text")
                .contains("combinations of dependency upgrades")
        );
    }
    assert_eq!(
        document["audit"]["remediation"]["recommendations"][0]["limitations"],
        codes
    );
    assert_eq!(document["audit"]["remediation"]["limits"]["reasons"], codes);
}

#[test]
fn missing_version_catalog_limits_upgrade_advice_without_dismissing_removal() {
    let mut report = input();
    let record = &mut report["remediation"]["recommendations"][0];
    record["outcome"] = "indeterminate".into();
    record["changes"] = json!([]);
    record["limitations"] = json!(["catalog_not_held"]);
    let plan = plan(&project(&report));
    assert_eq!(
        plan.outcome.as_deref(),
        Some("The service could not identify an upgrade.")
    );
    assert_eq!(
        plan.limitations,
        ["limit: no version catalog was available"]
    );
}

mod joint;
mod search;
