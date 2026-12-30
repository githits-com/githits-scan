//! Issue-specific inputs stay beside the versions that were checked.
use super::*;
use serde_json::{Value, json};

fn branch(registry: &str, issue: &Value) -> Branch {
    let mut value = json!({
        "registry": registry,
        "name": "added-root",
        "authored_name": "added-root",
        "requested_requirement": "^1",
        "requirement_status": "recorded",
        "scope": "runtime",
        "selection_basis": "registry_resolution",
        "selected_version": "1.0.0",
        "coordinates": [{
            "registry": registry,
            "name": "added-root",
            "version": "1.0.0",
            "advisory_status": "non_affecting",
            "advisory_ids": []
        }],
        "issues": [issue]
    });
    if value["issues"][0]["operation"] == "catalog" {
        value["selected_version"] = Value::Null;
        value["coordinates"] = json!([]);
    }
    serde_json::from_value(value).expect("branch")
}

#[test]
fn audit_cargo_workspace_replay_explains_observed_inputs_and_future_causes() {
    for (issue, expected) in [
        (
            json!({
                "operation": "cargo_project", "reason": "cargo_baseline_lock_edge_missing",
                "phase": "baseline", "path": "Cargo.lock",
                "package": {"registry": "crates", "name": "hub", "version": "1.0.0"}
            }),
            "Checking the original Cargo lock for hub 1.0.0 stopped in Cargo.lock. A dependency required by the original manifests is missing from the captured lock.",
        ),
        (
            json!({
                "operation": "cargo_project", "reason": "cargo_manifest_requirement_absent_from_lock",
                "path": "member-a/Cargo.toml", "observed": ["stable-anchor", ">=2"]
            }),
            "Checking the Cargo workspace edit stopped in member-a/Cargo.toml. The existing lock has no release satisfying stable-anchor >=2.",
        ),
        (
            json!({
                "operation": "cargo_project", "reason": "future_cargo_cause",
                "path": "Cargo.lock", "package": {"path": "member-b/Cargo.toml"}
            }),
            "Checking the Cargo workspace edit for member-b/Cargo.toml stopped in Cargo.lock. The service reported future cargo cause.",
        ),
    ] {
        let branch = branch("crates", &issue);
        assert_eq!(issue_lines(&branch.issues[0], (&branch).into()), [expected]);
    }
    let mut branch = branch(
        "crates",
        &json!({"operation":"advisories", "reason":"future"}),
    );
    branch.scope = "future_scope".into();
    assert_eq!(
        cargo::declaration(&branch),
        "The recorded declaration requires added-root ^1."
    );
}

#[test]
fn audit_added_dependencies_explains_cargo_activation_inputs() {
    for (reason, context, expected) in [
        (
            "cargo_feature_graph_missing",
            json!({"feature":"std"}),
            vec![
                "Cargo feature graph was unavailable",
                "Cargo feature group std",
            ],
        ),
        (
            "cargo_feature_graph_lookup_failed",
            json!({"feature":"tools"}),
            vec![
                "Cargo feature graph lookup failed",
                "Cargo feature group tools",
            ],
        ),
        (
            "cargo_feature_graph_lookup_deadline",
            json!({}),
            vec!["Cargo feature graph was not retrieved before the time limit"],
        ),
        (
            "cargo_feature_name_filtered",
            json!({"feature":"tools"}),
            vec![
                "manifest capture omitted a requested Cargo feature name",
                "Cargo feature group tools",
            ],
        ),
        (
            "cargo_transitive_features_not_applied",
            json!({"requested_features":["serde","alloc"],"default_features":true}),
            vec![
                "transitive Cargo feature settings were not applied",
                "requested Cargo features serde, alloc",
                "enabled Cargo default features",
            ],
        ),
        (
            "cargo_transitive_features_not_applied",
            json!({"requested_features":[],"default_features":false}),
            vec![
                "requested no explicit Cargo features",
                "disabled Cargo default features",
            ],
        ),
        (
            "cargo_feature_request_unrecorded",
            json!({"feature":"std"}),
            vec![
                "lockfile did not record which Cargo features the incoming request enables",
                "Cargo feature group std",
            ],
        ),
    ] {
        let mut issue = context;
        issue["operation"] = "closure".into();
        issue["reason"] = reason.into();
        issue["owner"] = "declaring-crate@2.0.0".into();
        issue["name"] = "optional-crate".into();
        issue["requested_requirement"] = "^1".into();
        issue["requirement_status"] = "recorded".into();

        let output = lines(&branch("crates", &issue))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(output.contains("No affecting advisories found for crates:added-root@1.0.0."));
        assert!(output.contains("declaring-crate@2.0.0 requesting optional-crate ^1"));
        assert!(
            expected.iter().all(|text| output.contains(text)),
            "{output}"
        );
        assert!(!output.contains(reason), "{output}");
    }
}

#[test]
fn audit_added_dependencies_explains_python_activation_inputs() {
    let marker = r#"extra == "docs" and python_version >= "3.11""#;
    for (reason, context, expected) in [
        (
            "python_transitive_extras_not_applied",
            json!({"requested_extras":["docs","pdf"]}),
            vec![
                "transitive Python extras were not applied",
                "requested Python extras docs, pdf",
            ],
        ),
        (
            "python_extra_name_filtered",
            json!({"marker":marker}),
            vec!["omitted a requested Python extra name", marker],
        ),
        (
            "python_extra_request_unrecorded",
            json!({"marker":marker}),
            vec![
                "lockfile did not record which Python extras the incoming request enables",
                marker,
            ],
        ),
    ] {
        let mut issue = context;
        issue["operation"] = "closure".into();
        issue["reason"] = reason.into();
        issue["owner"] = "declaring-dist@2.0.0".into();
        issue["name"] = "optional-dist".into();
        issue["requested_requirement"] = ">=1".into();
        issue["requirement_status"] = "recorded".into();

        let output = lines(&branch("pypi", &issue))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(output.contains("No affecting advisories found for pypi:added-root@1.0.0."));
        assert!(output.contains("declaring-dist@2.0.0 requesting optional-dist >=1"));
        assert!(
            expected.iter().all(|text| output.contains(text)),
            "{output}"
        );
        assert!(!output.contains(reason), "{output}");
    }
}

#[test]
fn audit_added_dependencies_explains_catalog_conflicts_and_lookup_failures() {
    for (issue, expected) in [
        (
            json!({"operation":"catalog","reason":"catalog_observation_missing"}),
            vec![
                "The registry checks did not select a version for npm:added-root.",
                "Registry version catalog lookup for npm:added-root",
                "no version catalog was available",
            ],
        ),
        (
            json!({"operation":"release","reason":"timeout"}),
            vec![
                "Release metadata lookup for npm:added-root@1.0.0",
                "the registry lookup timed out",
            ],
        ),
        (
            json!({"operation":"catalog","reason":"security_removed"}),
            vec![
                "Registry version catalog lookup for npm:added-root",
                "the registry withdrew the requested package or release for security reasons",
            ],
        ),
        (
            json!({
                "operation":"release","reason":"registry_http_error","http_status":503,
                "coordinate":{"registry":"npm","name":"deep","version":"1.0.0"}
            }),
            vec![
                "Release metadata lookup for npm:deep@1.0.0",
                "registry returned an HTTP error (HTTP 503)",
            ],
        ),
        (
            json!({
                "operation":"closure","reason":"no_matching_version",
                "owner":"added-root@1.0.0","name":"no-match","requested_requirement":"~9","requirement_status":"recorded"
            }),
            vec![
                "Dependency check for added-root@1.0.0 requesting no-match ~9",
                "no published version matched the requirement",
            ],
        ),
        (
            json!({
                "operation":"selection","reason":"single_version_requirements_conflict",
                "registry":"hex","name":"transitive",
                "selected_versions":["1.0.0"],"represented_versions":["2.0.0"],"requirements":["== 1.0.0"]
            }),
            vec![
                "Registry version selection for hex:transitive",
                "none of the versions retained for the project satisfied all of the requirements",
                "upgrade check selected transitive 1.0.0",
                "project keeps transitive 2.0.0",
                "conflicting requirements were == 1.0.0",
            ],
        ),
    ] {
        let output = lines(&branch("npm", &issue)).collect::<Vec<_>>().join("\n");
        assert!(
            expected.iter().all(|text| output.contains(text)),
            "{output}"
        );
    }
}

#[test]
fn audit_added_dependencies_keeps_one_explanation_for_each_advisory_gap() {
    let mut branch = branch(
        "npm",
        &json!({
            "operation":"advisories", "reason":"future_reason",
            "coordinate":{"registry":"npm","name":"added-root","version":"1.0.0"}
        }),
    );
    branch.coordinates[0].advisory_status = "unknown".into();
    let mut unsupported = branch.coordinates[0].clone();
    unsupported.coordinate.name = "uncovered".into();
    unsupported.advisory_status = "unsupported".into();
    branch.coordinates.push(unsupported);

    let lines = lines(&branch).collect::<Vec<_>>();
    assert_eq!(
        lines
            .iter()
            .filter(|line| line.contains("Advisory check for npm:added-root@1.0.0"))
            .count(),
        1
    );
    assert!(
        lines
            .iter()
            .any(|line| line.contains("the service reported future reason"))
    );
    assert!(lines.iter().any(|line| line.contains("Advisory check for npm:uncovered@1.0.0 could not run because advisory checks do not cover this registry")));
    assert!(!lines.iter().any(|line| line.contains("future_reason")));
}

#[test]
fn audit_added_dependencies_compact_counts_requests_and_names_unresolved_request() {
    let description = |summary| match summary {
        Some(CompactAddition::Description(text)) => Some(text),
        _ => None,
    };
    let problem = |summary| match summary {
        Some(CompactAddition::Problem(text)) => Some(text),
        _ => None,
    };
    let mut resolved = branch("npm", &json!({"operation":"release","reason":"timeout"}));
    resolved.issues.clear();
    let mut other = resolved.clone();
    other.name = "sibling".into();
    other.authored_name.clone_from(&other.name);
    other.coordinates[0].coordinate.name.clone_from(&other.name);
    assert_eq!(
        description(compact_changes([&resolved, &other].into_iter())).as_deref(),
        Some("Registry checks selected npm:added-root@1.0.0 for one of 2 new dependency requests")
    );
    let mut unresolved = branch(
        "npm",
        &json!({"operation":"selection","reason":"no_matching_version"}),
    );
    unresolved.selected_version = None;
    unresolved.coordinates.clear();
    assert_eq!(
        problem(compact_changes(std::iter::once(&unresolved))).as_deref(),
        Some(concat!(
            "The release requires added-root ^1 as a new dependency. ",
            "Registry version selection for npm:added-root — no published version matched the requirement."
        ))
    );
    assert_eq!(
        problem(compact_changes([&other, &unresolved].into_iter())).as_deref(),
        Some(concat!(
            "The release requires added-root ^1 as one of 2 new dependency requests. ",
            "Registry version selection for npm:added-root — no published version matched the requirement."
        ))
    );
}

#[test]
fn audit_added_dependencies_explains_a_project_selection_without_calling_it_new() {
    let mut selected = branch("pypi", &json!({"operation":"release","reason":"timeout"}));
    selected.selection_basis = "project_resolution".into();
    selected.issues.clear();
    let details = change_lines(std::slice::from_ref(&selected)).collect::<Vec<_>>();
    assert_eq!(details[0], "This release requires added-root ^1.");
    assert_eq!(details[1], "The project check used pypi:added-root@1.0.0.");
    let compact = |branches: &[&Branch]| match compact_changes(branches.iter().copied()) {
        Some(CompactAddition::Description(text)) => Some(text),
        _ => None,
    };
    assert_eq!(
        compact(&[&selected]).as_deref(),
        Some("The release requires added-root ^1")
    );
    assert_eq!(
        compact(&[&selected, &selected]).as_deref(),
        Some("The release requires added-root ^1 as one of 2 dependency requests")
    );
    let mut registry = selected.clone();
    registry.selection_basis = "registry_resolution".into();
    assert_eq!(
        compact(&[&registry, &selected]).as_deref(),
        Some("Registry checks selected pypi:added-root@1.0.0 for one of 2 dependency requests")
    );
    let detail = serde_json::from_value(json!({
        "witness": {
            "coordinate": {"registry":"pypi","name":"demo","version":"2.0.0"},
            "source": {"path":"uv.lock","coordinate":null,"occurrence_refs":[]}
        },
        "added_dependency": selected
    }))
    .expect("search detail");
    assert_eq!(
        search(&detail).0,
        "Candidate pypi:demo@2.0.0 [uv.lock] requires added-root ^1."
    );

    selected.selected_version = None;
    selected.coordinates.clear();
    assert!(
        lines(&selected).any(|line| {
            line == "The project check did not select a version for pypi:added-root."
        })
    );
    selected.selection_basis = "future_basis".into();
    assert!(lines(&selected).any(|line| line.contains("cannot explain the selection basis")));
}

#[test]
fn audit_added_dependencies_names_conflict_even_when_candidate_release_is_absent() {
    let branch = branch(
        "hex",
        &json!({
            "operation":"selection",
            "reason":"single_version_requirements_conflict",
            "registry":"hex",
            "name":"added-root",
            "selected_versions":["1.0.0"],
            "represented_versions":["2.0.0"],
            "requirements":["^1"]
        }),
    );
    let detail = serde_json::from_value(json!({
        "witness": {
            "coordinate": null,
            "source": {"path":"mix.lock","coordinate":null,"occurrence_refs":[]}
        },
        "added_dependency": branch
    }))
    .expect("search detail");
    let (summary, _) = search(&detail);
    assert_eq!(
        summary,
        concat!(
            "A candidate whose release was not supplied [mix.lock] requires added-root ^1 as a new dependency. ",
            "The checked versions conflict with dependency requirements."
        )
    );
}

#[test]
fn audit_added_dependencies_keeps_the_partial_python_project_inputs() {
    let uv = branch(
        "pypi",
        &json!({
            "operation":"closure","reason":"uv_recorded_project_unverified",
            "path":"server/pyproject.toml"
        }),
    );
    let lines = issue_lines(&uv.issues[0], (&uv).into());
    assert!(
        lines[0].starts_with("GitHits could not match server/uv.lock to server/pyproject.toml")
    );
    let mut without_path = uv;
    without_path.issues[0].path = None;
    let lines = issue_lines(&without_path.issues[0], (&without_path).into());
    assert!(
        lines[0].starts_with("GitHits could not match the project's uv.lock to its pyproject.toml")
    );
    let override_branch = branch(
        "pypi",
        &json!({
            "operation":"closure","reason":"python_override_policy_not_in_manifest",
            "requested_requirement":"~=2.0",
            "coordinate":{"registry":"pypi","name":"example-parent","version":"3.1.0"}
        }),
    );
    let lines = issue_lines(&override_branch.issues[0], (&override_branch).into());
    assert!(lines[0].starts_with("example-parent 3.1.0 does not meet a requirement"));
    assert_eq!(lines[1], "Recorded requirement: ~=2.0.");
}
