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

fn replay(archive: &Value, flags: &[&str]) -> Output {
    let dir = repo();
    let file = dir.path().join("go-analysis.json");
    std::fs::write(&file, serde_json::to_vec(archive).expect("fixture JSON"))
        .expect("write fixture");
    let output = offline(&file, flags);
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
        for release in [
            "golang.org/x/crypto@v0.59.0",
            "golang.org/x/sys@v0.50.0",
            "golang.org/x/term@v0.48.0",
            "golang.org/x/text@v0.44.0",
        ] {
            assert!(
                text.contains(&format!(
                    "Go selected {release}. The advisory check found no matches."
                )),
                "{text}"
            );
        }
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
                second.contains(
                    "Go selected golang.org/x/crypto@v0.59.0. The advisory check found no matches."
                ),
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
            text.contains(
                "Go selected golang.org/x/crypto@v0.59.0. The advisory check found no matches."
            ),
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
    record["outcome"] = "unverified".into();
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
