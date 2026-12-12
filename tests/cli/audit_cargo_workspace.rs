//! Schema 3 projections of the saved Cargo workspace controls and production report.
use super::*;
use serde_json::{Value, json};

const REPORT: &str = "/producer_report";
const REC: &str = "/producer_report/remediation/recommendations/0";
const PIN: &str =
    "The proposed edit changes the upgrade-route requirement in member-b/Cargo.toml from =1.0.0";
const ADDITION: &str = "adds accelerator 1.0.0 to the audited dependencies in Cargo.lock";
const CHECK: &str = "No affecting advisory was found for accelerator 1.0.0";

fn controls() -> Value {
    // The backend saved-audit controls define the facts. Use only fields consumed by Scan.
    serde_json::from_slice(include_bytes!("../fixtures/audit/cargo-workspace.json"))
        .expect("Cargo evidence")
}

fn archive(target: &str) -> Value {
    let source = include_str!("../fixtures/audit/analysis.json")
        .replace("package-lock.json", "Cargo.lock")
        .replace("package.json", "member-b/Cargo.toml")
        .replace("\"npm\"", "\"crates\"")
        .replace("\"demo\"", "\"upgrade-route\"")
        .replace("GHSA-example", "CARGO-WORKSPACE-ROUTE")
        .replace("1.1.1", target);
    let mut archive: Value = serde_json::from_str(&source).expect("analysis");
    let report = archive.pointer_mut(REPORT).expect("report");
    report["remediation"]["trace"]["occurrences"]
        .as_array_mut()
        .expect("occurrences")
        .truncate(1);
    report["remediation"]["trace"]["relations"] = json!([]);
    let r = archive.pointer_mut(REC).expect("recommendation");
    r["changes"].as_array_mut().expect("changes").truncate(1);
    r["checks"]["deprecated_target"] = false.into();
    archive
}

fn proposed(target: &str, branch: Value, mut pin: Value) -> Value {
    let mut saved = archive(target);
    let r = saved.pointer_mut(REC).expect("recommendation");
    r["changes"][0]["added_dependencies"] = Value::Array(vec![branch]);
    pin["target"]["version"] = target.into();
    r["request_checks"] = Value::Array(vec![pin]);
    let mut verification =
        super::audit_project_verification::cases()["cargo"]["project_verification"].clone();
    verification["scopes"][0]["edits"][0]["proposed"] = format!("={target}").into();
    r["project_verification"] = verification;
    saved
}

fn search_evidence(saved: &mut Value, target: &str, branch: &Value) {
    let r = saved.pointer_mut(REC).expect("recommendation");
    r["search_detail_status"] = "retained".into();
    r["search_details"] = json!([{
        "kind": "added_dependency",
        "witness": {
            "coordinate": { "registry": "crates", "name": "upgrade-route", "version": target },
            "source": {
                "path": "Cargo.lock",
                "coordinate": { "registry": "crates", "name": "upgrade-route", "version": "1.0.0" }
            }
        },
        "added_dependency": branch
    }]);
}

fn rejected(target: &str, branch: &Value) -> Value {
    let mut saved = archive(target);
    let r = saved.pointer_mut(REC).expect("recommendation");
    r["changes"] = json!([]);
    r["outcome"] = "no_upgrade_path".into();
    r["search_domain"] = json!({
        "constraint_scope": "represented_requests",
        "release_scope": "observed_catalog_upgrades",
        "packages": [{ "coordinate": r["subject"], "versions": [target] }]
    });
    r["checks"]["requirements"] = "not_assessed".into();
    r["checks"]["advisories"] = "not_assessed".into();
    r["addressed_finding_refs"] = json!([]);
    r["remaining_finding_refs"] = json!([0]);
    r["remaining_occurrence_refs"] = json!([0]);
    search_evidence(&mut saved, target, branch);
    saved
}

fn replay(saved: &Value, flags: &[&str]) -> Output {
    let root = repo();
    let file = root.path().join("cargo-analysis.json");
    std::fs::write(&file, serde_json::to_vec(saved).expect("analysis JSON")).expect("save fixture");
    let output = offline(&file, flags);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    output
}

fn check_human(saved: &Value, required: &[&str], omitted: &[&str]) {
    for flags in [&[][..], &["--details"][..]] {
        let text = prose(&stdout(&replay(saved, flags)));
        for phrase in required {
            assert!(text.contains(phrase), "missing {phrase:?} in {text}");
        }
        for phrase in omitted {
            assert!(!text.contains(phrase), "unexpected {phrase:?} in {text}");
        }
    }
}

fn cargo_issue(cases: &Value, key: &str) -> Value {
    let mut branch = cases["addition"].clone();
    branch["name"] = "upgrade-route".into();
    branch["authored_name"] = "upgrade-route".into();
    branch["requested_requirement"] = "=1.0.0".into();
    branch["selected_version"] = Value::Null;
    branch["coordinates"] = json!([]);
    branch["issues"] = json!([cases[key]]);
    branch
}

fn outstanding_pin(report: &mut Value, pin_check: &Value) {
    let r = report.pointer_mut(REC).expect("recommendation");
    r["checks"]["requirements"] = "blocked".into();
    let mut blocker = pin_check["clauses"][0]["request"].clone();
    blocker["reason"] = "project_request_change".into();
    blocker["context"] = json!({});
    r["blockers"] = json!([blocker]);
}

#[test]
fn audit_cargo_workspace_success_locates_pin_and_checked_lock_addition() {
    let cases = controls();
    let saved = proposed(
        "1.1.0",
        cases["addition"].clone(),
        cases["pin_check"].clone(),
    );
    check_human(
        &saved,
        &[&format!("{PIN} to =1.1.0"), ADDITION, CHECK],
        &["as a new dependency", "cannot explain the selection basis"],
    );
    let details = prose(&stdout(&replay(&saved, &["--details"])));
    assert!(
        details.contains("this version conflicts with the recorded requirements"),
        "{details}"
    );
    assert!(
        details.contains("recorded runtime declaration requires accelerator 1"),
        "{details}"
    );
}

#[test]
fn audit_cargo_workspace_legacy_request_does_not_infer_an_authored_edit() {
    let cases = controls();
    let mut saved = proposed(
        "1.1.0",
        cases["addition"].clone(),
        cases["pin_check"].clone(),
    );
    saved
        .pointer_mut(REC)
        .expect("recommendation")
        .as_object_mut()
        .expect("record")
        .remove("project_verification");
    check_human(
        &saved,
        &[
            "This report contains no project verification for these changes.",
            ADDITION,
            CHECK,
        ],
        &[PIN, "Edit the upgrade-route pin"],
    );
    let details = prose(&stdout(&replay(&saved, &["--details"])));
    assert!(
        details.contains("Dependency check for crates:upgrade-route@1.1.0 [member-b/Cargo.toml]"),
        "{details}"
    );
    assert!(details.contains("=1.0.0"), "{details}");
}

#[test]
fn audit_cargo_workspace_displays_each_production_lock_addition() {
    let cases = controls();
    let mut saved = proposed(
        "1.1.0",
        cases["addition"].clone(),
        cases["pin_check"].clone(),
    );
    // The production time upgrade supplied three independent additions. Replay
    // their fields together to verify compact output keeps every exact release.
    let branches = [
        ("deranged", "0.5.9", "^0.5.2"),
        ("num-conv", "0.2.2", "^0.2.0"),
        ("time-core", "0.1.8", "=0.1.8"),
    ]
    .map(|(name, version, requirement)| {
        let mut branch = cases["addition"].clone();
        branch["name"] = name.into();
        branch["authored_name"] = name.into();
        branch["requested_requirement"] = requirement.into();
        branch["selected_version"] = version.into();
        branch["coordinates"][0]["name"] = name.into();
        branch["coordinates"][0]["version"] = version.into();
        branch
    });
    saved.pointer_mut(REC).expect("recommendation")["changes"][0]["added_dependencies"] =
        Value::Array(Vec::from(branches));
    let compact = prose(&stdout(&replay(&saved, &[])));
    let releases = "deranged 0.5.9, num-conv 0.2.2, time-core 0.1.8";
    assert!(
        compact.contains(&format!(
            "adds {releases} to the audited dependencies in Cargo.lock"
        )),
        "{compact}"
    );
    assert!(
        compact.contains(&format!("No affecting advisory was found for {releases}")),
        "{compact}"
    );
    assert_eq!(
        compact.matches("No affecting advisory was found").count(),
        1
    );
    let detailed = prose(&stdout(&replay(&saved, &["--details"])));
    for release in releases.split(", ") {
        assert!(
            detailed.contains(&format!(
                "adds {release} to the audited dependencies in Cargo.lock"
            )),
            "{detailed}"
        );
        assert!(
            detailed.contains(&format!("No affecting advisory was found for {release}")),
            "{detailed}"
        );
    }
}

#[test]
fn audit_cargo_workspace_refuted_addition_retains_exact_advisory() {
    let cases = controls();
    let mut branch = cases["addition"].clone();
    branch["coordinates"][0]["advisory_status"] = "affected".into();
    branch["coordinates"][0]["advisory_ids"] = cases["affected"]["advisory_ids"].clone();
    branch["issues"] = json!([cases["affected"]]);
    let saved = rejected("1.1.0", &branch);
    check_human(
        &saved,
        &[
            "would add accelerator 1.0.0 to the audited dependencies in Cargo.lock",
            "crates:accelerator@1.0.0 found applicable advisories (CARGO-WORKSPACE-ACCELERATOR)",
        ],
        &[PIN, "Suggested fix", "Suggested updates", CHECK],
    );
}

#[test]
fn audit_cargo_workspace_limited_edit_keeps_target_and_names_source_patch() {
    let cases = controls();
    let mut saved = archive("1.1.0");
    outstanding_pin(&mut saved, &cases["pin_check"]);
    search_evidence(&mut saved, "1.1.0", &cargo_issue(&cases, "patch"));
    check_human(
        &saved,
        &[
            "upgrade-route 1.0.0 -> 1.1.0",
            "in Cargo.toml",
            "could not reproduce the source patch",
            "upgrade-route requirement in member-b/Cargo.toml",
            "=1.0.0",
            "CARGO-WORKSPACE-ROUTE",
        ],
        &[
            PIN,
            ADDITION,
            "cargo_workspace_policy_unsupported",
            "CARGO_SOURCE_POLICY_INPUT_PRESENT",
        ],
    );
    let summary = compact_summary(&saved);
    assert!(
        summary.contains("Applying the proposal requires updating"),
        "{summary}"
    );
    assert!(!summary.contains("Update version constraint"), "{summary}");
}

#[test]
fn audit_cargo_workspace_incomplete_or_unfamiliar_project_verification_keeps_the_edit_conditional()
{
    let cases = controls();
    let mut saved = archive("1.1.0");
    outstanding_pin(&mut saved, &cases["pin_check"]);
    saved.pointer_mut(REC).expect("recommendation")["project_verification"] = json!({
        "outcome": "incomplete",
        "scopes": [{
            "outcome": "incomplete",
            "paths": ["Cargo.lock", "Cargo.toml"],
            "change_refs": [0],
            "reason": {
                "code": "cargo_precise_update_package_absent",
                "message": "Cargo precise update package absent",
                "next_action": "none_available"
            }
        }]
    });
    for (outcome, verdict) in [
        (
            "incomplete",
            "Project verification could not fully check these changes.",
        ),
        (
            "future_outcome",
            "Scan could not interpret the service's project verification result.",
        ),
    ] {
        let verification =
            &mut saved.pointer_mut(REC).expect("recommendation")["project_verification"];
        verification["outcome"] = outcome.into();
        verification["scopes"][0]["outcome"] = outcome.into();
        let summary = compact_summary(&saved);
        assert!(
            summary.contains("Applying the proposal requires updating"),
            "{summary}"
        );
        assert!(summary.contains(verdict), "{summary}");
        assert!(!summary.contains("Update version constraint"), "{summary}");
    }
}

fn compact_summary(saved: &Value) -> String {
    let output = replay(saved, &["--presentation-json"]);
    let presentation: Value = serde_json::from_slice(&output.stdout).expect("presentation");
    presentation["remediation"]["recommendations"][0]["compact_summary"]
        .as_str()
        .expect("compact summary")
        .to_owned()
}

#[test]
fn audit_cargo_workspace_unchecked_addition_keeps_member_pin_edit_conditional() {
    // Both results can be carried by a schema 3 archive. An unchecked Cargo
    // addition must qualify the candidate even when its only blocker is a pin.
    let cases = controls();
    let mut branch = cases["addition"].clone();
    branch["coordinates"][0]["advisory_status"] = "unknown".into();
    let mut saved = proposed("1.1.0", branch, cases["pin_check"].clone());
    outstanding_pin(&mut saved, &cases["pin_check"]);
    let summary = compact_summary(&saved);
    assert!(
        summary.contains("Applying the proposal requires updating"),
        "{summary}"
    );
    assert!(
        summary.contains(
            "Advisory check for crates:accelerator@1.0.0 could not determine which advisories apply"
        ),
        "{summary}"
    );
    assert!(!summary.contains("Update version constraint"), "{summary}");
}

#[test]
fn audit_cargo_workspace_retained_release_names_requester_and_independent_check() {
    let cases = controls();
    let saved = rejected("2.0.0", &cargo_issue(&cases, "retained"));
    check_human(
        &saved,
        &[
            "leave the affected upgrade-route 1.0.0 locked",
            "stable-anchor@1.0.0 still requires it (>=1.0.0)",
            "The service checked advisories separately from the Cargo edit",
            CHECK,
        ],
        &[PIN, "Suggested fix", "Suggested updates", ADDITION],
    );
    let facts: Value = serde_json::from_slice(&replay(&saved, &["--json"]).stdout).expect("facts");
    assert_eq!(
        facts["remediation"]["recommendations"][0]["search_details"][0]["added_dependency"]["issues"]
            [0],
        cases["retained"]
    );
}

#[test]
fn audit_cargo_workspace_catalog_stop_names_package_and_operation() {
    let cases = controls();
    let mut branch = cargo_issue(&cases, "patch");
    branch["issues"][0]["reason"] = "cargo_catalog_unavailable".into();
    branch["issues"][0]["package"] = "accelerator".into();
    branch["issues"][0]["observed"] = "security_removed".into();
    let mut saved = rejected("1.1.0", &branch);
    let r = saved.pointer_mut(REC).expect("recommendation");
    r["outcome"] = "indeterminate".into();
    r["checks"]["parent_search"] = "limited".into();
    check_human(
        &saved,
        &[
            "Looking up Cargo versions for accelerator stopped in Cargo.toml",
            "The registry withdrew this package for security reasons",
        ],
        &[
            "security_removed",
            "cargo_catalog_unavailable",
            ADDITION,
            PIN,
        ],
    );
}

#[test]
fn audit_cargo_workspace_production_edit_uses_selected_groups() {
    // The all-groups control has a retaining requester. The production control reports
    // the edit as supported after that requester is reached only from a dev declaration.
    let cases = controls();
    let mut saved = proposed(
        "2.0.0",
        cases["addition"].clone(),
        cases["pin_check"].clone(),
    );
    saved["producer_report"]["selection"] = json!({"requested": ["cargo:production"]});
    check_human(
        &saved,
        &[&format!("{PIN} to =2.0.0"), ADDITION, CHECK],
        &["would leave the affected", "stable-anchor"],
    );
}
