//! Binary rendering and archival contracts for grouped explanations of unresolved fixes.
use super::*;
use crate::support::audit::{combined_decisions, findings};
use serde_json::{Value, json};

const REASON: &str = "future_verification_state";
const MESSAGE: &str = "The project requirements in pyproject.toml could not be checked.";
const NEXT_STEP: &str = "Include pyproject.toml with the lockfile.";
const INVALID_SECTION: &str =
    "The report contains invalid fix explanation data, so Scan withheld the explanations.";

fn explanation(refs: &[usize], message: &str) -> Value {
    json!({
        "finding_refs": refs,
        "message": message,
        "next_step": NEXT_STEP,
        "reason": REASON,
        "facts": {"future_fact":{"items":[null,42,{"visible":false}]}}
    })
}

fn report(names: &[&str]) -> Value {
    let mut report = combined(findings());
    let original = report["findings"]["vulnerabilities"][0].clone();
    report["findings"]["vulnerabilities"] = Value::Array(
        names
            .iter()
            .enumerate()
            .map(|(index, name)| {
                let mut row = original.clone();
                row["coordinate"]["name"] = json!(name);
                row["advisory_id"] = json!(format!("GHSA-example-{index}"));
                row
            })
            .collect(),
    );
    report["summary"]["vulnerabilities"] = json!(names.len());
    report["summary"]["dependencies"] = json!(names.len() + 2);
    report
}

fn replay_report(input: &Value, flags: &[&str]) -> Output {
    let root = tempfile::tempdir().expect("replay directory");
    let file = root.path().join("audit.json");
    fs::write(&file, input.to_string()).expect("write replay fixture");
    offline(&file, flags)
}

fn rendered(output: &Output) -> String {
    assert_eq!(output.status.code(), Some(1), "{}", stderr(output));
    prose(&stdout(output))
}

#[test]
fn audit_fix_explanations_keep_service_wording_and_ignored_scope() {
    let mut input = report(&["basic-ftp", "lodash", "minimist"]);
    input["fix_explanations"] = json!([
        explanation(&[0, 1], MESSAGE),
        explanation(&[2], "No newer clean release of minimist was found.")
    ]);
    let archive = json!({
        "format": "githits-scan-analysis",
        "schema_version": 2,
        "writer_version": "0.9.0",
        "producer_report": input,
        "selected_manifests": ["package-lock.json"],
        "audit_policy": {"ignore":[
            {"id":"GHSA-example-1","reason":"Reviewed this finding"},
            {"id":"GHSA-example-2","reason":"Reviewed this finding"}
        ]}
    });
    let text = rendered(&replay_report(&archive, &["--no-color"]));
    let guidance = text
        .split_once("Why fixes could not be verified")
        .expect("guidance")
        .1;
    assert!(guidance.contains("npm:basic-ftp@1.0.0"), "{guidance}");
    assert!(guidance.contains("GHSA-example-0"), "{guidance}");
    assert!(!guidance.contains("npm:lodash@1.0.0"), "{guidance}");
    assert!(!guidance.contains("more explanation"), "{guidance}");
    assert!(
        !text.contains("No newer clean release of minimist"),
        "{text}"
    );
    assert_eq!(text.matches(MESSAGE).count(), 1);
    assert_eq!(text.matches(NEXT_STEP).count(), 1);
    assert!(text.contains(&format!("action: {NEXT_STEP}")), "{text}");
    assert!(!text.contains(REASON) && !text.contains("future_fact"));

    let details = rendered(&replay_report(&archive, &["--details", "--no-color"]));
    let guidance = details
        .split_once("Why fixes could not be verified")
        .expect("guidance")
        .1;
    assert!(guidance.contains("GHSA-example-1 (ignored)"), "{guidance}");
    assert!(guidance.contains("GHSA-example-2 (ignored)"), "{guidance}");
    assert_eq!(details.matches(MESSAGE).count(), 1);
    assert!(
        details.contains(&format!("action: {NEXT_STEP}")),
        "{details}"
    );
    assert!(
        details.contains("No newer clean release of minimist"),
        "{details}"
    );

    let sarif: Value =
        serde_json::from_slice(&replay_report(&archive, &["--sarif"]).stdout).expect("SARIF");
    let notes = sarif["runs"][0]["invocations"][0]["toolExecutionNotifications"]
        .as_array()
        .expect("SARIF notifications")
        .iter()
        .filter_map(|note| note["message"]["text"].as_str())
        .filter(|text| {
            text.contains(MESSAGE) || text.contains("No newer clean release of minimist")
        })
        .collect::<Vec<_>>()
        .join("\n");
    assert_eq!(notes.matches(MESSAGE).count(), 1);
    assert_eq!(notes.matches(NEXT_STEP).count(), 1);
    assert!(notes.contains(&format!("action: {NEXT_STEP}")), "{notes}");
    assert!(notes.contains("npm:basic-ftp@1.0.0"), "{notes}");
    for hidden in [
        "future_fact",
        REASON,
        "finding_refs",
        "npm:lodash",
        "minimist",
    ] {
        assert!(!notes.contains(hidden), "{notes}");
    }
    assert_eq!(
        sarif["runs"][0]["results"]
            .as_array()
            .expect("results")
            .len(),
        1
    );

    assert_fix_explanation_json(&archive);
    let mut ignored = archive;
    ignored["audit_policy"]["ignore"]
        .as_array_mut()
        .expect("ignore entries")
        .push(json!({"id":"GHSA-example-0","reason":"Reviewed this finding"}));
    let compact = rendered(&replay_report(&ignored, &["--no-color"]));
    assert!(
        !compact.contains("Why fixes could not be verified"),
        "{compact}"
    );
    let details = rendered(&replay_report(&ignored, &["--details", "--no-color"]));
    assert!(details.contains("GHSA-example-0 (ignored)") && details.contains(MESSAGE));
}

fn assert_fix_explanation_json(archive: &Value) {
    for (flag, schema) in [("--json", 3), ("--presentation-json", 1)] {
        let output = replay_report(archive, &[flag]);
        assert_eq!(output.status.code(), Some(1));
        let doc: Value = serde_json::from_slice(&output.stdout).expect("JSON");
        assert_eq!(doc["schema_version"], schema);
        let audit = if schema == 1 { &doc["audit"] } else { &doc };
        assert_eq!(
            audit["fix_explanations"],
            archive["producer_report"]["fix_explanations"]
        );
        assert_eq!(audit["vulnerabilities"][1]["package"], "npm:lodash@1.0.0");
        assert_eq!(audit["vulnerabilities"][1]["ignored"], true);
    }
}

#[test]
fn audit_fix_explanations_bound_rows_and_packages_in_preview() {
    let mut input = report(&[
        "basic-ftp",
        "lodash",
        "minimist",
        "picomatch",
        "yaml",
        "qs",
        "undici",
        "glob",
        "semver",
        "yargs",
        "chalk",
        "elliptic",
        "axios",
    ]);
    let without_action = |mut row: Value| {
        row["next_step"] = json!(" \t ");
        row
    };
    let first = without_action(explanation(&[0, 1, 2, 3, 4], MESSAGE));
    let additional = (5..13).map(|i| {
        let row = explanation(&[i], &format!("Verification check {i} was missing."));
        if i == 12 { row } else { without_action(row) }
    });
    input["fix_explanations"] = json!(std::iter::once(first).chain(additional).collect::<Vec<_>>());

    let compact = rendered(&replay_report(&input, &["--no-color"]));
    assert!(
        compact.contains("1 more package") && compact.contains("1 more explanation"),
        "{compact}"
    );
    let action = compact
        .find("Verification check 12 was missing.")
        .expect("action group");
    let broad = compact.find(MESSAGE).expect("broad group");
    let five = compact
        .find("Verification check 5 was missing.")
        .expect("first tied group");
    let six = compact
        .find("Verification check 6 was missing.")
        .expect("second tied group");
    assert!(action < broad && broad < five && five < six, "{compact}");
    assert_eq!(compact.matches("action:").count(), 1, "{compact}");
    assert!(
        !compact.contains("Verification check 11 was missing."),
        "{compact}"
    );
    let details = rendered(&replay_report(&input, &["--details", "--no-color"]));
    assert!(
        details.contains("Verification check 12 was missing."),
        "{details}"
    );
    assert!(details.contains("GHSA-example-4"), "{details}");
    assert!(
        details.find(MESSAGE).expect("first producer group")
            < details
                .find("Verification check 12 was missing.")
                .expect("last producer group")
    );
    for flag in ["--json", "--presentation-json"] {
        let output = replay_report(&input, &[flag]);
        assert_eq!(output.status.code(), Some(1));
        let doc: Value = serde_json::from_slice(&output.stdout).expect("audit JSON");
        let audit = doc.get("audit").unwrap_or(&doc);
        assert_eq!(audit["fix_explanations"], input["fix_explanations"]);
    }

    let output = replay_report(&input, &["--sarif"]);
    assert_eq!(output.status.code(), Some(1));
    let sarif: Value = serde_json::from_slice(&output.stdout).expect("SARIF");
    let notes = sarif["runs"][0]["invocations"][0]["toolExecutionNotifications"]
        .as_array()
        .expect("SARIF notifications");
    let position = |message| {
        notes
            .iter()
            .filter_map(|note| note["message"]["text"].as_str())
            .position(|text| text.contains(message))
            .expect("explanation notice")
    };
    assert!(position(MESSAGE) < position("Verification check 12 was missing."));
}

#[test]
fn audit_fix_explanations_default_keeps_every_action_group() {
    let names = ["minimist"; 12];
    let mut input = report(&names);
    let mut rows: Vec<_> = (0..10)
        .map(|index| {
            explanation(
                &[index],
                &format!("Verification check {index} was missing."),
            )
        })
        .collect();
    let mut non_action = explanation(&[10, 11], "No action supplied for these findings.");
    non_action["next_step"] = Value::Null;
    rows.push(non_action);
    input["fix_explanations"] = json!(rows);

    let text = rendered(&replay_report(&input, &["--no-color"]));
    for index in 0..10 {
        assert!(
            text.contains(&format!("Verification check {index} was missing.")),
            "{text}"
        );
    }
    assert_eq!(text.matches("action:").count(), 10, "{text}");
    assert!(
        !text.contains("No action supplied for these findings."),
        "{text}"
    );
    assert!(
        text.contains("Use --details to see 1 more explanation."),
        "{text}"
    );
}

#[test]
fn audit_fix_explanations_rank_by_active_findings() {
    let mut input = report(&["basic-ftp", "lodash", "minimist", "picomatch", "yaml"]);
    input["fix_explanations"] = json!([
        explanation(&[0, 1, 2], "Only one unignored finding."),
        explanation(&[3, 4], "Two unignored findings.")
    ]);
    let archive = json!({
        "format": "githits-scan-analysis",
        "schema_version": 2,
        "writer_version": "0.9.0",
        "producer_report": input,
        "selected_manifests": ["package-lock.json"],
        "audit_policy": {"ignore":[
            {"id":"GHSA-example-1","reason":"Reviewed this finding"},
            {"id":"GHSA-example-2","reason":"Reviewed this finding"}
        ]}
    });
    let text = rendered(&replay_report(&archive, &["--no-color"]));
    assert!(
        text.find("Two unignored findings.")
            .expect("two active findings")
            < text
                .find("Only one unignored finding.")
                .expect("one active finding"),
        "{text}"
    );
}

#[test]
fn audit_fix_explanations_share_a_common_action_note_only_in_text() {
    let mut input = report(&["minimist", "lodash"]);
    let note = "An existing peer conflict can stop this update.";
    let steps = [
        format!("Allow minimist. Update the lockfile and audit again. {note}"),
        format!("Allow lodash. Update the lockfile and audit again. {note}"),
    ];
    let mut first = explanation(&[0], MESSAGE);
    first["next_step"] = json!(steps[0]);
    let mut second = explanation(&[1], "The lodash requirement blocks the fix.");
    second["next_step"] = json!(steps[1]);
    input["fix_explanations"] = json!([first, second]);

    for flags in [&["--no-color"][..], &["--details", "--no-color"][..]] {
        let text = rendered(&replay_report(&input, flags));
        assert_eq!(text.matches(note).count(), 1, "{text}");
        assert!(
            text.contains(&format!("Applies to every action below: {note}")),
            "{text}"
        );
        for package in ["minimist", "lodash"] {
            assert!(
                text.contains(&format!(
                    "action: Allow {package}. Update the lockfile and audit again."
                )),
                "{text}"
            );
        }
    }

    let output = replay_report(&input, &["--json"]);
    assert_eq!(output.status.code(), Some(1));
    let audit: Value = serde_json::from_slice(&output.stdout).expect("audit JSON");
    assert_eq!(audit["fix_explanations"], input["fix_explanations"]);
    let output = replay_report(&input, &["--sarif"]);
    assert_eq!(output.status.code(), Some(1));
    let sarif: Value = serde_json::from_slice(&output.stdout).expect("SARIF");
    let notes = sarif["runs"][0]["invocations"][0]["toolExecutionNotifications"]
        .as_array()
        .expect("SARIF notifications");
    for step in &steps {
        assert!(
            notes
                .iter()
                .filter_map(|note| note["message"]["text"].as_str())
                .any(|message| message.contains(step)),
            "{notes:?}"
        );
    }

    input["fix_explanations"][1]["next_step"] = json!("Allow lodash. Run the resolver.");
    let text = rendered(&replay_report(&input, &["--no-color"]));
    assert!(!text.contains("Applies to every action below:"), "{text}");
    assert!(text.contains(&steps[0]), "{text}");
    assert!(
        text.contains("action: Allow lodash. Run the resolver."),
        "{text}"
    );

    input["fix_explanations"][0]["next_step"] = json!("Allow minimist. Run the resolver.");
    let text = rendered(&replay_report(&input, &["--no-color"]));
    assert!(
        text.contains("Applies to every action below: Run the resolver."),
        "{text}"
    );
    assert_eq!(text.matches("Run the resolver.").count(), 1, "{text}");

    input["fix_explanations"][1]["next_step"] = Value::Null;
    let text = rendered(&replay_report(&input, &["--no-color"]));
    assert!(!text.contains("Applies to every action below:"), "{text}");
    assert!(
        text.contains("action: Allow minimist. Run the resolver."),
        "{text}"
    );
}

#[test]
fn audit_fix_explanations_isolate_bad_references() {
    let mut input = report(&["minimist", "lodash"]);
    let baseline = replay_report(&input, &["--json"]);
    let baseline: Value = serde_json::from_slice(&baseline.stdout).expect("baseline JSON");
    let invalid_refs = [
        json!([0, 1000]),
        json!([0, -1]),
        json!(["0"]),
        json!([0, 0]),
        json!([1, 0]),
        json!([]),
    ];
    let mut cases: Vec<_> = invalid_refs
        .into_iter()
        .map(|invalid| {
            let mut row = explanation(&[0], MESSAGE);
            row["finding_refs"] = invalid;
            json!([row])
        })
        .collect();
    cases.push(json!([
        explanation(&[0], MESSAGE),
        explanation(&[0], "Conflicting group.")
    ]));
    cases.push(Value::Null);
    cases.push(json!({"message":"Expected an array of explanations."}));
    cases.push(json!([[[0], REASON, MESSAGE, NEXT_STEP, {}]]));
    let mut malformed = explanation(&[1], "Missing message.");
    malformed.as_object_mut().expect("row").remove("message");
    cases.push(json!([explanation(&[0], MESSAGE), malformed]));
    for section in cases {
        input["fix_explanations"] = section;
        let output = replay_report(&input, &["--json"]);
        assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
        let json: Value = serde_json::from_slice(&output.stdout).expect("audit JSON");
        assert!(json.get("fix_explanations").is_none());
        assert!(
            json["limitations"]
                .as_array()
                .expect("limitations")
                .contains(&json!(INVALID_SECTION))
        );
        for existing in [
            "vulnerabilities",
            "remediation",
            "incomplete",
            "actionable_incomplete",
        ] {
            assert_eq!(json[existing], baseline[existing], "{existing}");
        }
        let text = rendered(&replay_report(&input, &["--no-color"]));
        assert!(text.contains(INVALID_SECTION));
        assert!(!text.contains(MESSAGE));
    }
}

#[test]
fn audit_fix_explanations_escape_terminal_controls_in_both_service_strings() {
    let mut input = report(&["minimist"]);
    let mut row = explanation(&[0], "Check failed.\n\u{1b}[31mMissing input.");
    row["next_step"] = json!("Include the manifest.\n\u{1b}[0m");
    input["fix_explanations"] = json!([row]);
    let text = rendered(&replay_report(&input, &["--no-color"]));
    assert!(!text.contains('\u{1b}'), "{text}");
    assert!(
        text.contains(r"Check failed.\n\u{1b}[31mMissing input."),
        "{text}"
    );
    assert!(text.contains(r"Include the manifest.\n\u{1b}[0m"), "{text}");

    let output = replay_report(&input, &["--sarif"]);
    assert_eq!(output.status.code(), Some(1));
    let sarif: Value = serde_json::from_slice(&output.stdout).expect("SARIF");
    let message = sarif["runs"][0]["invocations"][0]["toolExecutionNotifications"]
        .as_array()
        .expect("SARIF notifications")
        .iter()
        .filter_map(|note| note["message"]["text"].as_str())
        .find(|message| message.contains("Check failed."))
        .expect("fix explanation notice");
    assert!(!message.contains(['\u{1b}', '\n']), "{message:?}");
    assert!(
        message.contains(r"Check failed.\n\u{{1b}}[31mMissing input."),
        "{message:?}"
    );
    assert!(
        message.contains(r"Include the manifest.\n\u{{1b}}[0m"),
        "{message:?}"
    );
}

#[test]
fn audit_fix_explanations_empty_and_older_reports_keep_text() {
    let mut input = report(&["minimist"]);
    let absent = replay_report(&input, &["--no-color"]);
    input["fix_explanations"] = json!([]);
    assert_eq!(replay_report(&input, &["--no-color"]).stdout, absent.stdout);
    let output = replay_report(&input, &["--json"]);
    let fact: Value = serde_json::from_slice(&output.stdout).expect("audit JSON");
    assert_eq!(fact["fix_explanations"], json!([]));
    input["schema_version"] = json!(5);
    input["lifecycle"]
        .as_object_mut()
        .expect("lifecycle")
        .remove("upstream_support");
    let legacy = replay_report(&input, &["--json"]);
    input["fix_explanations"] = json!({"future":"this field is ignored on older versions"});
    let same = replay_report(&input, &["--json"]);
    assert_eq!(same.status.code(), Some(1), "{}", stderr(&same));
    assert_eq!(same.stdout, legacy.stdout);
}

#[test]
fn audit_fix_explanations_preserve_distinct_candidate_evidence_in_details() {
    let mut input = combined_decisions();
    input["fix_explanations"] = json!([explanation(&[0], MESSAGE)]);
    input["remediation"]["scope_causes"] = json!([]);
    input["remediation"]["path_explanations"][1]["causes"][0] = json!({
        "kind": "blocker",
        "operation": "advisories",
        "reason": "introduced_affected_release",
        "next_action": "consider_another_release",
        "witness": {
            "coordinate": {"registry":"npm","name":"demo","version":"1.2.0"},
            "advisory_ids": ["GHSA-candidate-only"]
        }
    });
    let compact = rendered(&replay_report(&input, &["--no-color"]));
    assert!(compact.contains(MESSAGE));
    assert!(compact.contains("more candidate attempts"), "{compact}");
    assert!(
        !compact.contains("What limited the upgrade search"),
        "{compact}"
    );
    assert!(!compact.contains("example-parent@1.0.0"), "{compact}");
    let details = rendered(&replay_report(&input, &["--details", "--no-color"]));
    assert!(details.contains(MESSAGE));
    assert!(
        details.contains("example-parent@1.0.0 requires demo <2"),
        "{details}"
    );
    assert!(
        details.contains("Candidate npm:demo@1.0.0 -> 2.0.0"),
        "{details}"
    );
    assert!(details.contains("GHSA-candidate-only"), "{details}");
}

#[test]
fn audit_fix_explanations_keep_candidate_recovery_even_beyond_the_preview() {
    let mut input = combined_decisions();
    let findings = input["findings"]["vulnerabilities"]
        .as_array_mut()
        .expect("findings");
    let finding = findings[0].clone();
    for i in 1..=8 {
        let mut extra = finding.clone();
        extra["advisory_id"] = json!(format!("GHSA-preview-{i}"));
        findings.push(extra);
    }
    input["summary"]["vulnerabilities"] = json!(9);
    let mut rows: Vec<_> = (1..=8).map(|i| explanation(&[i], MESSAGE)).collect();
    let mut ninth = explanation(&[0], "The ninth explanation has no next step.");
    ninth["next_step"] = Value::Null;
    rows.push(ninth);
    input["fix_explanations"] = json!(rows);
    input["remediation"]["path_explanations"][0]["causes"][0]["next_action"] =
        json!("supply_project_input");
    input["remediation"]["recommendations"][0]["project_verification"] = json!({
        "outcome": "incomplete",
        "scopes": [{
            "outcome": "incomplete",
            "paths": ["package-lock.json"],
            "change_refs": [0],
            "reason": {
                "code": "project_input_missing",
                "message": "The project input package.json is missing.",
                "next_action": "supply_project_input"
            }
        }]
    });
    let compact = rendered(&replay_report(&input, &["--no-color"]));
    assert!(!compact.contains("The ninth explanation has no next step."));
    assert!(
        compact.contains("Candidate npm:demo@1.0.0 -> 2.0.0"),
        "{compact}"
    );
    assert!(
        compact.contains("Candidate npm:demo@1.0.0 -> 1.2.0"),
        "{compact}"
    );
    assert!(
        compact.contains(
            "Supply the project input identified by the check, then run the audit again."
        ),
        "{compact}"
    );
    assert!(
        compact.contains("The project input package.json is missing."),
        "{compact}"
    );
    assert!(
        compact.contains("Supply the project input identified by the check."),
        "{compact}"
    );
    input["fix_explanations"][0]["next_step"] = Value::Null;
    input["fix_explanations"][8]["next_step"] = json!(NEXT_STEP);
    let ranked = rendered(&replay_report(&input, &["--no-color"]));
    assert!(ranked.contains(&format!("action: {NEXT_STEP}")), "{ranked}");
    assert!(
        ranked.contains("Candidate npm:demo@1.0.0 -> 2.0.0"),
        "{ranked}"
    );
    assert!(
        !ranked.contains("Candidate npm:demo@1.0.0 -> 1.2.0"),
        "{ranked}"
    );
}

#[test]
fn audit_fix_explanations_keep_malformed_section_unavailable_on_replay() {
    let root = repo();
    let file = root.path().join("malformed-analysis.json");
    let mut input = report(&["minimist"]);
    input["fix_explanations"] = json!([explanation(&[0], MESSAGE)]);
    acknowledge_default_release_age(&mut input);
    // Use the raw responder so the test sends both members to the online decoder.
    let encoded = input.to_string();
    let member = format!(r#""next_step":"{NEXT_STEP}""#);
    let malformed = encoded.replacen(
        &member,
        &format!(r#"{member},"next_step":"Other action.""#),
        1,
    );
    assert_ne!(malformed, encoded);
    let mock = raw_server(malformed.as_bytes());
    let online = run(
        root.path(),
        Some(&mock.origin()),
        &[
            "--save-analysis",
            file.to_str().expect("archive path"),
            "--json",
            "--quiet",
        ],
    );
    let stored: Value =
        serde_json::from_slice(&fs::read(&file).expect("saved analysis")).expect("archive JSON");
    assert_eq!(
        stored["producer_report"].get("fix_explanations"),
        Some(&Value::Null)
    );
    for output in [online, offline(&file, &["--json"])] {
        assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
        let audit: Value = serde_json::from_slice(&output.stdout).expect("audit JSON");
        assert_eq!(audit["vulnerabilities"][0]["package"], "npm:minimist@1.0.0");
        assert!(audit.get("fix_explanations").is_none());
        assert!(
            audit["limitations"]
                .as_array()
                .expect("limitations")
                .contains(&json!(INVALID_SECTION))
        );
    }
}

#[test]
fn audit_fix_explanations_save_and_replay_same_rows() {
    let root = repo();
    let file = root.path().join("analysis.json");
    let mut input = report(&["minimist"]);
    input["fix_explanations"] = json!([explanation(&[0], MESSAGE)]);
    let mock = server(&serde_json::to_vec(&input).expect("report"));
    let online = run(
        root.path(),
        Some(&mock.origin()),
        &[
            "--save-analysis",
            file.to_str().expect("archive path"),
            "--json",
            "--quiet",
        ],
    );
    assert_eq!(online.status.code(), Some(1), "{}", stderr(&online));
    for output in [online, offline(&file, &["--json"])] {
        assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
        let audit: Value = serde_json::from_slice(&output.stdout).expect("audit JSON");
        assert_eq!(audit["fix_explanations"], input["fix_explanations"]);
    }
}
