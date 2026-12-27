//! Finding labels and coverage advice through saved and online binary paths.
use super::*;
use serde_json::{Value, json};

type Case = (
    Option<f64>,
    Option<&'static str>,
    Option<&'static str>,
    Option<&'static str>,
);

const CASES: &[Case] = &[
    (
        Some(7.0),
        Some("CVSS_V2"),
        Some("CVSS 7"),
        Some("CVSS_V2 7"),
    ),
    (
        Some(7.4),
        Some("CVSS_V3"),
        Some("CVSS 7.4"),
        Some("CVSS_V3 7.4"),
    ),
    (
        Some(9.1),
        Some("CVSS_V4"),
        Some("CVSS 9.1"),
        Some("CVSS_V4 9.1"),
    ),
    (Some(7.0), Some("CVSS"), Some("CVSS 7"), Some("CVSS 7")),
    (
        Some(6.0),
        Some("SEVERITY_LABEL"),
        Some("estimated severity 6"),
        Some("SEVERITY_LABEL 6"),
    ),
    (
        Some(0.0),
        Some("SEVERITY_LABEL"),
        Some("estimated severity 0"),
        Some("SEVERITY_LABEL 0"),
    ),
    (Some(4.0), None, Some("severity 4"), Some("score 4")),
    (Some(2.0), Some(""), Some("severity 2"), Some(" 2")),
    (
        Some(4.0),
        Some("FUTURE\nsource"),
        Some("severity 4; source: FUTURE\\nsource"),
        Some("FUTURE\nsource 4"),
    ),
    (None, Some("CVSS_V3"), None, None),
    (None, None, None, None),
];

fn archive() -> Value {
    serde_json::from_slice(include_bytes!("../fixtures/audit/analysis.json"))
        .expect("authored archive")
}

fn assert_facts(finding: &Value, case: &Case) {
    for (key, expected) in [
        ("severity", case.3.map(|s| json!(s))),
        ("severity_score", case.0.map(|s| json!(s))),
        ("severity_type", case.1.map(|s| json!(s))),
    ] {
        assert_eq!(finding.get(key), expected.as_ref(), "{key}: {finding}");
    }
}

fn assert_label(text: &str, label: Option<&str>) {
    let advisory = text
        .lines()
        .find(|line| line.contains("GHSA-"))
        .expect("visible advisory");
    if let Some(label) = label {
        assert!(advisory.contains(&format!("({label})")), "{advisory}");
    } else {
        assert!(
            !advisory.contains('('),
            "no severity placeholder: {advisory}"
        );
    }
    assert!(!advisory.contains("CVSS_V"), "{advisory}");
    assert!(!advisory.contains("SEVERITY_LABEL"), "{advisory}");
}

fn assert_saved_case(path: &Path, case: &Case, covered: bool) {
    let mut input = archive();
    let finding = &mut input["producer_report"]["findings"]["vulnerabilities"][0];
    finding["severity_score"] = json!(case.0);
    finding["severity_type"] = json!(case.1);
    if !covered {
        input["producer_report"]
            .as_object_mut()
            .expect("producer object")
            .remove("remediation");
    }
    let bytes = serde_json::to_vec(&input).expect("archive JSON");
    fs::write(path, &bytes).expect("write archive");
    for args in [
        vec!["--no-color"],
        vec!["--details", "--no-color"],
        vec!["--explain", "npm:demo@1.0.0", "--no-color"],
    ] {
        let output = offline(path, &args);
        assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
        assert!(output.stderr.is_empty(), "{}", stderr(&output));
        assert_label(&stdout(&output), case.2);
    }
    for (args, field, schema) in [
        (vec!["--json"], "vulnerabilities", 3),
        (vec!["--explain", "npm:demo@1.0.0", "--json"], "problems", 2),
    ] {
        let output = offline(path, &args);
        assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
        assert!(output.stderr.is_empty(), "{}", stderr(&output));
        let view: Value = serde_json::from_slice(&output.stdout).expect("view JSON");
        assert_facts(&view[field][0], case);
        assert_eq!(view["schema_version"], schema, "{view}");
    }
    assert_eq!(fs::read(path).expect("unchanged archive"), bytes);
}

#[test]
fn audit_presentation_saved_severity_preserves_facts_and_readable_labels() {
    let root = repo();
    let path = root.path().join("analysis.json");
    for case in CASES {
        for covered in [false, true] {
            assert_saved_case(&path, case, covered);
        }
    }
}

#[test]
fn audit_presentation_keeps_typed_and_display_severity() {
    let root = repo();
    let case = &CASES[1];
    let mut input = fixture();
    input["findings"]["vulnerabilities"][0]["severity_score"] = json!(case.0);
    input["findings"]["vulnerabilities"][0]["severity_type"] = json!(case.1);
    input["findings"]["vulnerabilities"][0]["summary"] = "Authored example vulnerability".into();
    let bytes = serde_json::to_vec(&input).expect("native JSON");
    let s = server(&bytes);
    let output = run(root.path(), Some(&s.origin()), &["--json"]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    let view: Value = serde_json::from_slice(&output.stdout).expect("view JSON");
    assert_facts(&view["vulnerabilities"][0], case);
    let s = server(&bytes);
    let output = run(root.path(), Some(&s.origin()), &["--no-color"]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert_label(&stdout(&output), case.2);
}

#[test]
fn audit_presentation_archive_replay_matches_recorded_analysis() {
    let root = repo();
    let path = root.path().join("analysis.json");
    let mut input = archive();
    input["producer_report"] = combined(input["producer_report"].take());
    acknowledge_default_release_age(&mut input["producer_report"]);
    let bytes = serde_json::to_vec(&input).expect("archive JSON");
    fs::write(&path, &bytes).expect("archive");
    let s = server(&serde_json::to_vec(&input["producer_report"]).expect("producer JSON"));
    let online = run(root.path(), Some(&s.origin()), &["--json", "--quiet"]);
    assert_eq!(online.status.code(), Some(1), "{}", stderr(&online));
    let expected: Value = serde_json::from_slice(&online.stdout).expect("online JSON");
    fs::write(root.path().join("githits-scan.toml"), "invalid [").expect("poison config");
    let output = offline(&path, &["--json"]);
    assert_eq!(output.status.code(), online.status.code());
    assert!(output.stderr.is_empty(), "{}", stderr(&output));
    let mut actual: Value = serde_json::from_slice(&output.stdout).expect("offline JSON");
    actual.as_object_mut().expect("view").remove("analysis");
    assert_eq!(
        actual, expected,
        "all finding and coverage facts survive replay"
    );
    assert_eq!(fs::read(&path).expect("unchanged archive"), bytes);
    assert_eq!(
        s.requests().len(),
        3,
        "only the loopback online analysis submits"
    );
}

#[test]
fn audit_presentation_new_dependency_limit_keeps_raw_codes_in_facts_and_coverage() {
    let root = repo();
    let path = root.path().join("analysis.json");
    let mut input = archive();
    input["producer_report"]["remediation"]["recommendations"][0]["limitations"] =
        json!(["new_dependency_not_checked", "future_limit"]);
    fs::write(&path, serde_json::to_vec(&input).expect("JSON")).expect("archive");
    for args in [vec!["--no-color"], vec!["--explain", "npm:demo@1.0.0"]] {
        let output = offline(&path, &args);
        assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
        let text = prose(&stdout(&output)).to_ascii_lowercase();
        assert!(
            text.contains("the service could not verify a dependency required by this candidate"),
            "{text}"
        );
        assert!(!text.contains("new_dependency_not_checked"), "{text}");
        assert!(text.contains("the service reported future limit"), "{text}");
        assert!(!text.contains("future_limit"), "{text}");
    }
    let output = offline(&path, &["--json"]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    let view: Value = serde_json::from_slice(&output.stdout).expect("JSON");
    assert_eq!(
        view["remediation"]["recommendations"][0]["limitations"],
        json!(["new_dependency_not_checked", "future_limit"])
    );
    let baseline = archive();
    fs::write(&path, serde_json::to_vec(&baseline).expect("JSON")).expect("archive");
    let output = offline(&path, &["--json"]);
    let original: Value = serde_json::from_slice(&output.stdout).expect("baseline JSON");
    for field in ["summary", "incomplete", "issues", "vulnerabilities"] {
        assert_eq!(view.get(field), original.get(field), "{field}");
    }
}

#[test]
fn audit_presentation_summary_is_compact_and_keeps_scope() {
    for (value, expected) in [
        (clean(), "2 dependencies"),
        (
            fixture(),
            "2 dependencies; 1 vulnerability, 1 package warning, 1 outdated version, 1 duplicate package",
        ),
    ] {
        let root = repo();
        let mock = server(&serde_json::to_vec(&value).expect("report"));
        let output = run(
            root.path(),
            Some(&mock.origin()),
            &["--quiet", "--no-color"],
        );
        let text = stdout(&output);
        assert_eq!(text.lines().nth(1), Some(expected), "{text}");
        assert!(
            !text.contains("0 vulnerabilities") && !text.contains("0 retained warnings"),
            "{text}"
        );
        assert_eq!(mock.requests().len(), 3);
    }
}

#[test]
fn audit_presentation_explains_unexpanded_dependency_lists_without_inventing_a_remedy() {
    let mut value = clean();
    value["unknowns"]["sources"] = json!([{"path":"go.mod","reasons":["not_expanded"]}]);
    value["summary"]["incomplete_sources"] = 1.into();
    let root = repo();
    let mock = server(&serde_json::to_vec(&value).expect("report"));
    let output = run(
        root.path(),
        Some(&mock.origin()),
        &["--quiet", "--no-color"],
    );
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    let text = stdout(&output);
    assert!(
        text.contains("No vulnerabilities were reported in the available evidence."),
        "{text}"
    );
    assert!(
        text.contains("transitive dependencies were not included [go.mod]"),
        "{text}"
    );
    assert!(
        !text.contains("not_expanded") && !text.contains("action:") && !text.contains("retry"),
        "{text}"
    );
    assert_eq!(mock.requests().len(), 3);
}

#[test]
fn audit_presentation_distinguishes_outdated_findings_from_vulnerabilities() {
    let mut value = clean();
    value["findings"]["outdated"] = fixture()["findings"]["outdated"].clone();
    value["summary"]["outdated"] = 1.into();
    let root = repo();
    for (change, explanation) in [
        ("major", "(major)"),
        ("minor", "(minor)"),
        ("patch", "(patch)"),
        (
            "unknown",
            "(the service did not classify the version change)",
        ),
        (
            "future_delta",
            "(this Scan version does not recognize the reported version change classification)",
        ),
    ] {
        value["findings"]["outdated"][0]["change_type"] = change.into();
        let report = serde_json::to_vec(&value).expect("report");
        let mock = server(&report);
        let output = run(root.path(), Some(&mock.origin()), &["--quiet", "--details"]);
        assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
        let text = stdout(&output);
        assert!(text.contains("1 outdated version"), "{text}");
        assert!(
            text.contains("No vulnerabilities were reported in the available evidence."),
            "{text}"
        );
        assert!(text.contains(explanation), "{text}");
        assert!(
            !text.contains("(unknown)") && !text.contains("(future_delta)"),
            "{text}"
        );
        assert_eq!(mock.requests().len(), 3);

        let mock = server(&report);
        let output = run(root.path(), Some(&mock.origin()), &["--json"]);
        assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
        let json: Value = serde_json::from_slice(&output.stdout).expect("audit JSON");
        assert_eq!(json["outdated"][0]["change"], change);
        assert_eq!(json["summary"]["vulnerabilities"], 0);
        assert_eq!(mock.requests().len(), 3);
    }
}

#[test]
fn audit_presentation_coverage_advice_matches_the_exact_vulnerable_package_once() {
    let root = repo();
    let path = root.path().join("gaps.json");
    let mut input = archive();
    let report = &mut input["producer_report"];
    let gap = json!({
        "message": "npm does not list demo 1.0.0.",
        "next_step": "Check your lockfile and cached copies.\nDo not reinstall.",
        "check": "registry", "reason": "version_not_listed", "retry_at": null
    });
    let row = json!({
        "coordinate": report["findings"]["vulnerabilities"][0]["coordinate"],
        "paths": ["package-lock.json"], "check": "vulnerabilities",
        "status": "affected", "reasons": ["source_unavailable"], "advisory_ids": [],
        "coverage_gaps": [gap, gap]
    });
    let mut other = row.clone();
    other["coordinate"]["version"] = "2.0.0".into();
    other["coverage_gaps"][0]["message"] = "Other version.".into();
    other["coverage_gaps"][0]["next_step"] = "Other advice.".into();
    other["coverage_gaps"]
        .as_array_mut()
        .expect("gaps")
        .truncate(1);
    report["unknowns"]["vulnerabilities"] = json!([other, row]);
    for covered in [true, false] {
        let report = &mut input["producer_report"];
        if covered {
            let mock = server(&serde_json::to_vec(report).expect("report"));
            let online = run(
                root.path(),
                Some(&mock.origin()),
                &["--details", "--save-analysis", path.to_str().expect("path")],
            );
            assert_eq!(online.status.code(), Some(1), "{}", stderr(&online));
            assert!(stdout(&online).contains("npm does not list demo 1.0.0."));
        } else {
            report
                .as_object_mut()
                .expect("report")
                .remove("remediation");
            let mut second = report["findings"]["vulnerabilities"][0].clone();
            second["advisory_id"] = "GHSA-second".into();
            report["findings"]["vulnerabilities"]
                .as_array_mut()
                .expect("findings")
                .push(second);
            report["summary"]["vulnerabilities"] = 2.into();
            fs::write(&path, input.to_string()).expect("write archive");
        }
        for args in [
            vec![],
            vec!["--details"],
            vec!["--explain", "npm:demo@1.0.0"],
        ] {
            let output = offline(&path, &args);
            assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
            let text = stdout(&output);
            assert_eq!(
                text.matches("npm does not list demo 1.0.0.").count(),
                1,
                "{text}"
            );
            assert_eq!(
                text.matches("Check your lockfile and cached copies.")
                    .count(),
                1,
                "{text}"
            );
            assert!(
                prose(&text).contains("Check your lockfile and cached copies. Do not reinstall."),
                "{text}"
            );
            assert!(!text.contains(r"\nDo not reinstall."), "{text}");
            assert!(
                !text.contains("Other advice.") && !text.contains("version_not_listed"),
                "{text}"
            );
        }
    }
}

#[test]
fn audit_presentation_distinguishes_a_malicious_pin_from_an_unlisted_version() {
    let root = repo();
    let path = root.path().join("removed.json");
    let mut input = archive();
    let report = &mut input["producer_report"];
    report["unknowns"]["vulnerabilities"] = json!([{
        "coordinate": report["findings"]["vulnerabilities"][0]["coordinate"],
        "paths": ["package-lock.json"], "check": "vulnerabilities",
        "status": "affected", "reasons": ["source_unavailable"], "advisory_ids": [],
        "coverage_gaps": [{
            "message": "A malware advisory affects demo 1.0.0. npm does not list demo 1.0.0.",
            "next_step": "Check your lockfile and cached copies.",
            "check": "release_metadata", "reason": "version_not_listed", "retry_at": null
        }]
    }]);
    for malicious in [true, false] {
        input["producer_report"]["findings"]["vulnerabilities"][0]["malicious"] = malicious.into();
        fs::write(&path, input.to_string()).expect("write archive");
        for args in [
            vec![],
            vec!["--details"],
            vec!["--explain", "npm:demo@1.0.0"],
        ] {
            let output = offline(&path, &args);
            assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
            let text = stdout(&output)
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            assert_eq!(
                text.contains("Your lockfile still pins demo 1.0.0"),
                malicious,
                "{text}"
            );
            assert_eq!(
                text.contains("Remove cached copies of this version before reinstalling."),
                malicious,
                "{text}"
            );
            assert_eq!(
                text.contains("Check your lockfile and cached copies."),
                !malicious,
                "{text}"
            );
        }
    }
}
