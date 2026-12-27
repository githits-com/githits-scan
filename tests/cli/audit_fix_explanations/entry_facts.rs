//! Check that the human views keep material evidence with the action it qualifies.
use super::{MESSAGE, explanation, replay_report};
use crate::support::audit::combined;
use serde_json::{Value, json};
use std::fs;

fn rows(value: &Value) -> &[Value] {
    value.as_array().map_or(&[], Vec::as_slice)
}

fn string(value: &Value) -> &str {
    value.as_str().expect("text field")
}

fn coordinate(value: &Value) -> String {
    format!(
        "{}:{}@{}",
        string(&value["registry"]),
        string(&value["name"]),
        string(&value["version"])
    )
}

fn change_text(change: &Value) -> String {
    format!(
        "{}:{} {} -> {}",
        string(&change["registry"]),
        string(&change["name"]),
        string(&change["from_version"]),
        string(&change["target_version"])
    )
}

fn output(report: &Value, flags: &[&str]) -> String {
    let output = replay_report(report, flags);
    assert_eq!(output.status.code(), Some(1), "{}", super::stderr(&output));
    super::stdout(&output)
}

fn entry<'a>(text: &'a str, package: &str) -> Vec<&'a str> {
    let heading = format!("  {package}");
    text.lines()
        .skip_while(|line| **line != heading)
        .skip(1)
        .take_while(|line| line.is_empty() || line.starts_with("    "))
        .collect()
}

fn starts_update(line: &&str) -> bool {
    line.strip_prefix("    ").is_some_and(|body| {
        [
            "Upgrade:",
            "Upgrade together",
            "Candidate:",
            "Candidate together",
            "Candidate (project file needed)",
        ]
        .iter()
        .any(|start| body.starts_with(start))
    })
}

fn update(entry: &[&str], changes: &[String]) -> String {
    let starts: Vec<_> = entry
        .iter()
        .enumerate()
        .filter(|(_, line)| starts_update(line))
        .map(|(i, _)| i)
        .collect();
    let found = starts
        .iter()
        .enumerate()
        .map(|(i, &start)| {
            entry[start..starts.get(i + 1).copied().unwrap_or(entry.len())].join("\n")
        })
        .find(|block| {
            let mut lines = block.lines();
            let edits: Vec<_> = lines
                .next()
                .into_iter()
                .chain(lines.take_while(|line| line.starts_with("      ")))
                .collect();
            let edits = super::prose(&edits.join("\n"));
            let shown = changes
                .iter()
                .filter(|change| contains_change(&edits, change))
                .count();
            edits.matches(" -> ").count() == shown
                && (shown == changes.len()
                    || shown > 0
                        && edits.contains(&format!(
                            "with {} other dependency changes (see --details)",
                            changes.len() - shown
                        )))
        });
    assert!(
        found.is_some(),
        "no update block contains {changes:?} in {entry:?}"
    );
    found.expect("matching update block")
}

fn contains_change(text: &str, change: &str) -> bool {
    text.match_indices(change).any(|(start, _)| {
        text[start + change.len()..]
            .chars()
            .next()
            .is_none_or(char::is_whitespace)
    })
}

fn advisory_line(block: &str, label: &str) -> String {
    let mut lines = block.lines().skip_while(|line| {
        !line
            .strip_prefix("    ")
            .and_then(|line| line.strip_prefix(label))
            .is_some_and(|tail| tail.starts_with(':') || tail.starts_with(" ["))
    });
    lines
        .next()
        .into_iter()
        .chain(lines.take_while(|line| line.starts_with("        ")))
        .collect::<Vec<_>>()
        .join(" ")
}

fn unchecked_requests(record: &Value) -> impl Iterator<Item = &Value> {
    rows(&record["causes"])
        .iter()
        .filter(|cause| cause["reason"] == "native_applicability_not_checked")
        .flat_map(|cause| rows(&cause["witness"]["request_checks"]))
        .flat_map(|check| rows(&check["clauses"]))
        .filter(|clause| {
            clause["effective_membership"]["reason"] == "native_applicability_not_checked"
        })
        .map(|clause| &clause["request"])
}

fn check_unchecked_request(request: &Value, block: &str, details: &str) {
    let owner = string(&request["owner"]["name"]);
    let dependency = string(&request["dependency_name"]);
    let range = string(&request["requested_requirement"]);
    assert!(
        block.contains(&format!("{dependency} requirements"))
            && block.contains(&format!(
                "{owner}@{} needs {range}",
                string(&request["owner"]["version"])
            )),
        "missing unchecked requirement for {owner} {dependency} {range}: {block}"
    );
    assert!(
        details.contains(&format!(
            "{owner}@{} requires {dependency} {range}",
            string(&request["owner"]["version"])
        )),
        "missing detailed unchecked requirement for {owner} {dependency} {range}"
    );
}

fn check_blocking_request(request: &Value, block: &str, entry: &str, details: &str) {
    let (Some(owner), Some(requirement)) = (
        request["owner"]["name"].as_str(),
        request["requested_requirement"].as_str(),
    ) else {
        return;
    };
    let has_requirement = |text: &str| text.contains(owner) && text.contains(requirement);
    assert!(
        has_requirement(block) || has_requirement(entry),
        "missing blocking requirement for {owner} {requirement}: {block}"
    );
    assert!(
        has_requirement(details),
        "detail omitted {owner} {requirement}"
    );
}

fn check_update_advisories<'a>(
    block: &str,
    addressed: impl Iterator<Item = &'a Value>,
    subject: &str,
) {
    if !block.trim_start().starts_with("Upgrade") {
        return;
    }
    let fixes = advisory_line(block, "Fixes");
    for finding in addressed.filter(|f| coordinate(&f["coordinate"]) == subject) {
        let id = string(&finding["advisory_id"]);
        assert!(
            fixes.contains(id),
            "{subject} does not show {id} under its update: {block}"
        );
    }
}

fn evidence(input: &Value) -> (String, String) {
    let compact = output(input, &["--no-color"]);
    let details = super::prose(&output(input, &["--details", "--no-color"]));
    let report = input.get("producer_report").unwrap_or(input);
    let findings = rows(&report["findings"]["vulnerabilities"]);
    let recommendations = rows(&report["remediation"]["recommendations"]);

    for finding in findings {
        let subject = coordinate(&finding["coordinate"]);
        let id = string(&finding["advisory_id"]);
        assert!(
            entry(&compact, &subject).join(" ").contains(id),
            "{subject} {id}"
        );
        assert!(details.contains(id), "detail omitted {subject} {id}");
    }
    for record in recommendations {
        let changes: Vec<_> = rows(&record["changes"]).iter().map(change_text).collect();
        if changes.is_empty() {
            continue;
        }
        let addressed = rows(&record["addressed_finding_refs"])
            .iter()
            .filter_map(|index| findings.get(usize::try_from(index.as_u64()?).ok()?));
        let original = coordinate(&record["subject"]);
        let subject = if record["outcome"] == "partial"
            && !addressed
                .clone()
                .any(|finding| finding["coordinate"] == record["subject"])
        {
            addressed
                .clone()
                .next()
                .map_or(original, |finding| coordinate(&finding["coordinate"]))
        } else {
            original
        };
        let subject_entry = entry(&compact, &subject);
        let block = update(&subject_entry, &changes);
        for change in &changes {
            assert!(
                contains_change(&details, change),
                "detail omitted {subject}: {change}"
            );
        }
        check_update_advisories(&block, addressed, &subject);
        let block = super::prose(&block);
        for request in unchecked_requests(record) {
            check_unchecked_request(request, &block, &details);
        }
        let preamble: Vec<_> = subject_entry
            .iter()
            .copied()
            .take_while(|line| !starts_update(line))
            .collect();
        let preamble = super::prose(&preamble.join("\n"));
        for cause in rows(&record["causes"])
            .iter()
            .filter(|cause| cause["reason"] == "required_request_excludes_target")
        {
            let witness = &cause["witness"];
            let request = witness.get("request").unwrap_or(witness);
            check_blocking_request(request, &block, &preamble, &details);
        }
    }

    if recommendations.is_empty() {
        let limitation =
            "no recommendations returned; this does not establish that no mitigation exists";
        assert!(compact.contains(limitation));
        assert!(details.contains(limitation));
    }
    (compact, details)
}

fn unchecked_requirement(name: &str, range: &str) -> Value {
    let mut check: Value = serde_json::from_slice(include_bytes!(
        "../../fixtures/audit/joint-request-check.json"
    ))
    .expect("request check");
    let owner = json!({"name": name, "version": "2.1.0"});
    check["owner"] = owner.clone();
    check["clauses"][0]["request"]["owner"] = owner;
    check["clauses"][0]["request"]["requested_requirement"] = range.into();
    check["result"] = "unchecked".into();
    check["clauses"][0]["effective_membership"] = json!({
        "status": "unchecked", "reason": "native_applicability_not_checked"
    });
    json!({
        "kind": "unavailable", "operation": "membership", "reason": "native_applicability_not_checked",
        "next_action": "none_available", "witness": {"request_checks": [check]}
    })
}

fn synthetic_report() -> Value {
    let archive: Value =
        serde_json::from_slice(include_bytes!("../../fixtures/audit/analysis.json"))
            .expect("audit archive");
    let mut report = combined(archive["producer_report"].clone());
    let first = report["findings"]["vulnerabilities"][0].clone();
    let mut second = first.clone();
    second["advisory_id"] = "GHSA-overlap".into();
    let mut third = first.clone();
    third["advisory_id"] = "GHSA-still-open".into();
    report["findings"]["vulnerabilities"] = json!([first, second, third]);
    report["summary"]["vulnerabilities"] = 3.into();
    report["fix_explanations"] = json!([explanation(&[2], MESSAGE)]);

    let mut a = report["remediation"]["recommendations"][0].clone();
    a["changes"][1]["deprecated_target"] = false.into();
    a["checks"]["deprecated_target"] = false.into();
    a["finding_refs"] = json!([0, 1, 2]);
    a["remaining_finding_refs"] = json!([1, 2]);
    let mut b = a.clone();
    b["changes"][0]["target_version"] = "1.1.2".into();
    b["addressed_finding_refs"] = json!([0, 1]);
    b["remaining_finding_refs"] = json!([2]);
    let mut c = a.clone();
    c["changes"][0]["target_version"] = "1.1.3".into();
    c["checks"]["requirements"] = "blocked".into();
    c["causes"] = json!([
        unchecked_requirement("example-parent", "^1.1.0"),
        unchecked_requirement("other-parent", "^1.0.0"),
        {"kind": "blocker", "operation": "request", "reason": "required_request_excludes_target",
         "next_action": "review_requirement", "witness": {
             "owner": {"name": "example-blocker", "version": "2.0.0"},
             "owner_role": "third_party", "path": "package-lock.json", "kind": "dependency",
             "dependency_name": "demo", "requested_requirement": "<1.1.3",
             "requirement_status": "recorded", "basis": "lockfile"
         }}
    ]);
    report["remediation"]["recommendations"] = json!([a, b, c]);
    report
}

#[test]
fn audit_fix_explanations_preserve_facts_in_each_package_and_update() {
    let mut report = synthetic_report();
    let (compact, details) = evidence(&report);
    let first = update(
        &entry(&compact, "npm:demo@1.0.0"),
        &[
            "npm:demo 1.0.0 -> 1.1.1".into(),
            "npm:parent 2.0.0 -> 2.1.0".into(),
        ],
    );
    assert!(first.contains("Still open with this update:") && first.contains("GHSA-overlap"));
    assert!(details.contains("GHSA-still-open"));

    report["remediation"]["status"] = "limited".into();
    report["remediation"]["recommendations"] = json!([]);
    report["lifecycle"]["upstream_support"] =
        serde_json::from_slice(include_bytes!("../../fixtures/audit/upstream-support.json"))
            .expect("support fixture");
    report["findings"]["vulnerabilities"][2]["verified_remedies"] = json!(["1.1.1"]);
    report["findings"]["vulnerabilities"][2]["fixed_in_versions"] =
        json!(["1.1.1", "1.1.2", "1.1.3", "1.1.4", "1.1.5"]);
    let (compact, details) = evidence(&report);
    let support = "Fix npm:demo@1.1.1 — security fixes ended 2026-09-01";
    assert!(
        entry(&compact, "npm:demo@1.0.0")
            .join(" ")
            .contains(support)
    );
    for text in [&super::prose(&compact), &details] {
        assert!(text.contains("Fix guidance is incomplete."), "{text}");
        assert!(text.contains(support), "{text}");
    }
    let compact = super::prose(&compact);
    assert!(compact.contains("Advisories name these fixed versions: 1.1.1, 1.1.2, 1.1.3, 1.1.4 and 1 more version (see --details)."));
    assert!(details.contains("advisory-reported fix versions: 1.1.1, 1.1.2, 1.1.3, 1.1.4, 1.1.5"));

    // Optional reports supplied by developers when checking saved, public-project audits.
    if let Some(directory) = std::env::var_os("GITHITS_SCAN_AUDIT_REPLAY_CASES") {
        let mut paths: Vec<_> = fs::read_dir(directory)
            .expect("saved reports")
            .map(|file| file.expect("saved report").path())
            .filter(|path| {
                path.extension()
                    .is_some_and(|extension| extension == "json")
            })
            .collect();
        paths.sort();
        assert!(!paths.is_empty(), "expected at least one saved report");
        for path in paths {
            let report: Value = serde_json::from_slice(&fs::read(path).expect("saved report"))
                .expect("valid saved report");
            evidence(&report);
        }
    }
}
