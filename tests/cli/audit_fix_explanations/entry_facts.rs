//! Check that the human views keep material evidence with the action it qualifies.
use super::{MESSAGE, explanation, replay_report};
use crate::support::audit::combined;
use serde_json::{Value, json};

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
    let update = find_update(entry, changes, |_| true);
    assert!(
        update.is_some(),
        "no update block contains {changes:?} in {entry:?}"
    );
    update.expect("matching update block")
}

fn find_update(
    entry: &[&str],
    changes: &[String],
    matches_evidence: impl Fn(&str) -> bool,
) -> Option<String> {
    let starts: Vec<_> = entry
        .iter()
        .enumerate()
        .filter(|(_, line)| starts_update(line))
        .map(|(i, _)| i)
        .collect();
    starts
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
                && matches_evidence(block)
                && (shown == changes.len()
                    || shown > 0
                        && edits.contains(&format!(
                            "with {} other dependency changes (see --details)",
                            changes.len() - shown
                        )))
        })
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
        .map(str::trim)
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
    let requirement = format!(
        "{owner}@{} requires {dependency} {range}",
        string(&request["owner"]["version"])
    );
    let short = format!(
        "{owner}@{} needs {range}",
        string(&request["owner"]["version"])
    );
    assert!(
        block.contains(&requirement) || block.contains(&short),
        "missing unchecked requirement {requirement}: {block}"
    );
    assert!(
        details.contains(&requirement),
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
    findings: impl Iterator<Item = &'a Value>,
    label: &str,
) {
    let advertised = advisory_line(block, label);
    for id in findings.filter_map(|finding| finding["advisory_id"].as_str()) {
        assert!(
            advertised.contains(id) || advertised.contains("(see --details or --json)"),
            "{label} omits {id}: {block}"
        );
    }
}

fn direct_change<'a>(record: &'a Value, finding: &Value) -> Option<&'a Value> {
    let coordinate = &finding["coordinate"];
    rows(&record["changes"]).iter().find(|change| {
        change["registry"] == coordinate["registry"]
            && change["name"] == coordinate["name"]
            && change["from_version"] == coordinate["version"]
            && rows(&finding["paths"])
                .iter()
                .any(|path| rows(&change["paths"]).contains(path))
    })
}

fn check_remaining_advisory(record: &Value, finding: &Value, block: &str) {
    let open = advisory_line(block, "Still open with this update");
    let id = string(&finding["advisory_id"]);
    let Some(change) = direct_change(record, finding) else {
        check_update_advisories(
            block,
            std::iter::once(finding),
            "Still open with this update",
        );
        return;
    };
    let target = &change["target_version"];
    let listed = ["verified_remedies", "fixed_in_versions"]
        .iter()
        .any(|field| rows(&finding[*field]).contains(target));
    if listed {
        assert!(!open.contains(id), "{id} lists {target} as a fix: {block}");
    }
}

fn preserves_unchanged_findings(record: &Value, findings: &[Value], block: &str) -> bool {
    let open = advisory_line(block, "Still open with this update");
    finding_refs(record, "remaining_finding_refs", findings)
        .filter(|f| direct_change(record, f).is_none())
        .all(|f| {
            open.contains(string(&f["advisory_id"])) || open.contains("(see --details or --json)")
        })
}

fn finding_refs<'a>(
    record: &'a Value,
    field: &str,
    findings: &'a [Value],
) -> impl Iterator<Item = &'a Value> + Clone {
    rows(&record[field])
        .iter()
        .filter_map(move |index| findings.get(usize::try_from(index.as_u64()?).ok()?))
}

fn check_omitted_update(record: &Value, recommendations: &[Value]) {
    let findings = rows(&record["addressed_finding_refs"]);
    if findings.is_empty() {
        return;
    }
    assert!(
        recommendations.iter().any(|other| {
            other["checks"]["requirements"] == "matched"
                && other["checks"]["advisories"] == "non_affecting"
                && rows(&record["changes"])
                    .iter()
                    .all(|edit| contains_edit(other, edit))
                && findings
                    .iter()
                    .all(|i| rows(&other["addressed_finding_refs"]).contains(i))
        }),
        "unexpectedly omitted {}",
        coordinate(&record["subject"])
    );
}

fn contains_edit(record: &Value, edit: &Value) -> bool {
    rows(&record["changes"]).iter().any(|selected| {
        change_text(edit) == change_text(selected)
            && edit["occurrence_refs"] == selected["occurrence_refs"]
    })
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
        let package = super::prose(&entry(&compact, &subject).join("\n"));
        assert!(
            package.contains(id)
                || package.contains("(see --details or --json)")
                || package.contains("advisories. See --details.")
                || package.contains("See the update for "),
            "{subject} {id}"
        );
        assert!(details.contains(id), "detail omitted {subject} {id}");
    }
    for record in recommendations {
        let changes: Vec<_> = rows(&record["changes"]).iter().map(change_text).collect();
        if changes.is_empty() {
            continue;
        }
        let addressed = finding_refs(record, "addressed_finding_refs", findings);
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
        for change in &changes {
            assert!(
                contains_change(&details, change),
                "detail omitted {subject}: {change}"
            );
        }
        let Some(block) = find_update(&subject_entry, &changes, |block| {
            preserves_unchanged_findings(record, findings, block)
        }) else {
            check_omitted_update(record, recommendations);
            continue;
        };
        let label = if block.trim_start().starts_with("Upgrade") {
            "Fixes"
        } else if record["checks"]["advisories"] == "non_affecting" {
            "Would address"
        } else {
            "Advisory fixes to verify"
        };
        check_update_advisories(&block, addressed.clone(), label);
        for finding in finding_refs(record, "remaining_finding_refs", findings) {
            check_remaining_advisory(record, finding, &block);
        }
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
        for request in rows(&record["causes"])
            .iter()
            .filter(|cause| cause["reason"] == "required_request_excludes_target")
            .map(|cause| &cause["witness"])
            .map(|witness| witness.get("request").unwrap_or(witness))
            .filter(|request| {
                !compact.contains("unresolved transitive requirements")
                    || request["kind"] != "RUNTIME"
            })
        {
            check_blocking_request(request, &block, &preamble, &details);
        }
    }

    if recommendations.is_empty() && !findings.is_empty() {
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
    let mut first = report["findings"]["vulnerabilities"][0].clone();
    first["fixed_in_versions"] = json!([]);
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
fn audit_fix_explanations_do_not_credit_a_fix_to_an_untouched_copy() {
    let mut report = synthetic_report();
    report["findings"]["vulnerabilities"][1]["verified_remedies"] = json!(["1.1.1"]);
    let remediation = &mut report["remediation"];
    let old = remediation["trace"]["occurrences"][0].clone();
    remediation["trace"]["occurrences"]
        .as_array_mut()
        .expect("trace")
        .push(old);
    let mut candidate = remediation["recommendations"][0].clone();
    candidate["outcome"] = "partial".into();
    candidate["occurrence_refs"] = json!([0, 3]);
    candidate["remaining_occurrence_refs"] = json!([3]);
    remediation["recommendations"] = json!([candidate]);
    let compact = output(&report, &["--no-color"]);
    let entry = entry(&compact, "npm:demo@1.0.0").join("\n");
    assert!(
        advisory_line(&entry, "Still installed on another route").contains("GHSA-overlap"),
        "{entry}"
    );
    assert!(
        !advisory_line(&entry, "Would address").contains("GHSA-overlap"),
        "{entry}"
    );
}

#[test]
fn audit_fix_explanations_keep_distinct_project_and_target_conflicts() {
    let mut report = synthetic_report();
    let mut first = report["remediation"]["recommendations"][0].clone();
    first["checks"]["requirements"] = "blocked".into();
    first["limitations"] = json!(["incompatible_recommendations"]);
    let mut second = first.clone();
    second["changes"][0]["conflicting_target_versions"] = json!(["1.1.9"]);
    second["project_verification"] = json!({"outcome":"not_checked", "scopes":[{
        "outcome":"not_checked", "change_refs":[0,1], "paths":["package-lock.json"]
    }]});
    report["remediation"]["recommendations"] = json!([first, second]);
    let output = output(&report, &["--no-color"]);
    let entry = entry(&output, "npm:demo@1.0.0").join("\n");
    assert_eq!(
        entry.matches("npm:demo 1.0.0 -> 1.1.1").count(),
        2,
        "{entry}"
    );
    assert!(
        entry.contains("conflicts with selecting demo 1.1.9"),
        "{entry}"
    );
    assert!(
        entry.contains("Do not combine conflicting recommendations."),
        "{entry}"
    );
}

#[test]
fn audit_fix_explanations_reports_what_an_unverified_candidate_would_address() {
    let mut report = synthetic_report();
    let mut candidate = report["remediation"]["recommendations"][2].clone();
    candidate["remaining_finding_refs"] = json!([]);
    report["remediation"]["recommendations"] = json!([candidate]);
    let text = output(&report, &["--no-color"]);
    let block = update(
        &entry(&text, "npm:demo@1.0.0"),
        &[
            "npm:demo 1.0.0 -> 1.1.3".into(),
            "npm:parent 2.0.0 -> 2.1.0".into(),
        ],
    );
    assert!(
        advisory_line(&block, "Would address").contains("GHSA-example"),
        "{block}"
    );
    assert!(
        ["Still open", "Still open with this update"]
            .iter()
            .all(|label| !advisory_line(&block, label).contains("GHSA-example")),
        "{block}"
    );
}

#[test]
fn audit_fix_explanations_distinguishes_a_blocked_fix_from_new_affected_dependencies() {
    let mut report = synthetic_report();
    report["findings"]["vulnerabilities"][0]["verified_remedies"] = json!(["1.1.1"]);
    report["findings"]["vulnerabilities"][1]["fixed_in_versions"] = json!(["1.1.1"]);
    let mut candidate = report["remediation"]["recommendations"][0].clone();
    candidate["outcome"] = "indeterminate".into();
    candidate["checks"]["advisories"] = "affected".into();
    candidate["addressed_finding_refs"] = json!([]);
    candidate["remaining_finding_refs"] = json!([0, 1, 2]);
    candidate["advisory_checks"] = json!([
        {"registry":"npm", "name":"added", "version":"2.0.0", "advisory_status":"affected", "advisory_ids":["GHSA-new"]}
    ]);
    report["remediation"]["recommendations"] = json!([candidate]);
    let text = output(&report, &["--no-color"]);
    let block = update(
        &entry(&text, "npm:demo@1.0.0"),
        &[
            "npm:demo 1.0.0 -> 1.1.1".into(),
            "npm:parent 2.0.0 -> 2.1.0".into(),
        ],
    );
    assert!(
        advisory_line(&block, "Would address").contains("GHSA-example"),
        "{block}"
    );
    assert!(
        advisory_line(&block, "Advisory fixes to verify").contains("GHSA-overlap"),
        "{block}"
    );
    assert!(
        advisory_line(&block, "Fix not confirmed").contains("GHSA-still-open"),
        "{block}"
    );
    assert!(!block.contains("Still open with this update"), "{block}");
    assert!(super::prose(&block).contains("Adds added 2.0.0, which is affected by GHSA-new."));
}

#[test]
fn audit_fix_explanations_omit_candidates_that_address_nothing() {
    let mut report = synthetic_report();
    let mut candidate = report["remediation"]["recommendations"][0].clone();
    candidate["addressed_finding_refs"] = json!([]);
    candidate["remaining_finding_refs"] = json!([0, 1, 2]);
    report["remediation"]["recommendations"] = json!([candidate]);
    let text = output(&report, &["--no-color"]);
    assert!(!text.contains("npm:demo 1.0.0 -> 1.1.1"), "{text}");
    let message = report["fix_explanations"][0]["message"]
        .as_str()
        .expect("fix explanation");
    assert!(text.contains(message), "{text}");
    assert!(output(&report, &["--details"]).contains("npm:demo 1.0.0 -> 1.1.1"));
}

#[test]
fn audit_fix_explanations_shows_a_shared_edit_only_once() {
    let mut report = synthetic_report();
    report["findings"]["vulnerabilities"][1]["coordinate"]["name"] = "untouched".into();
    let direct = report["remediation"]["recommendations"][0].clone();
    let mut overlapping = direct.clone();
    overlapping["outcome"] = "partial".into();
    overlapping["checks"]["parent_search"] = "limited".into();
    overlapping["remaining_finding_refs"] = json!([2]);
    overlapping["causes"] = json!([{
        "kind":"unavailable", "operation":"request",
        "reason":"checked_occurrence_changed_by_other_recommendation",
        "next_action":"none_available", "witness":{}
    }]);
    report["remediation"]["recommendations"] = json!([overlapping, direct]);
    let text = output(&report, &["--no-color"]);
    let block = entry(&text, "npm:demo@1.0.0").join(" ");
    assert_eq!(
        block.matches("npm:demo 1.0.0 -> 1.1.1").count(),
        1,
        "{block}"
    );
    assert!(
        block.contains("Still open with this update:") && block.contains("GHSA-overlap"),
        "{block}"
    );
    let remaining = entry(&text, "npm:untouched@1.0.0").join("\n");
    assert!(
        advisory_line(&remaining, "Still open").contains("GHSA-overlap"),
        "{remaining}"
    );
    assert!(
        remaining
            .split_once("GHSA-overlap")
            .is_some_and(|(_, tail)| tail.contains("See the update for npm:demo@1.0.0.")),
        "{remaining}"
    );
}

#[test]
fn audit_fix_explanations_put_malware_first_in_the_advisory_preview() {
    let mut report = synthetic_report();
    let findings = report["findings"]["vulnerabilities"]
        .as_array_mut()
        .expect("findings");
    let example = findings[0].clone();
    let ids = [
        "GHSA-high",
        "GHSA-next",
        "GHSA-medium",
        "GHSA-low",
        "GHSA-malicious",
    ];
    findings.truncate(1);
    findings.extend(
        ids.iter()
            .zip([Some(9.8), Some(8.7), Some(7.6), Some(6.5), None])
            .map(|(id, score)| {
                let mut finding = example.clone();
                finding["advisory_id"] = json!(id);
                finding["severity_score"] = json!(score);
                finding["malicious"] = json!(score.is_none());
                finding
            }),
    );
    report["summary"]["vulnerabilities"] = json!(6);
    let mut record = report["remediation"]["recommendations"][0].clone();
    record["checks"]["advisories"] = "affected".into();
    record["finding_refs"] = json!([0, 1, 2, 3, 4, 5]);
    record["remaining_finding_refs"] = json!([1, 2, 3, 4, 5]);
    record["advisory_checks"] = json!([{"registry":"npm", "name":"demo", "version":"1.1.1", "advisory_status":"affected", "advisory_ids":ids}]);
    report["remediation"]["recommendations"] = json!([record]);
    let compact = output(&report, &["--no-color"]);
    let open = advisory_line(&compact, "Still open with this update");
    assert!(
        open.starts_with("Still open with this update: GHSA-malicious MALICIOUS"),
        "{compact}"
    );
    for text in ["GHSA-high", "GHSA-next", "2 more advisories"] {
        assert!(open.contains(text), "{open}");
    }
    let details = output(&report, &["--details", "--no-color"]);
    assert!(ids.iter().all(|id| details.contains(id)), "{details}");
}

#[test]
fn audit_fix_explanations_show_affected_websocket_driver_ids_for_the_candidate() {
    let mut report = synthetic_report();
    let old = json!({"registry":"npm","name":"websocket-driver","version":"0.7.4"});
    let ids = [
        ("GHSA-mp7j-qc5w-4988", 6.3),
        ("GHSA-xv26-6w52-cph6", 9.2),
        ("CVE-2026-134813", 8.7),
        ("GHSA-7487-9gcw-9w8w", 7.5),
        ("GHSA-9g4r-f5gq-qjrr", 7.5),
        ("GHSA-c4gv-fww2-jp3r", 7.5),
        ("GHSA-j7r2-xppq-m353", 7.5),
        ("GHSA-mxfr-rg9v-vp3c", 7.5),
        ("GHSA-pgmr-8h6h-x8vv", 7.5),
        ("GHSA-v36f-rjg3-3v46", 9.1),
        ("GHSA-v674-7268-hvqh", 7.5),
        ("GHSA-x2cx-5r9c-953q", 7.5),
    ];
    let original = &report["findings"]["vulnerabilities"][0];
    let vulnerabilities: Vec<_> = ids
        .iter()
        .map(|(id, score)| {
            let mut finding = original.clone();
            finding["coordinate"] = old.clone();
            finding["advisory_id"] = json!(id);
            finding["severity_score"] = json!(score);
            finding["severity_type"] = "CVSS_V3".into();
            finding
        })
        .collect();
    report["findings"]["vulnerabilities"] = json!(vulnerabilities);
    report["summary"]["vulnerabilities"] = json!(ids.len());
    let remediation = &mut report["remediation"];
    let occurrence = &mut remediation["trace"]["occurrences"][0];
    occurrence["name"] = "websocket-driver".into();
    occurrence["version"] = "0.7.4".into();
    occurrence["coordinate"] = old.clone();
    let mut candidate = remediation["recommendations"][0].clone();
    candidate["subject"] = old;
    candidate["outcome"] = "partial".into();
    candidate["checks"]["advisories"] = "affected".into();
    candidate["changes"] = json!([{"registry":"npm", "name":"websocket-driver", "from_version":"0.7.4", "target_version":"0.7.5", "strategy":"upgrade", "paths":["package-lock.json"], "occurrence_refs":[0]}]);
    candidate["finding_refs"] = json!((0..ids.len()).collect::<Vec<_>>());
    candidate["addressed_finding_refs"] = json!([0, 1]);
    candidate["remaining_finding_refs"] = json!((2..ids.len()).collect::<Vec<_>>());
    let remaining: Vec<_> = ids[2..].iter().map(|(id, _)| id).collect();
    candidate["advisory_checks"] = json!([{"registry":"npm", "name":"websocket-driver", "version":"0.7.5", "advisory_status":"affected", "advisory_ids":remaining}]);
    remediation["recommendations"] = json!([candidate]);
    let compact = output(&report, &["--no-color"]);
    assert!(
        compact.contains("Candidate: npm:websocket-driver 0.7.4 -> 0.7.5"),
        "{compact}"
    );
    let open = advisory_line(&compact, "Still open with this update");
    assert!(
        open.contains("GHSA-v36f-rjg3-3v46 (CVSS 9.1), CVE-2026-134813 (CVSS 8.7)"),
        "{open}"
    );
    assert!(
        open.contains("7 more advisories (see --details or --json)"),
        "{open}"
    );
    assert!(!compact.contains("0.7.5 is still affected by"), "{compact}");
    assert!(
        super::prose(&compact)
            .contains("The release check confirmed websocket-driver 0.7.5 is still affected."),
        "{compact}"
    );
    let details = output(&report, &["--details", "--no-color"]);
    assert!(
        remaining.iter().all(|id| details.contains(**id)),
        "{details}"
    );
}

#[test]
fn audit_fix_explanations_distinguish_release_ids_from_locked_component_matches() {
    let mut report = synthetic_report();
    let mut candidate = report["remediation"]["recommendations"][0].clone();
    candidate["checks"]["advisories"] = "affected".into();
    candidate["advisory_checks"] = json!([{
        "registry":"npm", "name":"demo", "version":"1.1.1", "advisory_status":"affected",
        "advisory_ids":["GHSA-overlap", "GHSA-still-open", "BUNDLE-1", "BUNDLE-2", "BUNDLE-elsewhere"]
    }]);
    report["remediation"]["recommendations"] = json!([candidate]);
    let mut bundles = crate::support::audit::bundled();
    let installed = &report["findings"]["vulnerabilities"][0]["coordinate"];
    bundles["groups"][0]["coordinate"] = installed.clone();
    bundles["coverage"]["checked_artifacts"][0]["coordinate"] = installed.clone();
    bundles["groups"][1]["advisory_ids"] = json!(["BUNDLE-elsewhere"]);
    bundles["groups"][1]["advisory_count"] = 1.into();
    report["bundled"] = bundles;

    let compact = output(&report, &["--no-color"]);
    let text = super::prose(&compact);
    let open = advisory_line(&compact, "Still open with this update");
    assert!(
        open.contains("GHSA-overlap") && open.contains("GHSA-still-open"),
        "{open}"
    );
    assert!(
        text.contains("The release check for demo 1.1.1 also flagged BUNDLE-elsewhere."),
        "{text}"
    );
    assert!(
        text.contains("2 more advisories flagged for demo 1.1.1 concern components bundled with the locked demo 1.0.0."),
        "{text}"
    );
    assert!(
        text.contains(
            "The check does not show which archives of demo 1.1.1 contain those components."
        ),
        "{text}"
    );
    assert!(
        !text.contains("demo 1.1.1 is still affected by 5 advisories"),
        "{text}"
    );
    let details = output(&report, &["--details", "--no-color"]);
    assert!(
        details.contains("BUNDLE-1") && details.contains("BUNDLE-2"),
        "{details}"
    );

    report["remediation"]["recommendations"][0]["advisory_checks"][0]["advisory_ids"] =
        json!(["BUNDLE-1", "BUNDLE-2"]);
    let compact = super::prose(&output(&report, &["--no-color"]));
    assert!(compact.contains("2 advisories flagged for demo 1.1.1 concern components bundled with the locked demo 1.0.0."), "{compact}");
}

#[test]
fn audit_fix_explanations_group_unchecked_requirements_for_the_exact_target() {
    let mut report = synthetic_report();
    let mut record = report["remediation"]["recommendations"][2].clone();
    let check = |owner: &str, range: &str, target: &str| {
        let mut cause = unchecked_requirement(owner, range);
        let check = &mut cause["witness"]["request_checks"][0];
        check["target"]["version"] = target.into();
        check["clauses"][0]["participation"]["status"] = "required".into();
        check["clauses"][0]["conditions"] = json!([]);
        cause
    };
    let mut conditional = check("optional-parent", "~1.0", "1.1.3");
    conditional["witness"]["request_checks"][0]["clauses"][0]["participation"]["status"] =
        "conditional".into();
    let mut scoped = check("updated-parent", "~1.0", "1.1.3");
    scoped["witness"]["boundary"] = json!({
        "from":{"path":"package-lock.json", "coordinate":{"registry":"npm", "name":"updated-parent", "version":"1.0.0"}},
        "to":{"path":"package-lock.json", "coordinate":{"registry":"npm", "name":"demo", "version":"1.0.0"}}
    });
    let mut marked = check("marked-parent", "<1.27,>=1.25.4", "1.3.0");
    let clause = &mut marked["witness"]["request_checks"][0]["clauses"][0];
    clause["participation"]["status"] = "conditional".into();
    clause["conditions"] = json!([
        {"status":"captured", "kind":"marker", "expression":"python_version < \"3.10\""},
        {"status":"captured", "kind":"marker", "expression":"sys_platform != 'win32'"}
    ]);
    let mut compared = check("comparison-parent", "^1.0", "1.1.3");
    compared["witness"]["current"] = json!({"registry":"npm","name":"demo","version":"1.0.2"});
    compared["witness"]["target"] = compared["witness"]["request_checks"][0]["target"].clone();
    record["causes"] = json!([
        check("first-owner", "^1.0", "1.1.3"),
        check("second-owner", "^1.1", "1.1.3"),
        check("third-owner", "^1.2", "1.2.0"),
        conditional,
        scoped,
        marked,
        compared
    ]);
    report["remediation"]["recommendations"] = json!([record]);
    let concise = super::prose(&output(&report, &["--no-color"]));
    for (summary, constraints) in [
        (
            "alias requirements for npm:demo@1.1.3 apply to your project",
            "first-owner@2.1.0 needs ^1.0, second-owner@2.1.0 needs ^1.1",
        ),
        (
            "alias requirement for npm:demo@1.2.0 applies to your project",
            "third-owner@2.1.0 needs ^1.2",
        ),
        (
            "alias requirement for npm:demo@1.3.0 applies to your project",
            "marked-parent@2.1.0 needs <1.27,>=1.25.4 with recorded conditions python_version < \"3.10\", sys_platform != 'win32'",
        ),
    ] {
        assert!(
            concise.contains(&format!("{summary}: {constraints}.")),
            "{concise}"
        );
    }
    assert!(
        concise.contains("optional-parent@2.1.0 requires alias ~1.0"),
        "{concise}"
    );
    assert!(concise.contains("conditional request"), "{concise}");
    assert!(
        concise.contains("npm:demo@1.1.3 (comparison from npm:demo@1.0.0) applies to your project: updated-parent@2.1.0 (recorded from npm:updated-parent@1.0.0) needs ~1.0."),
        "{concise}"
    );
    assert!(concise.contains("npm:demo@1.1.3 (comparison from npm:demo@1.0.2) applies to your project: comparison-parent@2.1.0 needs ^1.0."), "{concise}");
}

#[test]
fn audit_fix_explanations_render_an_incompatible_joint_assignment_as_a_failed_check() {
    let mut report = synthetic_report();
    report["findings"]["vulnerabilities"][0]["fixed_in_versions"] = json!(["1.1.1"]);
    report["findings"]["vulnerabilities"][2]["coordinate"] =
        json!({"registry":"npm", "name":"parent", "version":"2.0.0"});
    let mut attempt = report["remediation"]["recommendations"][0].clone();
    attempt["checks"]["requirements"] = "blocked".into();
    let mut check =
        unchecked_requirement("parent", "<1.1.1")["witness"]["request_checks"][0].clone();
    check["result"] = "blocked".into();
    check["clauses"][0]["effective_membership"] =
        json!({"status":"mismatched", "strength":"required"});
    attempt["request_checks"] = json!([check]);
    attempt["causes"] = json!([{
        "kind":"unavailable", "operation":"advisories", "reason":"source_incomplete",
        "next_action":"retry_after_provider_recovers", "witness":{
            "coordinate":{"registry":"npm","name":"demo","version":"1.1.1"},
            "advisory_gaps":[{"check":"advisory_range", "reason":"invalid_range",
                "message":"GHSA-example has an invalid affected range.", "next_step":"", "retry_at":null}]
        }
    }]);
    report["remediation"]["recommendations"] = json!([attempt]);
    let compact = super::prose(&output(&report, &["--no-color"]));
    assert!(
        compact.contains("Failed check: parent 2.1.0 requires demo <1.1.1, which excludes 1.1.1"),
        "{compact}"
    );
    assert!(!compact.contains("Candidate together"), "{compact}");
    assert!(!compact.contains("gives no specific reason"), "{compact}");
    assert!(compact.contains("For npm:demo@1.1.1, GHSA-example has an invalid affected range. Retry the check after the provider recovers."), "{compact}");
    let checks = &mut report["remediation"]["recommendations"][0]["request_checks"];
    checks[0]["path"] = "other/package-lock.json".into();
    checks[0]["clauses"][0]["request"]["path"] = "other/package-lock.json".into();
    report["remediation"]["recommendations"][0]["causes"][0]["witness"]["advisory_gaps"][0]["next_step"] =
        "Check the publisher's version ranges.".into();
    let compact = output(&report, &["--no-color"]);
    assert!(compact.contains("Candidate together"), "{compact}");
    assert!(!compact.contains("Failed check:"), "{compact}");
    assert!(super::prose(&compact).contains("For npm:demo@1.1.1, GHSA-example has an invalid affected range. Check the publisher's version ranges. Retry the check after the provider recovers."), "{compact}");
}

#[test]
fn audit_fix_explanations_name_a_joint_choice_for_the_same_checked_copy() {
    let mut report = synthetic_report();
    let other = json!({"registry":"npm", "name":"parent", "version":"2.0.0"});
    report["findings"]["vulnerabilities"][1]["coordinate"] = other.clone();
    let mut standalone = report["remediation"]["recommendations"][0].clone();
    standalone["finding_refs"] = json!([0]);
    standalone["remaining_finding_refs"] = json!([]);
    let mut joint = standalone.clone();
    joint["subject"] = other;
    joint["finding_refs"] = json!([0, 1]);
    joint["addressed_finding_refs"] = json!([0, 1]);
    joint["changes"][0]["target_version"] = "1.1.2".into();
    joint["changes"][0]["conflicting_target_versions"] = json!(["1.1.1"]);
    standalone["changes"][0]["conflicting_target_versions"] = json!(["1.1.2"]);
    standalone["changes"]
        .as_array_mut()
        .expect("changes")
        .truncate(1);
    report["remediation"]["recommendations"] = json!([standalone, joint]);
    let text = output(&report, &["--no-color"]);
    let entry = super::prose(&entry(&text, "npm:demo@1.0.0").join("\n"));
    assert!(entry.contains("The joint update for npm:parent@2.0.0 also addresses these findings and selects demo 1.1.2."), "{entry}");
    report["remediation"]["recommendations"][1]["changes"][0]
        .as_object_mut()
        .expect("change")
        .remove("occurrence_refs");
    let text = output(&report, &["--no-color"]);
    assert!(
        !text.contains("The joint update for npm:parent@2.0.0 also addresses"),
        "{text}"
    );
}

#[test]
fn audit_fix_explanations_anchor_a_shared_explanation_to_its_named_package() {
    let mut report = synthetic_report();
    let parent = json!({"registry":"npm", "name":"parent", "version":"2.0.0"});
    report["findings"]["vulnerabilities"][1]["coordinate"] = parent.clone();
    let mut shared = explanation(&[0, 1], MESSAGE);
    shared["facts"]["package"] = parent.clone();
    report["fix_explanations"] = json!([shared]);
    let mut attempt = report["remediation"]["recommendations"][0].clone();
    attempt["subject"] = parent;
    attempt["addressed_finding_refs"] = json!([1]);
    attempt["remaining_finding_refs"] = json!([0, 2]);
    report["remediation"]["recommendations"] = json!([attempt]);
    let text = output(&report, &["--no-color"]);
    let demo = entry(&text, "npm:demo@1.0.0").join("\n");
    let parent = entry(&text, "npm:parent@2.0.0").join("\n");
    assert!(
        demo.contains("See the fix explanation for npm:parent@2.0.0."),
        "{demo}"
    );
    assert!(
        !demo.contains("See the update for npm:parent@2.0.0."),
        "{demo}"
    );
    assert!(demo.contains("GHSA-example"), "{demo}");
    assert!(parent.contains(MESSAGE), "{parent}");
    assert!(
        !parent.contains("See the fix explanation for npm:demo@1.0.0."),
        "{parent}"
    );

    let row = &mut report["fix_explanations"][0];
    row["reason"] = "project_requirement_blocks_fix".into();
    row["facts"] = json!({
        "package":{"registry":"npm", "name":"demo"},
        "candidate":{"registry":"npm", "name":"demo", "version":"1.1.1"},
        "requirement":"~1.0.0", "path":"package.json"
    });
    let text = output(&report, &["--no-color"]);
    assert!(
        entry(&text, "npm:parent@2.0.0")
            .join("\n")
            .contains("To try 1.1.1:"),
        "{text}"
    );
    assert!(
        !entry(&text, "npm:demo@1.0.0")
            .join("\n")
            .contains("To try 1.1.1:"),
        "{text}"
    );
}

#[test]
fn audit_fix_explanations_show_the_same_requirement_once_after_the_candidate() {
    let mut report = synthetic_report();
    let message =
        "example-blocker 2.0.0 requires demo <1.1.3, which excludes the checked version, 1.1.3.";
    let mut row = explanation(&[0, 1], message);
    row["reason"] = "dependency_requirement_blocks_fix".into();
    row["facts"] = json!({"package":{"registry":"npm","name":"demo"},"blocker":{"registry":"npm","name":"example-blocker","version":"2.0.0"},"path":"package-lock.json","requirement":"<1.1.3"});
    row["next_step"] = json!(null);
    report["fix_explanations"] = json!([row]);
    report["remediation"]["recommendations"] =
        json!([report["remediation"]["recommendations"][2].clone()]);
    let text = super::prose(&output(&report, &["--no-color"]));
    assert!(text.contains(message), "{text}");
    assert_eq!(text.matches("requires demo <1.1.3").count(), 1, "{text}");
    assert!(text.find("npm:demo 1.0.0 -> 1.1.3").unwrap() < text.find(message).unwrap());
    report["fix_explanations"][0]["facts"]["fixes"] = json!({"highest":"1.1.2"});
    let text = super::prose(&output(&report, &["--no-color"]));
    assert!(
        text.contains("example-blocker@2.0.0 requires demo <1.1.3, which excludes 1.1.3."),
        "{text}"
    );
}

#[test]
fn audit_fix_explanations_group_named_package_checks_without_losing_advisory_ids() {
    let mut report = synthetic_report();
    let gap = |id: &str, name: &str| {
        json!({
            "check":"package_applicability", "reason":"related_package_named", "advisory_id":id,
            "message":format!("The reviewed OSV advisory names {name} for {id}. The GitHub project advisory names {name} for {id}. The repository match does not establish whether the affected code ships in demo."),
            "next_step":"Check the installed version of the named package.", "retry_at":null
        })
    };
    report["unknowns"]["vulnerabilities"] = json!([{
        "coordinate": report["findings"]["vulnerabilities"][0]["coordinate"],
        "paths":["package-lock.json"], "check":"vulnerabilities", "status":"affected",
        "reasons":["related_package_named"], "advisory_ids":[],
        "coverage_gaps":[gap("CVE-2025-1111", "related"),gap("CVE-2025-2222", "related"),gap("CVE-2025-3333", "other")]
    }]);
    let text = super::prose(&output(&report, &["--no-color"]));
    assert!(
        text.contains("OSV and GitHub advisories name related for CVE-2025-1111, CVE-2025-2222."),
        "{text}"
    );
    assert!(
        text.contains("OSV and GitHub advisories name other for CVE-2025-3333."),
        "{text}"
    );
    let details = super::prose(&output(&report, &["--details", "--no-color"]));
    assert!(
        details.contains("The reviewed OSV advisory names related for CVE-2025-1111."),
        "{details}"
    );
    assert!(
        details.contains("The reviewed OSV advisory names related for CVE-2025-2222."),
        "{details}"
    );
}

#[test]
fn audit_fix_explanations_keep_a_search_lookup_gap_separate_from_an_observed_target() {
    let mut report = synthetic_report();
    let mut record = report["remediation"]["recommendations"][0].clone();
    record["checks"]["release_availability"] = "observed".into();
    record["limitations"] = json!(["release_existence_unverified"]);
    report["remediation"]["recommendations"] = json!([record]);
    let text = super::prose(&output(&report, &["--no-color"]));
    assert!(text.contains("GitHits found the proposed release. Availability was not verified for every release considered for this upgrade."), "{text}");
    assert!(
        !text.contains("Target release availability not verified."),
        "{text}"
    );
    report["remediation"]["recommendations"][0]["causes"] = json!([{
        "kind":"unavailable", "operation":"release", "reason":"version_not_found",
        "next_action":"none_available", "witness":{"coordinate":{"registry":"npm","name":"demo","version":"1.3.4"}}
    }]);
    let text = super::prose(&output(&report, &["--no-color"]));
    assert!(text.contains("npm:demo@1.3.4"), "{text}");
    assert!(!text.contains("does not identify which release"), "{text}");
}

#[test]
fn audit_fix_explanations_preview_many_blockers_with_the_same_requirement() {
    let mut report = synthetic_report();
    let mut record = report["remediation"]["recommendations"][2].clone();
    let common = record["causes"][2].clone();
    let mut causes: Vec<_> = (0..5)
        .map(|index| {
            let mut cause = common.clone();
            cause["witness"]["owner"]["name"] = format!("parent-{index}").into();
            cause
        })
        .collect();
    let mut distinct = common;
    distinct["witness"]["requested_requirement"] = "~1.0".into();
    causes.push(distinct);
    record["causes"] = json!(causes);
    report["remediation"]["recommendations"] = json!([record]);
    let compact = super::prose(&output(&report, &["--no-color"]));
    assert!(compact.contains("5 packages, including parent-0@2.0.0 and parent-1@2.0.0, require demo <1.1.3, which excludes 1.1.3."), "{compact}");
    assert!(
        compact.contains("example-blocker@2.0.0 requires demo ~1.0"),
        "{compact}"
    );
    assert!(
        !compact.contains("parent-4@2.0.0 requires demo"),
        "{compact}"
    );
    let details = output(&report, &["--details", "--no-color"]);
    assert!(
        (0..5).all(|index| details.contains(&format!("parent-{index}@2.0.0"))),
        "{details}"
    );
}

#[test]
fn audit_fix_explanations_group_copy_placements_with_all_requesters() {
    let mut report = synthetic_report();
    let mut record = report["remediation"]["recommendations"][0].clone();
    record["project_verification"] = json!({"outcome":"not_checked", "scopes":[{
        "outcome":"not_checked", "paths":["package-lock.json"], "change_refs":[0,1],
        "reason":{"code":"whole_project_replay_not_run", "next_action":"none_available", "message":
            "The package manager may install a second copy of depd for http-errors. This placement was not checked. The package manager may install a second copy of statuses for send. This placement was not checked."}
    }]});
    report["remediation"]["recommendations"] = json!([record]);
    let compact = super::prose(&output(&report, &["--no-color"]));
    assert!(compact.contains("additional copies of depd for http-errors, statuses for send, with those placements unchecked."), "{compact}");
    let details = super::prose(&output(&report, &["--details", "--no-color"]));
    assert!(
        details.contains("second copy of depd for http-errors"),
        "{details}"
    );
    assert!(
        details.contains("second copy of statuses for send"),
        "{details}"
    );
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
    assert!(advisory_line(&first, "Fix not confirmed").contains("GHSA-overlap"));
    assert!(details.contains("GHSA-still-open"));

    report["remediation"]["status"] = "limited".into();
    report["remediation"]["recommendations"] = json!([]);
    report["lifecycle"]["upstream_support"] =
        serde_json::from_slice(include_bytes!("../../fixtures/audit/upstream-support.json"))
            .expect("support fixture");
    report["findings"]["vulnerabilities"][2]["verified_remedies"] = json!(["1.1.1"]);
    report["findings"]["vulnerabilities"][2]["fixed_in_versions"] =
        json!(["1.1.1", "1.9.0", "1.10.0", "1.1.4", "1.1.5"]);
    for finding in [0, 1] {
        report["findings"]["vulnerabilities"][finding]["fixed_in_versions"] =
            json!(["1.0.0", "1.1.1"]);
    }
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
    for id in ["GHSA-example", "GHSA-overlap"] {
        let warning = format!("{id}: The advisory also lists the affected version 1.0.0 as a fix.");
        assert_eq!(compact.matches(&warning).count(), 1, "{compact}");
    }
    assert!(compact.contains("Advisories name these fixed versions: 1.1.1, 1.9.0, 1.10.0, 1.1.4 and 1 more version (see --details)."));
    assert!(details.contains("advisory-reported fix versions: 1.1.1, 1.9.0, 1.10.0, 1.1.4, 1.1.5"));
}

const OPEN_FINDINGS: &str = "Still open";
const NO_UPGRADE: &str = "No upgrade path found among releases known to the service, under the dependency requirements considered.";

fn reports_without_reasons() -> (Value, Value, Value) {
    let mut base = synthetic_report();
    let mut record = base["remediation"]["recommendations"][0].clone();
    base["findings"]["vulnerabilities"][0]["fixed_in_versions"] = json!(["1.1.1"]);
    base["findings"]["vulnerabilities"][2]["coordinate"] =
        json!({"registry":"npm", "name":"parent", "version":"2.0.0"});
    base["remediation"]["recommendations"] = json!([]);
    let mut checked_change = record["changes"][0].clone();
    checked_change["target_version"] = "1.8.8".into();
    record["outcome"] = "indeterminate".into();
    record["changes"] = json!([]);
    record["finding_refs"] = json!([0, 1]);
    record["addressed_finding_refs"] = json!([]);
    record["remaining_finding_refs"] = json!([0, 1]);
    record["limitations"] = json!([]);
    let mut outcome_only = base.clone();
    outcome_only["remediation"]["recommendations"] = json!([record]);
    (base, outcome_only, checked_change)
}

fn record_path(report: &mut Value, field: &str, value: Value) {
    report["remediation"]["recommendations"][0][field] = value;
}

fn no_upgrade_report(outcome_only: &Value) -> Value {
    let mut no_path = outcome_only.clone();
    record_path(&mut no_path, "outcome", "no_upgrade_path".into());
    record_path(
        &mut no_path,
        "limitations",
        json!(["no_checked_parent_upgrade", "no_checked_leaf"]),
    );
    record_path(
        &mut no_path,
        "search_domain",
        json!({
            "constraint_scope":"represented_requests", "release_scope":"observed_catalog_upgrades", "packages":[]
        }),
    );
    no_path
}

fn failed_lookup() -> Value {
    json!({"kind":"unavailable", "operation":"release", "reason":"version_not_found",
        "next_action":"none_available", "witness":{"coordinate":{"registry":"npm","name":"demo","version":"1.1.2"}}})
}

#[test]
fn audit_fix_explanations_keep_findings_open_without_a_reason() {
    let (base, outcome_only, _) = reports_without_reasons();
    let mut empty_outcome = outcome_only.clone();
    record_path(&mut empty_outcome, "outcome", "".into());
    let mut unrelated = base.clone();
    unrelated["remediation"]["scope_causes"] =
        json!([{"scope":{"finding_refs":[2]}, "cause":failed_lookup()}]);
    let no_path = no_upgrade_report(&outcome_only);
    assert_reason_table([
        ("nothing recorded", base, OPEN_FINDINGS, None),
        ("empty outcome", empty_outcome, OPEN_FINDINGS, None),
        ("unrelated reason", unrelated, OPEN_FINDINGS, None),
        ("indeterminate outcome", outcome_only, OPEN_FINDINGS, None),
        (
            "no path, no cause",
            no_path,
            OPEN_FINDINGS,
            Some(NO_UPGRADE),
        ),
    ]);
}

#[test]
fn audit_fix_explanations_keep_reasons_already_visible_in_the_summary() {
    let (base, outcome_only, _) = reports_without_reasons();
    let release = base["findings"]["vulnerabilities"][0]["coordinate"].clone();
    let mut introduction = outcome_only.clone();
    record_path(
        &mut introduction,
        "limitations",
        json!(["introduction_not_recorded"]),
    );
    let mut path = base.clone();
    path["remediation"]["path_explanations"] = json!([{
        "finding_refs":[0], "state":"blocked", "changes":[{
            "coordinate":release, "target_version":"1.1.1", "paths":["package-lock.json"]
        }], "causes":[{
            "kind":"blocker", "operation":"request", "reason":"required_request_excludes_target", "next_action":"review_requirement",
            "witness":{"owner":{"name":"parent","version":"2.0.0"}, "owner_role":"third_party", "path":"package-lock.json",
                "kind":"RUNTIME", "basis":"exact_parent", "dependency_name":"demo", "requested_requirement":"<1.1.1", "requirement_status":"recorded"}
        }]
    }]);
    let mut coverage = base;
    coverage["unknowns"]["vulnerabilities"] = json!([{
        "coordinate":release, "paths":["package-lock.json"], "check":"vulnerabilities",
        "status":"incomplete", "reasons":["invalid_range"], "advisory_ids":["GHSA-example"],
        "coverage_gaps":[{"check":"advisory_range", "reason":"invalid_range", "advisory_id":"GHSA-example",
            "message":"The advisory does not identify an affected range.", "next_step":"Check the publisher's versions.", "retry_at":null}]
    }]);
    let mut linked = outcome_only;
    linked["fix_explanations"][0]["finding_refs"] = json!([0, 2]);
    linked["fix_explanations"][0]["facts"]["package"] = json!({"registry":"npm","name":"parent"});
    assert_reason_table([
        (
            "scope blocker",
            path,
            "parent@2.0.0 requires demo <1.1.1, which excludes 1.1.1",
            None,
        ),
        (
            "direct limit",
            introduction,
            "Upgrade search: how the dependency was introduced is not recorded.",
            None,
        ),
        (
            "coverage",
            coverage,
            "The advisory does not identify an affected range.",
            None,
        ),
        (
            "linked reason and outcome",
            linked,
            "See the fix explanation for npm:parent@2.0.0.",
            None,
        ),
    ]);
}

#[test]
fn audit_fix_explanations_show_recorded_reasons_directly() {
    let (base, outcome_only, checked_change) = reports_without_reasons();
    let no_path = no_upgrade_report(&outcome_only);
    let cause = failed_lookup();
    let mut record_cause = outcome_only.clone();
    record_path(&mut record_cause, "causes", json!([cause]));
    let mut typed_request = outcome_only.clone();
    let mut check =
        unchecked_requirement("example-parent", "<1.1.1")["witness"]["request_checks"][0].clone();
    check["result"] = "blocked".into();
    check["clauses"][0]["effective_membership"] =
        json!({"status":"mismatched", "strength":"required"});
    record_path(&mut typed_request, "request_checks", json!([check]));
    let mut project_check = outcome_only;
    record_path(&mut project_check, "changes", json!([checked_change]));
    record_path(
        &mut project_check,
        "project_verification",
        json!({
            "outcome":"incomplete", "scopes":[{"paths":["package-lock.json"], "change_refs":[0], "outcome":"incomplete",
                "reason":{"code":"project_input_unavailable", "message":"The project manifest was unavailable during replay."}}]
        }),
    );
    let mut scoped = base;
    scoped["remediation"]["scope_causes"] = json!([{"scope":{"finding_refs":[0]}, "cause":cause}]);
    let mut reason_and_outcome = no_path;
    record_path(&mut reason_and_outcome, "causes", json!([cause]));
    let mut unlisted_fix = scoped.clone();
    unlisted_fix["findings"]["vulnerabilities"][0]["fixed_in_versions"] = json!([]);
    let mut affected_target = unlisted_fix.clone();
    affected_target["remediation"]["scope_causes"] = json!([]);
    let mut candidate = project_check["remediation"]["recommendations"][0].clone();
    candidate["outcome"] = "proposed".into();
    candidate
        .as_object_mut()
        .expect("candidate object")
        .remove("project_verification");
    candidate["advisory_checks"] = json!([{
        "registry":"npm", "name":"demo", "version":"1.8.8",
        "advisory_status":"affected", "advisory_ids":["GHSA-example"]
    }]);
    affected_target["remediation"]["recommendations"] = json!([candidate]);
    let mut unrelated_check = affected_target.clone();
    record_path(&mut unrelated_check, "finding_refs", json!([1]));
    record_path(&mut unrelated_check, "remaining_finding_refs", json!([1]));
    let release = "npm:demo@1.1.2";
    assert_reason_table([
        (
            "proposal with an affected target",
            affected_target,
            "The release check confirmed demo 1.8.8 is still affected.",
            Some("demo 1.8.8 is still affected by GHSA-example."),
        ),
        (
            "proposal checks another finding",
            unrelated_check,
            OPEN_FINDINGS,
            Some("demo 1.8.8 is still affected by GHSA-example."),
        ),
        ("record cause", record_cause, release, Some(release)),
        (
            "typed parent requirement",
            typed_request,
            "example-parent@2.1.0",
            Some("example-parent@2.1.0"),
        ),
        (
            "project verification cause",
            project_check,
            "The project manifest was unavailable during replay.",
            Some("The project manifest was unavailable during replay."),
        ),
        ("scoped cause", scoped, release, Some(release)),
        (
            "scoped cause without an advertised fix",
            unlisted_fix,
            release,
            Some(release),
        ),
        (
            "reason and outcome",
            reason_and_outcome,
            release,
            Some(NO_UPGRADE),
        ),
    ]);
}

fn assert_reason_table<const N: usize>(table: [(&str, Value, &str, Option<&str>); N]) {
    for (name, report, expected, extra_detail) in table {
        let rendered = replay_report(&report, &["--no-color"]);
        assert_eq!(
            rendered.status.code(),
            Some(1),
            "{name}: {}",
            super::stderr(&rendered)
        );
        let compact = super::stdout(&rendered);
        let package = entry(&compact, "npm:demo@1.0.0").join(" ");
        let package = super::prose(&package);
        assert!(package.contains(expected), "{name}: {package}");
        assert!(!package.contains("See --details."), "{name}: {package}");
        assert!(
            !package.contains("No checked update fixes these findings."),
            "{name}: {package}"
        );
        assert!(
            !package.contains("proposal without any changes"),
            "{name}: {package}"
        );
        assert!(
            !package.contains("The service supplied no reason."),
            "{name}: {package}"
        );
        if let Some(extra) = extra_detail {
            let details = super::prose(&output(&report, &["--details", "--no-color"]));
            assert!(details.contains(extra), "{name}: {details}");
        }
    }
}

#[test]
fn audit_fix_explanations_scope_unfinished_checks_to_the_named_candidate() {
    let mut report = synthetic_report();
    report["remediation"]["recommendations"] = json!([]);
    report["fix_explanations"][0]["facts"] = json!({
        "candidate":{"registry":"npm","name":"demo","version":"1.1.1"}, "path":"package.json"
    });
    let cause = |name, path, dependency| {
        json!({
            "operation":"selection", "kind":"stopped", "reason":"added_requirement_limit", "next_action":"none_available",
            "witness":{"coordinate":{"registry":"npm","name":name,"version":"1.1.1"},
                "source":{"path":path}, "dependency":{"name":dependency}}
        })
    };
    report["remediation"]["path_explanations"] = json!([{
        "finding_refs":[2], "state":"blocked", "changes":[{
            "coordinate":{"registry":"npm","name":"demo","version":"1.0.0"},
            "target_version":"1.1.1", "paths":["package-lock.json"]
        }],
        "causes":[cause("demo", "package-lock.json", "valid-branch"), cause("other", "package-lock.json", "wrong-package"), cause("demo", "web/package-lock.json", "wrong-file")]
    }]);
    let text = super::prose(&output(&report, &["--no-color"]));
    assert!(
        text.contains("GitHits did not finish checking valid-branch for candidate 1.1.1."),
        "{text}"
    );
    assert!(
        !text.contains("wrong-package") && !text.contains("wrong-file"),
        "{text}"
    );
}

#[test]
fn audit_fix_explanations_omit_missing_fix_reason_for_findings_addressed_elsewhere() {
    let mut report = synthetic_report();
    report["findings"]["vulnerabilities"][1]["coordinate"] =
        json!({"registry":"npm", "name":"parent", "version":"2.0.0"});
    report["findings"]["vulnerabilities"][1]["fixed_in_versions"] = json!(["2.1.0"]);
    let mut record = report["remediation"]["recommendations"][0].clone();
    record["addressed_finding_refs"] = json!([0, 1]);
    record["remaining_finding_refs"] = json!([2]);
    report["remediation"]["recommendations"] = json!([record]);
    let compact = output(&report, &["--no-color"]);
    let parent = entry(&compact, "npm:parent@2.0.0").join(" ");
    assert!(
        parent.contains("See the update for npm:demo@1.0.0."),
        "{parent}"
    );
    assert!(!parent.contains("could not verify an update"), "{parent}");
}
