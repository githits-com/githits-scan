//! Combined transport and conditional archive evidence across audit outputs.
use super::*;
use crate::support::audit::{bundled, combined_decisions};
use serde_json::{Value, json};

fn show(report: &Value, flags: &[&str]) -> Output {
    let root = repo();
    let mock = server(&serde_json::to_vec(report).expect("report"));
    let output = run(root.path(), Some(&mock.origin()), flags);
    assert_eq!(mock.requests().len(), 3, "one upload, events and result");
    output
}

fn document(output: &Output, code: i32) -> Value {
    assert_eq!(output.status.code(), Some(code), "{}", stderr(output));
    serde_json::from_slice(&output.stdout).expect("audit document")
}

fn bundle_only() -> Value {
    let mut report = combined(clean());
    report["bundled"] = bundled();
    report
}

pub(super) fn with_archive_actionability(mut bundled: Value, first_actionable: bool) -> Value {
    let coverage = &mut bundled["coverage"];
    for (index, row) in coverage["checked_artifacts"]
        .as_array_mut()
        .expect("archive results")
        .iter_mut()
        .enumerate()
    {
        row["actionable"] = (index == 0 && first_actionable).into();
    }
    for gap in coverage["gaps"].as_array_mut().expect("explicit gaps") {
        gap["actionable"] = true.into();
    }
    bundled
}

#[test]
fn audit_combined_live_keeps_lifecycle_and_compact_decisions_in_one_result() {
    let mut report = combined_decisions();
    report["bundled"] = bundled();
    let r = repo();
    let mock = server(&serde_json::to_vec(&report).expect("report"));
    let output = run(r.path(), Some(&mock.origin()), &["--presentation-json"]);
    let document = document(&output, 1);
    let facts = &document["audit"];
    assert_eq!(facts["summary"]["vulnerabilities"], 1);
    assert_eq!(facts["lifecycle"], report["lifecycle"]);
    assert_eq!(
        facts["bundled"],
        with_archive_actionability(report["bundled"].clone(), false)
    );
    let decisions = &facts["remediation"];
    assert_eq!(
        decisions["recommendations"][0]["changes"][0]["target_version"],
        "1.1.1"
    );
    assert_eq!(decisions["path_explanations"][0]["state"], "blocked");
    assert_eq!(decisions["path_explanations"][1]["state"], "unverified");
    assert_eq!(
        decisions["path_explanations"][0]["causes"][0]["next_action"],
        "review_requirement"
    );
    assert_eq!(
        decisions["scope_causes"][0]["findings"][0]["advisory"],
        "GHSA-demo"
    );
    assert_eq!(decisions["limits"]["omitted_path_explanations"], 1);
    let requests = mock.requests();
    assert_eq!(requests.len(), 3);
    let post = crate::support::head(&requests[0]);
    assert!(post.contains("report_version=6&minimum_release_age_days=3 "));
    assert!(!post.contains("artifact_platforms"));
    for path in ["package-lock.json", "package.json"] {
        assert!(String::from_utf8_lossy(&requests[0]).contains(&format!("filename=\"{path}\"")));
    }
}

#[test]
fn audit_bundled_only_is_conditional_and_details_keep_evidence() {
    let report = bundle_only();
    let compact = show(&report, &["--quiet", "--no-color"]);
    assert_eq!(compact.status.code(), Some(1));
    let text = stdout(&compact);
    for expected in [
        "Audit needs attention for bundled advisories",
        "No confirmed package vulnerabilities were reported",
        "Potentially applicable advisories for bundled components",
        "build-fixture-linux-x64-2.0.0.tgz",
        "build-fixture-other-2.0.0.tgz",
        "2 advisories",
        "1 advisory",
    ] {
        assert!(text.contains(expected), "{expected}: {text}");
    }
    for omitted in [
        "BUNDLE-1",
        "synthetic-linux",
        "Suggested fix",
        "no recommendations returned",
        "No audit findings",
    ] {
        assert!(!text.contains(omitted), "{omitted}: {text}");
    }
    let details = show(&report, &["--quiet", "--details", "--no-color"]);
    assert_eq!(details.status.code(), Some(1));
    let text = prose(&stdout(&details));
    for expected in [
        "Advisory: BUNDLE-1",
        "Advisory: BUNDLE-2",
        "Advisory: BUNDLE-3",
        "Archive digest: sha512:synthetic-linux",
        "Archive member: package/bin/build-other",
        "Lockfile: package-lock.json (libc: glibc, future-libc)",
        "The submitted component identifies this archive.",
    ] {
        assert!(text.contains(expected), "{expected}: {text}");
    }
    assert!(!text.contains("component-example"));
    assert!(!text.contains("The archive was inspected."));
    assert!(prose(&stdout(&compact)).contains("Check which archive your deployment installs"));
    let facts = document(&show(&report, &["--json"]), 1);
    assert_eq!(facts["summary"]["vulnerabilities"], 0);
    assert_eq!(facts["remediation"]["status"], "not_needed");
    assert_eq!(facts["incomplete"], false);
    assert_eq!(
        facts["bundled"],
        with_archive_actionability(report["bundled"].clone(), false)
    );
}

fn write_ignores(root: &Path) {
    fs::write(
        root.join("githits-scan.toml"),
        concat!(
            "version = 1\n[lockfiles]\ninclude = [\"package-lock.json\"]\n",
            "[[audit.ignore]]\nid = \"BUNDLE-1\"\nreason = \"First fixture exception\"\n",
            "[[audit.ignore]]\nid = \"BUNDLE-2\"\nreason = \"Second fixture exception\"\n",
            "[[audit.ignore]]\nid = \"BUNDLE-3\"\nreason = \"Third fixture exception\"\n",
        ),
    )
    .expect("ignore policy");
}

fn add_gap(report: &mut Value) {
    report["bundled"]["coverage"]["checked_artifacts"][0]["status"] = "partial".into();
    report["bundled"]["coverage"]["gaps"] = json!([{
        "coordinate":{"registry":"npm","name":"build-fixture","version":"2.0.0"},
        "platform":"linux-x64","artifact_path":"build-fixture-linux-x64-2.0.0.tgz",
        "artifact_digest":"sha512:synthetic-linux","check":"shipped_components","reason":"fixture_stop",
        "message":"The service could not read all bundled component advisories.",
        "next_step":"Check the publisher's archive details.","retry_at":"2026-11-11T00:00:00Z"
    }]);
}

#[test]
fn audit_bundled_exact_ignores_survive_archive_and_keep_a_separate_gap() {
    let r = repo();
    write_ignores(r.path());
    let mut report = bundle_only();
    for (gap, code) in [(false, 0), (true, 1)] {
        if gap {
            add_gap(&mut report);
        }
        let archive = r
            .path()
            .join(if gap { "partial.json" } else { "complete.json" });
        let mock = server(&serde_json::to_vec(&report).expect("report"));
        let output = run(
            r.path(),
            Some(&mock.origin()),
            &[
                "--json",
                "--quiet",
                "--save-analysis",
                archive.to_str().expect("archive"),
            ],
        );
        let live = document(&output, code);
        assert_eq!(live["actionable_incomplete"], gap);
        assert_eq!(
            live["bundled"]["groups"][0]["ignored_advisories"][0],
            json!({"id":"BUNDLE-1","reason":"First fixture exception"})
        );
        let expected = with_archive_actionability(report["bundled"].clone(), gap);
        assert_eq!(live["bundled"]["coverage"], expected["coverage"]);
        let stored: Value =
            serde_json::from_slice(&fs::read(&archive).expect("archive")).expect("JSON");
        assert_eq!(stored["schema_version"], 2);
        assert_eq!(stored["producer_report"]["schema_version"], 6);
        assert_eq!(stored["producer_report"]["bundled"], report["bundled"]);
        let replay = document(&offline(&archive, &["--json"]), code);
        let presentation = document(&offline(&archive, &["--presentation-json"]), code);
        assert_eq!(replay["bundled"], live["bundled"]);
        assert_eq!(presentation["audit"], replay);
        let human = offline(&archive, &["--details", "--no-color"]);
        assert_eq!(human.status.code(), Some(code));
        let text = prose(&stdout(&human));
        assert!(text.contains("BUNDLE-1 (ignored: First fixture exception)"));
        assert_eq!(text.contains("Check the publisher's archive details."), gap);
        assert_eq!(text.contains("2026-11-11T00:00:00Z"), gap);
        assert!(!text.contains("without explaining what remained unchecked"));
        assert!(!text.contains("fixture_stop"));
        assert_eq!(mock.requests().len(), 3);
    }
}

#[test]
fn audit_bundled_report_distinguishes_absence_empty_and_unanswered_checks() {
    let mut report = bundle_only();
    report["bundled"]["groups"] = json!([]);
    let empty = show(&report, &["--quiet"]);
    assert_eq!(empty.status.code(), Some(0));
    assert!(!stdout(&empty).contains("Bundled component checks"));
    let empty = show(&report, &["--quiet", "--details"]);
    assert_eq!(empty.status.code(), Some(0));
    assert!(
        stdout(&empty)
            .contains("No bundled advisory matches were reported for the checked archives")
    );
    report["bundled"]["coverage"]["checked_artifacts"][0]["status"] = "unsupported".into();
    report["bundled"]["coverage"]["unchecked_formats"] = json!([
        "LOCKFILE_FORMAT_DENO",
        "LOCKFILE_FORMAT_YARN_BERRY",
        "future-lockfile-format"
    ]);
    let ignored_limit = document(&show(&report, &["--json"]), 0);
    assert_eq!(ignored_limit["incomplete"], true);
    assert_eq!(ignored_limit["actionable_incomplete"], false);
    assert_eq!(
        ignored_limit["bundled"]["coverage"]["checked_artifacts"][0]["actionable"],
        false
    );
    let compact = stdout(&show(&report, &["--quiet"]));
    assert!(compact.contains("The service does not support checking 1 archive in this report"));
    assert!(!compact.contains("build-fixture-linux-x64-2.0.0.tgz"));
    assert!(prose(&compact).contains("Deno, Yarn Berry, an unrecognized lockfile format"));
    assert!(!compact.contains("LOCKFILE_FORMAT") && !compact.contains("future-lockfile-format"));
    let details = prose(&stdout(&show(&report, &["--quiet", "--details"])));
    assert!(details.contains(
        "build-fixture-linux-x64-2.0.0.tgz): The service does not support checking this archive"
    ));
    report["bundled"]["coverage"]["checked_artifacts"][0]["status"] = "future-status".into();
    let unchecked = show(&report, &["--quiet"]);
    assert_eq!(unchecked.status.code(), Some(1));
    assert!(prose(&stdout(&unchecked)).contains("could not confirm what the service checked"));
    assert!(!stdout(&unchecked).contains("future-status"));
    let unchecked = document(&show(&report, &["--json"]), 1);
    assert_eq!(
        unchecked["bundled"]["coverage"]["checked_artifacts"][0]["actionable"],
        true
    );
    report.as_object_mut().expect("report").remove("bundled");
    assert!(
        document(&show(&report, &["--json"]), 0)
            .get("bundled")
            .is_none()
    );
}

#[test]
fn audit_combined_groups_stops_with_the_same_finding_scope() {
    let mut report = combined_decisions();
    let scope = &mut report["remediation"]["scope_causes"];
    let mut second = scope[0].clone();
    second["cause"]["witness"]["used"] = 7.into();
    second["cause"]["witness"]["allowed"] = 7.into();
    let mut wider = second.clone();
    wider["scope"] = json!({"report":true});
    scope
        .as_array_mut()
        .expect("scope causes")
        .extend([second, wider]);
    let output = document(&show(&report, &["--presentation-json"]), 1);
    let sections = output["remediation"]["decision_explanations"]
        .as_array()
        .expect("decision sections");
    let scoped: Vec<_> = sections
        .iter()
        .filter(|section| section["summary"] == "Upgrade search for npm:demo@1.0.0.")
        .collect();
    assert_eq!(scoped.len(), 1);
    assert_eq!(scoped[0]["checks"].as_array().expect("two stops").len(), 2);
    let wider = sections.last().expect("report-wide section");
    assert_eq!(wider["summary"], "Upgrade search across the report.");
    assert_eq!(wider["checks"].as_array().expect("wider stop").len(), 1);
    assert_eq!(
        output["audit"]["remediation"]["scope_causes"]
            .as_array()
            .expect("raw scoped causes")
            .len(),
        3
    );
    let compact = stdout(&show(&report, &["--quiet", "--no-color"]));
    assert_eq!(
        compact
            .matches("Upgrade search for npm:demo@1.0.0.")
            .count(),
        1
    );
}

#[test]
fn audit_bundled_gradle_identifies_the_api_upload_once_for_matching_gaps() {
    let mut report = bundle_only();
    let bundle = &mut report["bundled"];
    bundle["groups"] = json!([]);
    bundle["coverage"]["checked_artifacts"] = json!([]);
    let gap = json!({
        "coordinate":{"registry":"maven","name":"junit:junit","version":"4.12"},
        "check":"shipped_components","reason":"gradle_jar_checksum_unrecorded",
        "message":"The Gradle inputs do not identify one checksum for the selected default JAR.",
        "next_step":"Upload gradle/verification-metadata.xml with the exact JAR checksum at the root of the lock's build.",
        "retry_at":null
    });
    let mut second = gap.clone();
    second["coordinate"]["name"] = "example:other".into();
    bundle["coverage"]["gaps"] = json!([gap, second]);
    for flags in [&["--quiet"][..], &["--quiet", "--details"][..]] {
        let output = show(&report, flags);
        assert_eq!(output.status.code(), Some(1));
        let text = prose(&stdout(&output));
        assert_eq!(
            text.matches("verification-metadata.xml").count(),
            1,
            "{text}"
        );
        for expected in [
            "junit:junit",
            "example:other",
            "Audit API",
            "Scan does not upload",
            "exact JAR checksum",
        ] {
            assert!(text.contains(expected), "{text}");
        }
        assert!(!text.contains("gradle_jar_checksum_unrecorded"));
    }
    assert_eq!(
        document(&show(&report, &["--json"]), 1)["bundled"],
        with_archive_actionability(report["bundled"].clone(), false)
    );
}

#[test]
fn audit_bundled_terminal_escapes_supplied_paths_and_advisory_ids() {
    let mut report = bundle_only();
    report["bundled"]["groups"][0]["artifact_path"] = "archives/fixture\u{1b}[2J.tgz".into();
    report["bundled"]["groups"][1]["component_observation_ids"] = json!(["binding\u{202e}"]);
    report["bundled"]["groups"][0]["advisory_ids"][0] = "BUNDLE-1\nforged line".into();
    let output = show(&report, &["--details", "--quiet", "--no-color"]);
    assert_eq!(output.status.code(), Some(1));
    let text = stdout(&output);
    for escaped in ["archives/fixture\\u{1b}[2J.tgz", "BUNDLE-1\\nforged line"] {
        assert!(text.contains(escaped), "{escaped}: {text}");
    }
    assert!(!text.contains("binding\\u{202e}"));
    assert!(!text.contains(['\u{1b}', '\u{202e}']));
}

#[test]
fn audit_bundled_keeps_facts_when_a_count_or_binding_cannot_be_verified() {
    let mut report = bundle_only();
    report["bundled"]["groups"][0]["advisory_count"] = 3.into();
    report["bundled"]["groups"][1]["component_observation_ids"] = json!([]);
    let facts = document(&show(&report, &["--json"]), 1);
    assert_eq!(facts["incomplete"], true);
    for (index, group) in facts["bundled"]["groups"]
        .as_array()
        .expect("reported groups")
        .iter()
        .enumerate()
    {
        assert_eq!(group["attribution_unverified"], true);
        assert_eq!(
            group["advisory_ids"],
            report["bundled"]["groups"][index]["advisory_ids"]
        );
    }
    assert_eq!(facts["summary"]["vulnerabilities"], 0);
}

#[test]
fn audit_bundled_raw_v5_and_old_envelopes_keep_archive_bindings() {
    let r = repo();
    let path = r.path().join("analysis.json");
    let mut raw = bundle_only();
    raw["schema_version"] = 5.into();
    raw["lifecycle"]
        .as_object_mut()
        .expect("lifecycle")
        .remove("upstream_support");
    for version in [3, 4, 5] {
        let mut saved = match version {
            3 => clean(),
            4 => serde_json::from_slice(include_bytes!("../fixtures/audit/go-remediation-v4.json"))
                .expect("raw v4"),
            _ => raw.clone(),
        };
        saved["bundled"] = raw["bundled"].clone();
        if version != 5 {
            saved = json!({"format":"githits-scan-analysis","schema_version":2,
                "writer_version":"0.1.0","producer_report":saved,"selected_manifests":[]});
        }
        fs::write(&path, serde_json::to_vec(&saved).expect("saved report")).expect("analysis");
        let output = document(&offline(&path, &["--json"]), 1);
        assert_eq!(output["analysis"]["producer_schema_version"], version);
        assert_eq!(
            output["bundled"],
            with_archive_actionability(raw["bundled"].clone(), false)
        );
    }
}

#[test]
fn audit_combined_rejects_missing_layout_before_writing_files() {
    for field in ["lifecycle", "remediation"] {
        let mut report = combined_decisions();
        report.as_object_mut().expect("report").remove(field);
        for flag in ["--save-analysis", "--output"] {
            let r = repo();
            let path = r.path().join("result.json");
            let mock = server(&serde_json::to_vec(&report).expect("invalid report"));
            let output = run(
                r.path(),
                Some(&mock.origin()),
                &[flag, path.to_str().expect("path")],
            );
            assert_eq!(output.status.code(), Some(3), "{}", stderr(&output));
            assert!(stderr(&output).contains("invalid audit report version layout"));
            assert!(stderr(&output).contains("req-audit-result"));
            assert_eq!(output.stdout, [] as [u8; 0]);
            assert!(!path.exists());
            assert_eq!(mock.requests().len(), 3);
        }
    }
}

#[test]
fn audit_combined_bad_references_do_not_hide_lifecycle_or_bundle_facts() {
    let mut report = combined_decisions();
    report["bundled"] = bundled();
    report["remediation"]["scope_causes"][0]["scope"]["finding_refs"] = json!([7]);
    let facts = document(&show(&report, &["--json"]), 1);
    assert_eq!(facts["incomplete"], true);
    assert_eq!(
        facts["bundled"],
        with_archive_actionability(report["bundled"].clone(), false)
    );
    assert_eq!(facts["lifecycle"], report["lifecycle"]);
    assert!(facts.get("remediation").is_none());
}

#[test]
fn audit_groups_blockers_without_losing_requirements_or_conditional_warnings() {
    let mut report = combined_decisions();
    report["bundled"] = bundled();
    let data = &mut report["remediation"];
    data["path_explanations"][0]["project_verification"] = json!({
        "outcome":"incomplete","scopes":[{"paths":["package-lock.json"],"change_refs":[0],
        "outcome":"incomplete","reason":{"code":"fixture","message":"The project could not be resolved.","next_action":"none_available"}}]
    });
    let mut another = data["path_explanations"][0].clone();

    another["causes"][0]["witness"]["owner"]["name"] = "another-parent".into();
    data["path_explanations"]
        .as_array_mut()
        .expect("paths")
        .push(another);
    data["limits"]["reasons"] = json!([
        "invalid_range",
        "lookup_limit",
        "cargo_feature_request_unrecorded",
        "cargo_transitive_features_not_applied",
        "closure_request_limit",
        "added_requirement_limit",
        "cargo_virtual_workspace_policy_missing",
        "not_expanded"
    ]);
    for i in [0, 2] {
        let cause = json!({"kind":"blocker","operation":"advisories","reason":"added_coordinate_affected",
            "next_action":"none_available","witness":{"issue":{"coordinate":{"registry":"npm","name":"dep","version":format!("1.0.{i}")},"advisory_ids":[format!("GHSA-{i}")]}}});
        data["path_explanations"][i]["causes"]
            .as_array_mut()
            .expect("checks")
            .push(cause);
    }
    let text = prose(&stdout(&show(&report, &["--quiet"])));
    assert!(
        text.find("Potentially applicable").expect("conditional")
            < text.find("Suggested updates").expect("fixes")
    );
    let sarif = document(&show(&report, &["--sarif"]), 1);
    let notices = sarif["runs"][0]["invocations"][0]["toolExecutionNotifications"]
        .as_array()
        .expect("notes");
    let messages: Vec<_> = notices
        .iter()
        .map(|n| n["message"]["text"].as_str().expect("text"))
        .collect();
    let notes = prose(&messages.join(" "));
    for summary in [text, notes] {
        assert!(
            summary.contains("npm:dep@1.0.0 found GHSA-0")
                && summary.contains("npm:dep@1.0.2 found GHSA-2"),
            "{summary}"
        );
        assert_eq!(
            summary
                .matches("The project could not be resolved.")
                .count(),
            1,
            "{summary}"
        );
        assert_eq!(
            summary.matches("use the maintained package").count(),
            1,
            "{summary}"
        );
        assert_eq!(
            summary
                .matches("Dependency requirements excluded candidate versions")
                .count(),
            1,
            "{summary}"
        );
        assert!(
            summary.contains("advisory") && summary.contains("affected versions"),
            "{summary}"
        );
        for absent in [
            "another-parent",
            "example-parent",
            "Review the recorded requirement",
            "invalid_range",
            "unfamiliar reason",
        ] {
            assert!(!summary.contains(absent), "{summary}");
        }
    }
    let full = prose(&stdout(&show(&report, &["--details"])));
    assert!(
        full.contains("another-parent@1.0.0 requires demo <2"),
        "{full}"
    );
    assert!(full.contains("example-parent@1.0.0 requires demo <2"));
}

#[test]
fn audit_partial_proposal_follows_addressed_finding_in_text_and_sarif() {
    let mut report = combined_decisions();
    let mut other = report["findings"]["vulnerabilities"][0].clone();
    other["coordinate"]["name"] = "unresolved".into();
    other["advisory_id"] = "GHSA-open".into();
    report["findings"]["vulnerabilities"]
        .as_array_mut()
        .expect("findings")
        .push(other);
    report["summary"]["vulnerabilities"] = 2.into();
    let r = &mut report["remediation"]["recommendations"][0];
    r["subject"]["name"] = "unresolved".into();
    r["finding_refs"] = json!([0, 1]);
    r["outcome"] = "partial".into();
    r["remaining_finding_refs"] = json!([1]);
    r["checks"]["requirements"] = "blocked".into();
    let text = stdout(&show(&report, &["--quiet", "--no-color"]));
    assert!(
        text.contains("  npm:demo@1.0.0\n    Candidate (partial)"),
        "{text}"
    );
    assert!(
        prose(&text).contains("Still unresolved: npm:unresolved@1.0.0 — GHSA-open"),
        "{text}"
    );
    let doc = document(&show(&report, &["--sarif"]), 1);
    let alerts = doc["runs"][0]["results"].as_array().expect("alerts");
    assert_eq!(alerts.len(), 2);
    for alert in alerts {
        let message = alert["message"]["text"].as_str().expect("alert");
        if message.starts_with("npm:demo@") {
            assert!(
                message.contains("Candidate for npm:demo@1.0.0")
                    && message.contains("Still open: npm:unresolved@1.0.0 — GHSA-open"),
                "{message}"
            );
        } else {
            assert!(!message.contains("Candidate for"), "{message}");
        }
    }
    let facts = document(&show(&report, &["--json"]), 1);
    assert_eq!(
        facts["remediation"]["recommendations"][0]["subject"],
        "npm:unresolved@1.0.0"
    );
}

fn triage_outputs(report: &Value) -> [String; 2] {
    let text = show(report, &["--quiet", "--no-color"]);
    assert_eq!(text.status.code(), Some(1), "{}", stderr(&text));
    let sarif = document(&show(report, &["--sarif"]), 1);
    let run = &sarif["runs"][0];
    let messages = run["results"]
        .as_array()
        .expect("results")
        .iter()
        .chain(
            run["invocations"][0]["toolExecutionNotifications"]
                .as_array()
                .expect("notes"),
        )
        .map(|v| v["message"]["text"].as_str().expect("message"))
        .collect::<Vec<_>>();
    [prose(&stdout(&text)), prose(&messages.join(" "))]
}

#[test]
fn audit_triage_keeps_project_reason_and_report_scope_when_grouping() {
    let mut report = combined_decisions();
    let data = &mut report["remediation"];
    data["limits"]["reasons"] = json!(["lookup_limit", "output_limit"]);
    data["limits"]["omitted_recommendations"] = 1.into();
    for path in data["path_explanations"].as_array_mut().expect("paths") {
        path["causes"] = json!([{"kind":"stopped","operation":"inventory","reason":"lookup_limit",
            "next_action":"none_available","witness":{}}]);
        path["project_verification"] = json!({"outcome":"not_checked","scopes":[{
            "paths":["package-lock.json"],"change_refs":[0],"outcome":"not_checked",
            "reason":{"code":"project_replay_not_reached","message":"The dependency catalog was unavailable.","next_action":"none_available"}}]});
    }
    for text in triage_outputs(&report) {
        assert!(
            text.contains("The dependency catalog was unavailable."),
            "{text}"
        );
        assert!(
            text.contains("Metadata lookup limit reached.")
                && text.contains("Candidate npm:demo@1.0.0"),
            "{text}"
        );
        assert_eq!(
            text.to_lowercase()
                .matches("metadata lookup limit reached")
                .count(),
            3,
            "{text}"
        );
        assert!(
            text.contains(
                "Some fix guidance was omitted because the report reached its size limit."
            ),
            "{text}"
        );
        assert!(!text.contains("omitted recommendations:"));
    }
}

#[test]
fn audit_triage_retains_distinct_advisory_witnesses() {
    for operation in ["closure", "advisories"] {
        let mut report = combined_decisions();
        for (i, path) in report["remediation"]["path_explanations"]
            .as_array_mut()
            .expect("paths")
            .iter_mut()
            .enumerate()
        {
            path["causes"] = json!([{"kind":"blocker","operation":operation,"reason":"added_coordinate_affected",
            "next_action":"consider_another_release","witness":{"target_version":"4.0.0","issue":{"coordinate":{"registry":"npm","name":"dep","version":format!("1.0.{i}")},"advisory_ids":[format!("GHSA-{i}")]}}}]);
        }
        for text in triage_outputs(&report) {
            assert_eq!(
                text.matches("Advisories affected dependencies added by candidates")
                    .count(),
                1,
                "{text}"
            );
            assert!(text.contains("npm:dep@1.0.0 found GHSA-0"), "{text}");
            assert!(text.contains("npm:dep@1.0.1 found GHSA-1"), "{text}");
        }
    }
}

#[test]
fn audit_triage_unexplained_scope_is_not_routine() {
    let mut report = combined_decisions();
    let data = &mut report["remediation"];
    let mut a = data["recommendations"][0].clone();
    a["project_verification"] = json!({"outcome":"not_checked","scopes":[{
        "paths":["package.json"],"change_refs":[0],"outcome":"not_checked"}]});
    let mut b = a.clone();
    b["changes"][0]["target_version"] = "1.1.2".into();
    data["recommendations"] = json!([a, b]);
    let text = prose(&stdout(&show(&report, &["--quiet"])));
    assert!(
        text.contains("The service supplied no explanation for this scope."),
        "{text}"
    );
}

#[test]
fn audit_triage_sarif_retains_archive_gap_identity() {
    let mut report = bundle_only();
    add_gap(&mut report);
    let gap = &mut report["bundled"]["coverage"]["gaps"][0];
    gap["artifact_path"] = "nested/build-fixture-linux-x64-2.0.0.tgz".into();
    let doc = document(&show(&report, &["--sarif"]), 1);
    let notes = doc["runs"][0]["invocations"].to_string();
    assert!(
        notes.contains("nested/build-fixture-linux-x64-2.0.0.tgz")
            && notes.contains("sha512:synthetic-linux"),
        "{notes}"
    );
}

#[test]
fn audit_triage_conflicting_fix_is_never_an_upgrade_hint() {
    let mut report = combined_decisions();
    report["findings"]["vulnerabilities"][0]["fixed_in_versions"] = json!(["1.0.0", "1.1.0"]);
    let facts = document(&show(&report, &["--json"]), 1);
    assert_eq!(
        facts["vulnerabilities"][0]["proposed_fixes"],
        json!(["1.0.0", "1.1.0"])
    );
    for args in [&["--details"][..], &["--sarif"][..]] {
        let text = prose(&stdout(&show(&report, args)));
        assert!(
            text.contains("also lists the affected version 1.0.0 as a fix"),
            "{text}"
        );
        assert!(!text.contains("fix versions: 1.0.0") && text.contains("fix versions: 1.1.0"));
        assert!(text.contains("1.1.1"));
    }
    assert!(
        prose(&stdout(&show(&report, &["--quiet"])))
            .contains("also lists the affected version 1.0.0 as a fix")
    );
    report["remediation"]["recommendations"] = json!([]);
    assert!(
        prose(&stdout(&show(&report, &["--quiet"]))).contains("Verified advisory fixes: 1.1.1")
    );
    for text in triage_outputs(&report) {
        assert!(
            text.contains("also lists the affected version 1.0.0 as a fix"),
            "{text}"
        );
    }
}

#[test]
fn audit_triage_shares_only_the_same_checked_action() {
    let mut report = combined_decisions();
    let original = report["remediation"]["recommendations"][0].clone();
    let mut rows = vec![];
    for id in ["one", "two"] {
        let mut f = report["findings"]["vulnerabilities"][0].clone();
        f["coordinate"]["name"] = id.into();
        f["advisory_id"] = format!("GHSA-{id}").into();
        report["findings"]["vulnerabilities"]
            .as_array_mut()
            .expect("items")
            .push(f.clone());
        let index = rows.len() + 1;
        let mut r = original.clone();
        r["subject"] = f["coordinate"].clone();
        r["outcome"] = "partial".into();
        r["remaining_finding_refs"] = json!([index]);
        r["finding_refs"] = json!([0, index]);
        rows.push(r);
    }
    report["summary"]["vulnerabilities"] = 3.into();
    let mut distinct = original.clone();
    distinct["checks"]["requirements"] = "blocked".into();
    distinct["causes"] = report["remediation"]["path_explanations"][0]["causes"].clone();
    rows.extend([original, distinct]);
    report["remediation"]["recommendations"] = json!(rows);
    for text in triage_outputs(&report) {
        assert_eq!(text.matches("npm:demo 1.0.0 -> 1.1.1").count(), 2, "{text}");
        assert!(
            text.contains("npm:one@1.0.0 — GHSA-one") && text.contains("npm:two@1.0.0 — GHSA-two"),
            "{text}"
        );
        assert!(text.contains("example-parent"));
    }
    let text = prose(&stdout(&show(&report, &["--details"])));
    assert!(text.contains("Alternative 4"), "{text}");
}

#[test]
fn audit_triage_names_missing_workspace_settings_and_unchecked_search() {
    let mut report = combined_decisions();
    let data = &mut report["remediation"];
    data["path_explanations"][0]["project_verification"] = json!({"outcome":"incomplete","scopes":[{
        "paths":["Cargo.toml"],"change_refs":[0],"outcome":"incomplete",
        "reason":{"code":"cargo_virtual_workspace_policy_missing","message":"Cargo virtual workspace policy missing","next_action":"none_available"}}]});
    let r = &mut data["recommendations"][0];
    r["changes"] = json!([]);
    r["addressed_finding_refs"] = json!([]);
    r["remaining_finding_refs"] = json!([0]);
    r["outcome"] = "indeterminate".into();
    r["limitations"] = json!(["added_dependencies_not_verified"]);
    for text in triage_outputs(&report) {
        assert!(
            text.contains("Cargo virtual workspace settings were unavailable"),
            "{text}"
        );
        assert!(
            text.contains("a new dependency during the upgrade search"),
            "{text}"
        );
    }
}

#[test]
fn audit_triage_wraps_incomplete_packages() {
    let mut report = combined_decisions();
    let mut issue = report["unknowns"]["vulnerabilities"][0].clone();
    report["unknowns"]["vulnerabilities"] = (0..12)
        .map(|i| {
            issue["coordinate"]["name"] = format!("example-package-{i}").into();
            issue.clone()
        })
        .collect::<Value>();
    let text = stdout(&show(&report, &["--quiet", "--no-color"]));
    assert!(text.contains("example-package-11"), "{text}");
    for line in text.lines().filter(|l| l.contains("example-package-")) {
        assert!(line.len() <= 100, "{line}");
    }
}

#[test]
fn audit_triage_rejected_candidate_keeps_blocker_beside_other_checks() {
    let mut report = combined_decisions();
    let paths = report["remediation"]["path_explanations"]
        .as_array_mut()
        .expect("paths");
    let lookup = paths[1]["causes"][0].clone();
    for (i, path) in paths.iter_mut().enumerate() {
        path["state"] = "blocked".into();
        path["causes"] = json!([{"kind":"blocker","operation":"advisories","reason":"added_coordinate_affected",
            "next_action":"none_available","witness":{"issue":{"coordinate":{"registry":"npm","name":"dep","version":format!("1.0.{i}")},"advisory_ids":[format!("GHSA-{i}")]}}}]);
        path["project_verification"] = json!({"outcome":"resolved","scopes":[{"paths":["package-lock.json"],"change_refs":[0],"outcome":"resolved"}]});
    }
    paths[1]["causes"]
        .as_array_mut()
        .expect("checks")
        .push(lookup);
    for text in triage_outputs(&report) {
        assert!(
            !text.contains("Candidate npm:demo@1.0.0 -> 2.0.0"),
            "{text}"
        );
        assert!(text.contains("npm:dep@1.0.0 found GHSA-0"), "{text}");
        assert!(text.contains("Candidate npm:demo@1.0.0 -> 1.2.0"), "{text}");
    }
    let text = stdout(&show(&report, &["--quiet"]));
    let section = text
        .split("\n\n")
        .find(|s| s.contains("Candidate npm:demo@1.0.0 -> 1.2.0"))
        .expect("candidate");
    assert!(section.contains("npm:dep@1.0.1 found GHSA-1"), "{section}");
    let doc = document(&show(&report, &["--sarif"]), 1);
    let notes = doc["runs"][0]["invocations"][0]["toolExecutionNotifications"]
        .as_array()
        .expect("notes");
    let note = notes
        .iter()
        .find(|n| n.to_string().contains("Candidate npm:demo@1.0.0 -> 1.2.0"))
        .expect("candidate notice");
    assert!(
        note.to_string().contains("npm:dep@1.0.1 found GHSA-1"),
        "{note}"
    );
}

#[test]
fn audit_compact_json_keeps_candidate_scope_and_saved_evidence() {
    let mut report = combined_decisions();
    let data = &mut report["remediation"];
    let mut first = data["path_explanations"][0]["causes"][0].clone();
    first["witness"]["declaration_ref"] =
        json!({"kind":"legacy","path":"package-lock.json","index":1});
    let mut second = first.clone();
    second["witness"]["owner"]["name"] = "another-parent".into();
    let mut alias = second.clone();
    alias["witness"]["dependency_name"] = "other-alias".into();
    let mut conditional = second.clone();
    conditional["witness"]["context"] = json!({"request":{"condition_type":"platform"}});
    let mut optional = second.clone();
    optional["witness"]["context"] =
        json!({"request":{"lifecycle":"optional","selection_mode":"additive"}});
    let mut other_optional = optional.clone();
    other_optional["witness"]["dependency_name"] = "other-optional".into();
    let mut project = first.clone();
    project["reason"] = "project_request_change".into();
    project["witness"]["owner_role"] = "project".into();
    let mut future = first.clone();
    future["reason"] = "future_request_comparison".into();
    let limit = json!({"kind":"stopped","operation":"inventory","reason":"lookup_limit",
        "next_action":"none_available","witness":{"source":{"path":"package-lock.json"}}});
    let full = json!([
        first,
        second,
        conditional,
        alias,
        project,
        future,
        limit,
        limit,
        optional,
        other_optional
    ]);
    data["path_explanations"][0]["causes"] = full.clone();
    let added = json!({"kind":"stopped","operation":"selection","reason":"added_requirement_limit",
        "next_action":"none_available","witness":{"source":{"path":"package-lock.json"}}});
    data["path_explanations"][1]["causes"] = json!([limit, added, added]);
    data["limits"]["reasons"] = json!(["lookup_limit"]);
    let mut target = conditional.clone();
    target["witness"]["context"] = json!({"request":{"condition_type":"target"}});
    data["recommendations"][0]["causes"] =
        json!([first, first, second, conditional, conditional, target]);

    let root = repo();
    let archive_path = root.path().join("analysis.json");
    let mock = server(&serde_json::to_vec(&report).expect("producer report"));
    let output = run(
        root.path(),
        Some(&mock.origin()),
        &[
            "--json",
            "--quiet",
            "--save-analysis",
            archive_path.to_str().expect("path"),
        ],
    );
    let compact = document(&output, 1);
    assert_eq!(mock.requests().len(), 3);
    assert_eq!(stdout(&output).lines().count(), 1);
    assert_eq!(compact["schema_version"], 3);
    let group = &compact["remediation"]["path_explanations"][0];
    assert_eq!(group["findings"][0]["package"], "npm:demo@1.0.0");
    // A candidate naming a next step goes ahead of one with none.
    let candidates = &group["candidates"];
    assert_eq!(candidates[1]["state"], "unverified");
    assert!(candidates[0].get("findings").is_none());
    assert_compact_candidate_causes(&candidates[0], &candidates[1], &future);
    assert_eq!(
        compact["remediation"]["limits"]["reasons"],
        json!(["lookup_limit"])
    );
    assert_eq!(
        compact["remediation"]["scope_causes"][0]["causes"][0]["witness"]["used"],
        4
    );

    assert_compact_recommendation_causes(&compact["remediation"]["recommendations"][0]["causes"]);

    let archived: Value =
        serde_json::from_slice(&std::fs::read(&archive_path).expect("file")).expect("analysis");
    assert_eq!(
        archived["producer_report"]["remediation"]["path_explanations"][0]["causes"],
        full
    );
    let replayed = document(&offline(&archive_path, &["--json"]), 1);
    assert_eq!(replayed["remediation"], compact["remediation"]);
    let focused = document(
        &offline(&archive_path, &["--explain", "npm:demo@1.0.0", "--json"]),
        1,
    );
    assert_eq!(
        focused["remediation"]["path_explanations"][0]["causes"],
        full
    );
    let presented = document(&offline(&archive_path, &["--presentation-json"]), 1);
    assert_eq!(
        presented["audit"]["remediation"]["path_explanations"][0]["causes"],
        full
    );
}

// Identical causes collapse; differently qualified ones stay separate.
fn assert_compact_recommendation_causes(causes: &Value) {
    let selected = causes.as_array().expect("recommendation causes");
    assert_eq!(selected.len(), 4);
    assert_eq!(selected[0]["witness"]["owner"]["name"], "example-parent");
    assert_eq!(selected[1]["witness"]["owner"]["name"], "another-parent");
    assert_eq!(
        selected[2]["witness"]["context"]["request"]["condition_type"],
        "platform"
    );
    assert_eq!(
        selected[3]["witness"]["context"]["request"]["condition_type"],
        "target"
    );
}

fn assert_compact_candidate_causes(blocked: &Value, other: &Value, future: &Value) {
    let causes = blocked["causes"].as_array().expect("candidate causes");
    assert_eq!(blocked["state"], "blocked");
    assert_eq!(blocked["changes"][0]["target_version"], "2.0.0");
    assert_eq!(causes.len(), 6);
    // Upstream requests on one lockfile group per candidate and name each dependency.
    assert_eq!(causes[0]["count"], 3);
    assert_eq!(causes[0]["example"]["owner"]["name"], "example-parent");
    assert_eq!(causes[0]["example"]["requested_requirement"], "<2");
    assert!(causes[0]["example"].get("declaration_ref").is_none());
    let names = causes[0]["dependency_names"].as_array().expect("names");
    assert_eq!(names.len(), 2);
    assert!(names.contains(&json!("other-alias")));
    // A qualifying context never hides behind another request's example.
    assert_eq!(causes[1]["count"], 1);
    assert_eq!(
        causes[1]["example"]["context"]["request"]["condition_type"],
        "platform"
    );
    assert!(causes[1].get("dependency_names").is_none());
    assert_eq!(causes[2]["witness"]["owner_role"], "project");
    assert_eq!(&causes[3], future);
    assert_eq!(causes[4]["count"], 2);
    assert!(causes[4].get("witness").is_none());
    assert_eq!(causes[5]["count"], 2);
    assert_eq!(
        causes[5]["example"]["context"]["request"]["lifecycle"],
        "optional"
    );
    assert!(
        causes[5]["dependency_names"]
            .as_array()
            .expect("optional names")
            .contains(&json!("other-optional"))
    );
    assert_eq!(other["causes"][0]["count"], 1);
    assert_eq!(other["causes"][1]["reason"], "added_requirement_limit");
    assert_eq!(other["causes"][1]["count"], 2);
    assert!(other["causes"][1].get("witness").is_none());
}

#[test]
fn audit_compact_json_groups_candidates_and_scope_causes_by_finding_set() {
    let mut report = combined_decisions();
    let data = &mut report["remediation"];
    let blocked = data["path_explanations"][0].clone();
    let mut candidates = vec![blocked.clone(), data["path_explanations"][1].clone()];
    for target in ["2.1.0", "2.2.0", "2.3.0"] {
        let mut later = blocked.clone();
        later["changes"][0]["target_version"] = target.into();
        candidates.push(later);
    }
    // A retry is a next step too; among candidates with one, unblocked goes first.
    candidates[3]["state"] = "unverified".into();
    candidates[3]["causes"] = json!([{"kind":"unavailable","operation":"release",
        "reason":"registry_unavailable","next_action":"retry_after_provider_recovers",
        "witness":{"paths":["package-lock.json"]}}]);
    data["path_explanations"] = Value::Array(candidates);
    let mut stop = data["scope_causes"][0].clone();
    stop["cause"]["reason"] = "parent_candidate_limit".into();
    let mut report_wide = stop.clone();
    report_wide["scope"] = json!({"report":true});
    let mut search_wide = stop.clone();
    search_wide["scope"] = json!({"all_vulnerability_findings":true});
    data["scope_causes"] = json!([data["scope_causes"][0], report_wide, search_wide, stop]);

    let root = repo();
    let archive_path = root.path().join("analysis.json");
    let mock = server(&serde_json::to_vec(&report).expect("producer report"));
    let archive = archive_path.to_str().expect("path");
    let output = run(
        root.path(),
        Some(&mock.origin()),
        &["--json", "--save-analysis", archive],
    );
    let compact = document(&output, 1);
    let groups = compact["remediation"]["path_explanations"]
        .as_array()
        .expect("candidate groups");
    assert_eq!(groups.len(), 1);
    // The finding set is named once; the nearest candidates are kept and the rest counted.
    assert_eq!(groups[0]["findings"].as_array().expect("findings").len(), 1);
    let kept: Vec<_> = groups[0]["candidates"]
        .as_array()
        .expect("candidates")
        .iter()
        .map(|c| c["changes"][0]["target_version"].clone())
        .collect();
    // Candidates naming a next step outrank an unverified one with none.
    assert_eq!(kept, [json!("2.2.0"), json!("2.0.0"), json!("2.1.0")]);
    assert_eq!(groups[0]["omitted_candidates"], 2);

    let scopes = compact["remediation"]["scope_causes"]
        .as_array()
        .expect("scope groups");
    assert_eq!(scopes.len(), 3);
    assert_eq!(scopes[0]["findings"][0]["advisory"], "GHSA-demo");
    let reasons: Vec<_> = scopes[0]["causes"]
        .as_array()
        .expect("causes")
        .iter()
        .map(|c| c["reason"].clone())
        .collect();
    assert_eq!(
        reasons,
        [json!("candidate_limit"), json!("parent_candidate_limit")]
    );
    assert_eq!(scopes[1]["scope"], "report");
    assert!(scopes[1].get("findings").is_none());
    assert_eq!(scopes[2]["scope"], "vulnerabilities");
    assert_eq!(scopes[2]["causes"].as_array().expect("causes").len(), 1);

    // Presentation JSON and the archive keep every candidate.
    let presented = document(&offline(&archive_path, &["--presentation-json"]), 1);
    assert_eq!(
        presented["audit"]["remediation"]["path_explanations"]
            .as_array()
            .expect("presented paths")
            .len(),
        5
    );
    let archived: Value =
        serde_json::from_slice(&std::fs::read(&archive_path).expect("file")).expect("analysis");
    assert_eq!(
        archived["producer_report"]["remediation"]["path_explanations"],
        report["remediation"]["path_explanations"]
    );

    // Focused explanation keeps every candidate in the producer shape.
    let focused = document(
        &offline(&archive_path, &["--explain", "npm:demo@1.0.0", "--json"]),
        1,
    );
    assert_eq!(
        focused["remediation"]["path_explanations"]
            .as_array()
            .expect("focused paths")
            .len(),
        5
    );
}

#[test]
fn audit_compact_json_treats_reordered_references_as_one_finding_set() {
    let mut report = combined_decisions();
    let mut second = report["findings"]["vulnerabilities"][0].clone();
    second["advisory_id"] = "GHSA-second".into();
    report["findings"]["vulnerabilities"]
        .as_array_mut()
        .expect("vulnerabilities")
        .push(second);
    report["summary"]["vulnerabilities"] = 2.into();
    let data = &mut report["remediation"];
    let mut forward = data["path_explanations"][0].clone();
    forward["finding_refs"] = json!([0, 1]);
    let mut reversed = forward.clone();
    reversed["finding_refs"] = json!([1, 0]);
    reversed["changes"][0]["target_version"] = "2.1.0".into();
    let single = data["path_explanations"][0].clone();
    data["path_explanations"] = json!([forward, single, reversed]);
    let mut scope = data["scope_causes"][0].clone();
    scope["scope"] = json!({"finding_refs":[0, 1]});
    let mut reversed_scope = scope.clone();
    reversed_scope["scope"] = json!({"finding_refs":[1, 0]});
    reversed_scope["cause"]["witness"]["used"] = 5.into();
    data["scope_causes"] = json!([scope, reversed_scope]);

    let compact = document(&show(&report, &["--json"]), 1);
    let groups = compact["remediation"]["path_explanations"]
        .as_array()
        .expect("candidate groups");
    assert_eq!(groups.len(), 2);
    let advisories = |findings: &Value| -> Vec<Value> {
        findings
            .as_array()
            .expect("findings")
            .iter()
            .map(|f| f["advisory"].clone())
            .collect()
    };
    assert_eq!(
        advisories(&groups[0]["findings"]),
        [json!("GHSA-demo"), json!("GHSA-second")]
    );
    let targets: Vec<_> = groups[0]["candidates"]
        .as_array()
        .expect("pair")
        .iter()
        .map(|c| c["changes"][0]["target_version"].clone())
        .collect();
    assert_eq!(targets, [json!("2.0.0"), json!("2.1.0")]);
    assert_eq!(advisories(&groups[1]["findings"]), [json!("GHSA-demo")]);
    let scopes = compact["remediation"]["scope_causes"]
        .as_array()
        .expect("scope groups");
    assert_eq!(scopes.len(), 1);
    assert_eq!(
        advisories(&scopes[0]["findings"]),
        [json!("GHSA-demo"), json!("GHSA-second")]
    );
    let used: Vec<_> = scopes[0]["causes"]
        .as_array()
        .expect("causes")
        .iter()
        .map(|c| c["witness"]["used"].clone())
        .collect();
    assert_eq!(used, [json!(4), json!(5)]);
}

#[test]
fn audit_compact_json_names_the_unchecked_conditional_requirement() {
    let mut report = combined_decisions();
    let mut check: Value =
        serde_json::from_slice(include_bytes!("../fixtures/audit/joint-request-check.json"))
            .expect("request check");
    check["result"] = "unchecked".into();
    check["clauses"][0]["conditions"] =
        json!([{"kind":"target","status":"captured","expression":"cfg(unix)"}]);
    check["clauses"][0]["participation"]["status"] = "conditional".into();
    check["clauses"][0]["ordinal"] = 1.into();
    report["remediation"]["path_explanations"][1]["causes"] = json!([{
        "kind":"unavailable","operation":"membership","reason":"native_applicability_not_checked",
        "next_action":"none_available","witness":{"request_checks":[check]},
    }]);
    let compact = document(&show(&report, &["--json"]), 1);
    let candidate = &compact["remediation"]["path_explanations"][0]["candidates"][1];
    assert_eq!(candidate["state"], "unverified");
    let cause = &candidate["causes"][0];
    let request = &cause["witness"]["request_checks"][0];
    assert_eq!(request["dependency_name"], "alias");
    assert_eq!(request["path"], "package-lock.json");
    assert_eq!(
        request["clauses"][0]["conditions"][0]["expression"],
        "cfg(unix)"
    );
    assert!(request["clauses"][0].get("ordinal").is_none());
}

#[test]
fn audit_compact_json_uses_an_identifiable_upstream_example() {
    let mut report = combined_decisions();
    let path = &mut report["remediation"]["path_explanations"][0];
    let named = path["causes"][0].clone();
    let mut unnamed = named.clone();
    unnamed["witness"]["owner"] = json!({});
    path["causes"] = json!([unnamed, named, named]);
    let compact = document(&show(&report, &["--json"]), 1);
    let candidate = &compact["remediation"]["path_explanations"][0]["candidates"][0];
    assert_eq!(candidate["state"], "blocked");
    let causes = &candidate["causes"];
    assert_eq!(causes[0]["witness"]["owner"], json!({}));
    assert_eq!(causes[1]["count"], 2);
    assert_eq!(causes[1]["example"]["owner"]["name"], "example-parent");
    assert!(causes[1].get("dependency_names").is_none());
}
