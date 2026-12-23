//! Component ignores survive a renamed finding without hiding another vulnerability.
use super::*;

const REASON: &str = "Reviewed for this deployment";

fn analysis(main: &str, aliases: &[&str], related: &[&str], entries: &[&str]) -> Value {
    let mut report = components_only();
    with_finding(&mut report);
    let finding = &mut report["components"]["rows"][0]["findings"][0];
    finding["advisory_id"] = main.into();
    finding["aliases"] = json!(aliases);
    finding["related_advisory_ids"] = json!(related);
    let ignores: Vec<_> = entries
        .iter()
        .map(|id| json!({"id":id,"reason":REASON}))
        .collect();
    json!({
        "format":"githits-scan-analysis","schema_version":3,"writer_version":"0.9.0",
        "producer_report":report,"selected_manifests":[PATH],"audit_policy":{"ignore":ignores}
    })
}

/// The ID of the entry that every output reports as applied, if any.
fn applied(analysis: &Value) -> Option<String> {
    let full = json_output_any(&replay_components(analysis, &["--json"]));
    let finding = &full.1["components"]["rows"][0]["findings"][0];
    let main = finding["advisory_id"].as_str().expect("main ID");
    let entry = finding["ignore"]["id"].as_str().map(str::to_owned);
    let code = i32::from(entry.is_none());
    assert_eq!(full.0, code);
    assert_eq!(finding["ignored"] == true, entry.is_some());
    let presentation = json_output(&replay_components(analysis, &["--presentation-json"]), code);
    assert_eq!(presentation["audit"], full.1);

    let note = entry.as_ref().map(|id| {
        if id == main {
            format!("(ignored: {REASON})")
        } else {
            format!("(ignored through {id}: {REASON})")
        }
    });
    let agrees = |text: &str| match &note {
        Some(note) => assert!(text.contains(main) && text.contains(note), "{text}"),
        None => assert!(text.contains(main) && !text.contains("ignored"), "{text}"),
    };
    for flags in [&[][..], &["--details"], &["--explain", "npm:example@1.2.3"]] {
        let output = replay_components(analysis, flags);
        let text = stdout(&output);
        agrees(&text);
        if !flags.contains(&"--explain") {
            assert_eq!(output.status.code(), Some(code), "{text}");
            assert_eq!(
                text.contains("No unignored audit findings in available evidence"),
                entry.is_some(),
                "{text}"
            );
        }
    }
    let sarif = json_output(&replay_components(analysis, &["--sarif"]), code);
    let run = &sarif["runs"][0];
    let results = run["results"].as_array().expect("results");
    assert_eq!(results.is_empty(), entry.is_some());
    if entry.is_some() {
        agrees(&run["invocations"].to_string());
    } else {
        agrees(&results[0].to_string());
    }
    entry
}

fn json_output_any(output: &Output) -> (i32, Value) {
    let code = output.status.code().expect("exit code");
    (code, json_output(output, code))
}

#[test]
fn component_ignore_matches_linked_ids_of_a_single_cve_finding() {
    for (main, aliases, related, entry) in [
        // The service now reports the CVE and lists the earlier main ID.
        (
            "CVE-2026-1",
            &["GHSA-old"][..],
            &["GHSA-old"][..],
            "GHSA-old",
        ),
        ("CVE-2026-1", &[], &["GHSA-old"], "GHSA-old"),
        ("GHSA-new", &["CVE-2026-1"], &[], "CVE-2026-1"),
        ("GHSA-new", &[], &["CVE-2026-1"], "CVE-2026-1"),
        // Repeating the same CVE in both lists still names one vulnerability.
        (
            "GHSA-new",
            &["CVE-2026-1"],
            &["CVE-2026-1", "GHSA-old"],
            "GHSA-old",
        ),
        ("GHSA-new", &["GHSA-old"], &[], "GHSA-old"),
    ] {
        let analysis = analysis(main, aliases, related, &[entry]);
        assert_eq!(applied(&analysis).as_deref(), Some(entry), "{analysis}");
    }
}

#[test]
fn component_ignore_never_hides_one_of_several_cves() {
    for (main, aliases, related) in [
        ("GHSA-new", &["CVE-2026-1", "CVE-2026-2"][..], &[][..]),
        ("GHSA-new", &[], &["CVE-2026-1", "CVE-2026-2"]),
        ("GHSA-new", &["CVE-2026-1"], &["CVE-2026-2", "GHSA-old"]),
        ("CVE-2026-2", &["CVE-2026-1"], &["GHSA-old"]),
    ] {
        for entry in ["CVE-2026-1", "GHSA-old"] {
            let analysis = analysis(main, aliases, related, &[entry]);
            assert_eq!(applied(&analysis), None, "{entry}: {analysis}");
        }
        let exact = analysis(main, aliases, related, &[main]);
        assert_eq!(applied(&exact).as_deref(), Some(main));
    }
}

#[test]
fn component_ignore_is_exact_and_prefers_the_reported_main_id() {
    for entry in ["ghsa-old", "GHSA-ol", "GHSA-other"] {
        let analysis = analysis("CVE-2026-1", &[], &["GHSA-old"], &[entry]);
        assert_eq!(applied(&analysis), None, "{entry}");
    }
    let both = analysis(
        "CVE-2026-1",
        &[],
        &["GHSA-old"],
        &["GHSA-old", "CVE-2026-1"],
    );
    assert_eq!(applied(&both).as_deref(), Some("CVE-2026-1"));
}

#[test]
fn publisher_diagnostics_follow_a_linked_component_ignore() {
    for (related, code) in [(&["GHSA-old"][..], 0), (&["GHSA-old", "CVE-2026-2"], 1)] {
        let mut analysis = publisher_analysis(
            "publisher_fix",
            "publisher_product_fix_not_published",
            "CVE-2026-1",
        );
        analysis["audit_policy"]["ignore"][0]["id"] = "GHSA-old".into();
        let finding = &mut analysis["producer_report"]["components"]["rows"][0]["findings"][0];
        finding["advisory_id"] = "CVE-2026-1".into();
        finding["aliases"] = json!([]);
        finding["related_advisory_ids"] = json!(related);
        let result = json_output(&replay_components(&analysis, &["--json"]), code);
        let gap = &result["components"]["rows"][0]["incomplete_checks"][0];
        assert_eq!(gap["actionable"], code == 1);
        assert_eq!(result["actionable_incomplete"], code == 1);
    }
}
