//! Release-facing license policy and presentation regressions.
use super::*;

const REPORT: &[u8] = include_bytes!("../fixtures/licenses/report-v1.json");

fn replay(value: &serde_json::Value, flags: &[&str]) -> Output {
    let raw = serde_json::to_string(value).expect("json");
    let repo = repository(&[("report.json", &raw)]);
    githits_scan()
        .args(["license", "report", "--from-report"])
        .arg(repo.path().join("report.json"))
        .args(["--quiet", "--no-color"])
        .args(flags)
        .env_remove("GITHITS_API_TOKEN")
        .env("GITHITS_API_URL", "invalid-origin")
        .output()
        .expect("offline replay")
}

fn evaluate(document: &serde_json::Value, policy: &str, flags: &[&str]) -> Output {
    let raw = serde_json::to_string(document).expect("json");
    let repo = repository(&[("bom.json", &raw), ("githits-scan.toml", policy)]);
    let mut command = githits_scan();
    command
        .args(["license", "check"])
        .arg(repo.path())
        .arg("--sbom")
        .arg(repo.path().join("bom.json"))
        .args(["--no-color"])
        .args(flags)
        .env_remove("GITHITS_API_TOKEN")
        .env("GITHITS_API_URL", "invalid-origin");
    command.output().expect("offline check")
}

const EMPTY_WARNING: &str =
    "warning: no components were evaluated; no license coverage was established";
const COMPLETENESS_WARNING: &str = "warning: The SBOM does not say whether it lists all dependencies. The license check covers only the entries it contains.";
const PARTIAL_WARNING: &str = "warning: dependency resolution is incomplete";
const UNRESOLVED_POLICY: &str = "version = 1\n[licenses]\nallow = [\"MIT\", \"BSD-3-Clause\"]\n";

fn unresolved_license_bom() -> serde_json::Value {
    use serde_json::json;

    let commit = "a".repeat(40);
    let url = format!("https://example.invalid/repo/blob/{commit}/LICENSE");
    let information = json!({
        "explanation": "License files were inspected, but the release license remains unresolved.",
        "limitations": [
            {"code": "capture_incomplete", "source": "publisher", "message": "The publisher capture has no usable declaration."},
            {"code": "unrecognized_terms", "source": "repository", "message": "The README supplies no applicable version choice."},
            {"code": "relationship_unresolved", "source": "provider", "message": "The detection does not establish a precise release license."},
            {"code": "context_only", "source": "context", "message": "Older licensing information is available for context."},
            {"code": "unknown_origin", "source": "stored_label", "message": "The stored label has no recorded origin."}
        ],
    });
    let reference = json!({
        "basis": "repository_file_observed", "scope": "file", "path": "LICENSE", "commit_sha": commit,
    });
    let declaration = json!({
        "basis": "repository_file_observed", "scope": "declaration", "path": "README.md", "commit_sha": commit,
    });
    let repository = json!({
        "commit_sha": commit,
        "files": [
            {"path": "LICENSE", "license": "GPL-3.0"},
            {"path": "internal/LICENSE", "license": "BSD-3-Clause"},
        ],
    });
    json!({"bomFormat":"CycloneDX","components":[{
        "bom-ref": "example", "name": "example", "version": "1.0.0", "purl": "pkg:cargo/example@1.0.0",
        "evidence": {"licenses": [{"license": {"name": "GPL-3.0"}}]},
        "properties": [
            {"name": "githits:license_information", "value": information.to_string()},
            {"name": "githits:repository_source_license_evidence", "value": repository.to_string()},
        ],
        "externalReferences": [
            {"type": "license", "url": url, "comment": reference.to_string()},
            {"type": "license", "url": "https://example.invalid/publisher/license",
             "comment": r#"{"basis":"publisher_reference_unread","scope":"release"}"#},
            {"type": "license", "url": format!("https://example.invalid/repo/blob/{commit}/README.md"),
             "comment": declaration.to_string()},
        ],
    }]})
}

#[test]
fn license_check_offline_explains_unresolved_observations_and_locations() {
    let bom = unresolved_license_bom();
    let output = evaluate(&bom, UNRESOLVED_POLICY, &["--json", "--quiet"]);
    assert_eq!(output.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("report");
    assert_eq!(report["schema_version"], 1);
    let finding = &report["violations"][0];
    assert_eq!(finding["reason"], "no_license");
    assert_eq!(finding["expression"], serde_json::Value::Null);
    assert!(finding.get("license_policy_evidence").is_none());
    let details = &finding["unresolved_license_evidence"];
    assert_eq!(details["observed_licenses"], serde_json::json!(["GPL-3.0"]));
    assert_eq!(
        details["explanation"],
        "License files were inspected, but the release license remains unresolved."
    );
    assert_eq!(details["limitations"][1]["code"], "unrecognized_terms");
    assert_eq!(details["limitations"][1]["source"], "repository");
    assert_eq!(details["locations"].as_array().expect("locations").len(), 4);
    assert_eq!(details["locations"][0]["path"], "LICENSE");
    assert_eq!(details["locations"][0]["detected_license"], "GPL-3.0");
    assert!(
        details["locations"][0]["url"]
            .as_str()
            .expect("link")
            .ends_with("/LICENSE")
    );
    assert_eq!(details["locations"][0]["commit_sha"], "a".repeat(40));
    assert_eq!(details["locations"][1]["kind"], "publisher_reference");
    assert_eq!(details["locations"][2]["kind"], "repository_declaration");
    assert_eq!(details["locations"][3]["path"], "internal/LICENSE");
    assert_eq!(details["locations"][3]["detected_license"], "BSD-3-Clause");
    assert!(details["locations"][3].get("url").is_none());

    let summary = evaluate(&bom, UNRESOLVED_POLICY, &["--quiet"]);
    assert_eq!(summary.status.code(), Some(1));
    let human = stdout(&summary);
    for phrase in [
        "Observed license terms: GPL-3.0",
        "Repository: The README supplies no applicable version choice.",
        &format!(
            "Repository declaration evidence: https://example.invalid/repo/blob/{}/README.md",
            "a".repeat(40)
        ),
        "Use --details to review all sources, links and limitations.",
    ] {
        assert!(human.contains(phrase), "missing {phrase:?} in {human}");
    }
    assert_eq!(human.matches("https://").count(), 1);
    for phrase in [
        "Publisher:",
        "Provider:",
        "License files were inspected",
        "Repository file:",
    ] {
        assert!(!human.contains(phrase), "unexpected {phrase:?} in {human}");
    }

    let output = evaluate(&bom, UNRESOLVED_POLICY, &["--quiet", "--details"]);
    assert_eq!(output.status.code(), Some(1));
    let human = stdout(&output);
    for phrase in [
        "release license unresolved",
        "Observed license terms: GPL-3.0",
        "Publisher: The publisher capture has no usable declaration.",
        "Repository: The README supplies no applicable version choice.",
        "Provider: The detection does not establish a precise release license.",
        "License context: Older licensing information is available for context.",
        "Stored license label: The stored label has no recorded origin.",
        "Repository file: LICENSE at commit",
        &format!(
            "https://example.invalid/repo/blob/{}/LICENSE",
            "a".repeat(40)
        ),
        "Publisher license reference (unread): https://example.invalid/publisher/license",
        "Repository declaration evidence: README.md at commit",
        "internal/LICENSE at commit",
        "Reported file term: BSD-3-Clause",
    ] {
        assert!(human.contains(phrase), "missing {phrase:?} in {human}");
    }
    for phrase in [
        "unresolved_license_evidence",
        "unrecognized_terms",
        "GPL-3.0-only",
        "not allowed",
    ] {
        assert!(!human.contains(phrase), "unexpected {phrase:?} in {human}");
    }
}

#[test]
fn license_check_offline_summary_pairs_publisher_reason_with_its_reference() {
    use serde_json::json;

    let mut bom = unresolved_license_bom();
    bom["components"][0]["properties"][0]["value"] = json!({
        "limitations": [{
            "source": "publisher", "code": "reference_unread", "message": "The publisher link was not inspected."
        }],
    }).to_string().into();
    let output = evaluate(&bom, UNRESOLVED_POLICY, &["--quiet"]);
    assert_eq!(output.status.code(), Some(1));
    let human = stdout(&output);
    assert!(human.contains("Publisher: The publisher link was not inspected."));
    assert!(human.contains(
        "Publisher license reference (unread): https://example.invalid/publisher/license"
    ));
    assert!(!human.contains("Repository file:"));
}

#[test]
fn license_check_offline_summary_keeps_both_no_file_inspection_outcomes() {
    use serde_json::json;

    let selection =
        "The completed filename selection found no matching license files in its supported scope.";
    for provider in [
        "The license provider returned not found.",
        "The license evidence was unavailable from the provider.",
    ] {
        let bom = json!({"bomFormat":"CycloneDX","components":[{
            "name": "example",
            "properties": [
                {"name":"githits:repository_source_license_evidence", "value": json!({
                    "commit_sha":"a".repeat(40), "files":[], "repository_url":"https://example.invalid/repo"
                }).to_string()},
                {"name":"githits:license_information", "value": json!({
                    "explanation":"No release license expression has been established.",
                    "limitations":[
                        {"source":"publisher", "code":"capture_incomplete", "message":"Publisher capture is incomplete."},
                        {"source":"repository", "code":"no_matching_license_files", "message":selection},
                        {"source":"provider", "code":"inspection_unavailable", "message":provider},
                    ],
                }).to_string()},
            ],
        }]});
        let output = evaluate(&bom, UNRESOLVED_POLICY, &["--quiet"]);
        assert_eq!(output.status.code(), Some(1));
        let human = stdout(&output);
        assert!(
            human
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .contains(selection)
        );
        assert!(human.contains(&format!("Provider: {provider}")));
        assert!(human.contains(&format!("Repository inspection: commit {}", "a".repeat(40))));
        assert!(human.contains("Source URL: https://example.invalid/repo"));
        assert!(!human.contains("Publisher capture is incomplete."));

        let mut without_pin = bom.clone();
        without_pin["components"][0]["properties"][0]["value"] =
            json!({"files":[]}).to_string().into();
        let summary = stdout(&evaluate(&without_pin, UNRESOLVED_POLICY, &[]));
        assert!(
            summary.contains(&format!("Provider: {provider}")),
            "{summary}"
        );

        let mut with_declaration = bom;
        with_declaration["components"][0]["externalReferences"] = json!([{
            "type":"license", "url":"https://example.invalid/repo/README.md",
            "comment":r#"{"basis":"source_package_declaration","path":"README.md"}"#,
        }]);
        let output = evaluate(&with_declaration, UNRESOLVED_POLICY, &["--quiet"]);
        assert_eq!(output.status.code(), Some(1));
        let human = stdout(&output);
        assert!(human.contains(&format!("Provider: {provider}")));
        assert!(
            human.contains(
                "Repository declaration evidence: https://example.invalid/repo/README.md"
            )
        );
    }
}

#[test]
fn license_check_offline_keeps_only_usable_optional_details() {
    use serde_json::json;

    let bom = json!({"bomFormat":"CycloneDX","components":[{
        "bom-ref": "example", "name": "example",
        "properties": [
            {"name": "githits:license_information", "value": r#"{"explanation":"ambiguous","limitations":[]}"#},
            {"name": "githits:license_information", "value": "[]"},
            {"name": "githits:repository_source_license_evidence", "value": "{"},
        ],
        "evidence": {"licenses": [{"license": {"id": "MIT"}}, {"license": {"name": 42}}]},
        "externalReferences": [
            {"type":"license", "url":"https://reader@example.invalid/license"},
            {"type":"license", "url":"https://example.invalid/license?auth=fixture"},
            {"type":"license", "url":"https://example.invalid/license", "comment":"a third-party reference"},
        ],
    }]});
    let output = evaluate(&bom, UNRESOLVED_POLICY, &["--json", "--quiet"]);
    assert_eq!(output.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("report");
    let finding = &report["violations"][0];
    assert_eq!(finding["reason"], "no_license");
    assert_eq!(finding["expression"], serde_json::Value::Null);
    assert_eq!(
        finding["unresolved_license_evidence"],
        json!({
            "observed_licenses": ["MIT"], "limitations": [],
            "locations": [{"kind":"license_reference","url":"https://example.invalid/license"}],
        })
    );

    let mut malformed = bom;
    malformed["components"][0]["evidence"]["licenses"] = json!([{}]);
    malformed["components"][0]["externalReferences"]
        .as_array_mut()
        .expect("references")
        .pop();
    let output = evaluate(&malformed, UNRESOLVED_POLICY, &["--json", "--quiet"]);
    assert_eq!(output.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("report");
    assert_eq!(report["violations"][0]["reason"], "no_license");
    assert!(
        report["violations"][0]
            .get("unresolved_license_evidence")
            .is_none()
    );
}

#[test]
fn license_check_offline_shows_a_file_term_even_when_only_its_link_survives() {
    use serde_json::json;

    let bom = json!({"bomFormat":"CycloneDX","components":[{
        "name": "example",
        "externalReferences": [{
            "type":"license", "url":"https://example.invalid/license",
            "comment":r#"{"basis":"repository_file_observed","path":null,"detected_license":"MIT"}"#,
        }],
    }]});
    let output = evaluate(&bom, UNRESOLVED_POLICY, &["--quiet"]);
    assert_eq!(output.status.code(), Some(1));
    let human = stdout(&output);
    assert!(human.contains(
        "Repository file: https://example.invalid/license\n      Reported file term: MIT"
    ));
    assert!(!human.contains("Use --details"));
}

#[test]
fn license_check_offline_bounds_unresolved_human_previews() {
    use serde_json::json;

    let mut bom = unresolved_license_bom();
    let explanation = format!("Observed\u{202e} {}", "release evidence ".repeat(90));
    bom["components"][0]["properties"][0]["value"] =
        json!({"explanation":explanation}).to_string().into();
    let output = evaluate(&bom, UNRESOLVED_POLICY, &["--quiet"]);
    assert_eq!(output.status.code(), Some(1));
    let human = stdout(&output);
    assert!(human.contains(r"Observed\u{202e}"));
    assert!(!human.contains('\u{202e}'));
    assert!(human.contains("Abbreviated evidence; use --json for full values."));
    assert!(!human.contains(&explanation));

    let output = evaluate(&bom, UNRESOLVED_POLICY, &["--json", "--quiet"]);
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("report");
    assert_eq!(
        report["violations"][0]["unresolved_license_evidence"]["explanation"],
        explanation
    );
}

#[test]
fn license_check_offline_preserves_unrecognized_choice_and_denial_reasons() {
    use serde_json::json;

    for (license, reason, expression, has_details) in [
        (
            json!({"license":{"name":"custom terms"}}),
            "non_spdx_name",
            "custom terms",
            true,
        ),
        (
            json!({"expression":"MIT / BSD-3-Clause"}),
            "unparsable_expression",
            "MIT / BSD-3-Clause",
            true,
        ),
        (
            json!({"expression":"GPL-3.0-only"}),
            "not_allowed",
            "GPL-3.0-only",
            false,
        ),
    ] {
        let mut bom = unresolved_license_bom();
        bom["components"][0]["licenses"] = json!([license]);
        let output = evaluate(&bom, UNRESOLVED_POLICY, &["--json", "--quiet"]);
        assert_eq!(output.status.code(), Some(1));
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("report");
        let finding = &report["violations"][0];
        assert_eq!(finding["reason"], reason);
        assert_eq!(finding["expression"], expression);
        assert_eq!(
            finding.get("unresolved_license_evidence").is_some(),
            has_details
        );
    }
}

fn policy_evidence_bom(evidence: &serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "bomFormat": "CycloneDX",
        "components": [{
            "bom-ref": "example",
            "name": "example",
            "version": "v1.0.0",
            "purl": "pkg:golang/example.invalid/module@v1.0.0",
            "properties": [{"name": "githits:license_policy_evidence", "value": evidence.to_string()}],
        }],
    })
}

#[test]
fn license_check_offline_distinguishes_file_observations_from_policy_terms() {
    use serde_json::json;

    let commit = "b".repeat(40);
    let explanation =
        "The relationship between the primary file and the source headers remains open.";
    let information = json!({
        "explanation": explanation,
        "limitations": [{"source":"repository","code":"relationship_unresolved","message":explanation}],
    });
    let header = json!({
        "basis":"repository_source_header","scope":"file","path":"src/main.c",
        "commit_sha":commit,"declared_expression":"MIT OR Apache-2.0",
    });
    let mut bom = policy_evidence_bom(&json!({
        "basis":"repository_source_detection","terms":["MIT","Apache-2.0"],
        "references":[{"label":"LICENSE (MIT)"},{"label":"other.c (Apache-2.0)"}],
    }));
    bom["components"].as_array_mut().expect("components").extend([
        json!({
            "name":"open",
            "properties":[{"name":"githits:license_information","value":information.to_string()}],
            "externalReferences":[{"type":"license","url":"https://example.invalid/src/main.c","comment":header.to_string()}],
        }),
        json!({"name":"observed","evidence":{"licenses":[{"license":{"id":"MIT"}}]}}),
        json!({"name":"standard","licenses":[{"expression":"MIT AND Apache-2.0"}]}),
    ]);
    let policy = "version = 1\n[licenses]\nallow = ['MIT']";
    for flags in [&[][..], &["--details"][..]] {
        let output = evaluate(&bom, policy, flags);
        assert_eq!(output.status.code(), Some(1));
        let text = stdout(&output)
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        assert_eq!(text.matches(explanation).count(), 1, "{text}");
        for phrase in [
            "not on allowlist: Apache-2.0",
            "standard MIT AND Apache-2.0 not allowed",
            "open - release license unresolved",
            "Source header:",
            "Declared in this file: MIT OR Apache-2.0",
            "Observed license terms: MIT",
            "No usable explanation for the unresolved release license was supplied.",
        ] {
            assert!(text.contains(phrase), "missing {phrase} in {text}");
        }
        assert!(!text.contains("relationship_unresolved"));
        assert_eq!(text.contains("Use --details"), flags.is_empty(), "{text}");
    }
    let output = evaluate(&bom, policy, &["--json"]);
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("report");
    let rows = report["violations"].as_array().expect("violations");
    assert_eq!(rows.len(), 4);
    let open = rows.iter().find(|row| row["name"] == "open").expect("open");
    assert_eq!(open["reason"], "no_license");
    assert!(open["expression"].is_null());
    let unresolved = &open["unresolved_license_evidence"];
    assert!(unresolved.get("explanation").is_none());
    assert_eq!(unresolved["limitations"], information["limitations"]);
    let location = &unresolved["locations"][0];
    assert_eq!(location["kind"], "repository_source_header");
    assert_eq!(location["declared_expression"], "MIT OR Apache-2.0");
    assert_eq!(location["path"], "src/main.c");
    assert_eq!(location["commit_sha"], commit);
}

#[test]
fn license_check_offline_keeps_scoped_terms_separate_from_release_expressions() {
    use serde_json::json;

    let root = "https://example.invalid/blob/0123456789abcdef0123456789abcdef01234567";
    let evidence = json!({
        "basis": "repository_source_detection",
        "terms": ["GPL-3.0-only", "Apache-2.0"],
        "references": [
            {"label":"LICENSE (GPL-3.0-only)", "url":format!("{root}/LICENSE")},
            {"label":"src/main.c (Apache-2.0)", "url":format!("{root}/src/main.c")},
        ],
    });
    let explanation = "The primary file reports GPL-3.0-only and source headers declare Apache-2.0. Their relationship across this release remains open.";
    let mut bom = policy_evidence_bom(&evidence);
    let component = &mut bom["components"][0];
    component["purl"] = json!("pkg:npm/example@1.0.0");
    component["properties"]
        .as_array_mut()
        .expect("properties")
        .push(json!({
            "name":"githits:license_information",
            "value":json!({"identified_expression":null, "explanation":explanation}).to_string()
        }));

    let both = "version = 1\n[licenses]\nallow = ['GPL-3.0-only', 'Apache-2.0']";
    let output = evaluate(&bom, both, &["--json"]);
    assert_eq!(output.status.code(), Some(0));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("report");
    assert_eq!(report["components"], 1);
    assert_eq!(report["violations"], json!([]));
    assert_eq!(report["exceptions_applied"], json!([]));

    for (allowed, rejected) in [
        ("Apache-2.0", "GPL-3.0-only"),
        ("GPL-3.0-only", "Apache-2.0"),
    ] {
        let policy = format!("version = 1\n[licenses]\nallow = ['{allowed}']");
        let output = evaluate(&bom, &policy, &["--json"]);
        assert_eq!(output.status.code(), Some(1));
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("report");
        let finding = &report["violations"][0];
        assert_eq!(finding["reason"], "not_allowed");
        assert_eq!(finding.get("expression"), Some(&serde_json::Value::Null));
        let mut expected = evidence.clone();
        expected["rejected_ids"] = json!([rejected]);
        expected["explanation"] = json!(explanation);
        assert_eq!(finding["license_policy_evidence"], expected);

        let output = evaluate(&bom, &policy, &[]);
        assert_eq!(output.status.code(), Some(1));
        let text = stdout(&output)
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        assert!(
            text.contains(&format!("not on allowlist: {rejected}")),
            "{text}"
        );
        assert!(
            text.contains(&format!("License evidence: {explanation}")),
            "{text}"
        );
        assert!(
            text.contains("Review sources: LICENSE (GPL-3.0-only), src/main.c (Apache-2.0)"),
            "{text}"
        );
        assert!(!text.contains("https://"));
        assert_eq!(text.matches("Use --details").count(), 1);
        let full = evaluate(&bom, &policy, &["--details"]);
        assert_eq!(full.status.code(), Some(1));
        let full = stdout(&full)
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        assert!(!full.contains("Use --details"));
        for reference in evidence["references"].as_array().expect("references") {
            let label = reference["label"].as_str().expect("label");
            let url = reference["url"].as_str().expect("url");
            assert!(
                full.contains(&format!("Evidence location: {label} Source URL: {url}")),
                "{full}"
            );
        }
        for internal in [
            " AND ",
            "repository_source_detection",
            "identified_expression",
            "rejected_ids",
        ] {
            assert!(!text.contains(internal), "{text}");
        }
    }
}

#[test]
fn license_check_offline_previews_sources_without_inferring_which_term_they_support() {
    use serde_json::json;

    let policy = "version = 1\n[licenses]\nallow = ['MIT']";
    for count in [3, 64] {
        let references = (1..=count)
            .map(|n| json!({"label":format!("file-{n}.txt")}))
            .collect::<Vec<_>>();
        let bom = policy_evidence_bom(&json!({
            "basis":"archive_inspection","terms":["MIT","Apache-2.0"],"references":references
        }));
        let summary = evaluate(&bom, policy, &[]);
        let text = stdout(&summary);
        assert!(
            text.contains(&format!(
                "Review sources (2 of {count}): file-1.txt, file-2.txt"
            )),
            "{text}"
        );
        assert!(!text.contains("file-3.txt"));
        assert_eq!(text.matches("Use --details").count(), 1);

        let details = evaluate(&bom, policy, &["--details"]);
        let full = stdout(&details);
        assert_eq!(full.matches("Evidence location: ").count(), count);
        assert!(full.contains(&format!("file-{count}.txt")));
        assert!(!full.contains("Use --details"));

        let output = evaluate(&bom, policy, &["--json"]);
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("report");
        assert_eq!(
            report["violations"][0]["license_policy_evidence"]["references"],
            json!(references)
        );
    }
}

#[test]
fn license_check_offline_keeps_both_source_previews_when_one_label_is_long() {
    let label = "archive/".repeat(40);
    let bom = policy_evidence_bom(&serde_json::json!({
        "basis":"archive_inspection","terms":["MIT","Apache-2.0"],
        "references":[{"label":label},{"label":"src/header.c (Apache-2.0)"}]
    }));
    let output = evaluate(&bom, "version = 1\n[licenses]\nallow = ['MIT']", &[]);
    let text = stdout(&output);
    assert!(text.contains("Review sources: archive/"), "{text}");
    assert!(text.contains("src/header.c (Apache-2.0)"), "{text}");
    assert!(text.contains("use --json for full values"), "{text}");
    assert!(!text.contains(&label));
}

#[test]
fn license_check_offline_evaluates_the_same_detection_property_across_ecosystems() {
    use serde_json::json;

    let archive_labels = [
        "Crate archive member example-1.0.0/LICENSE at sha256 bbbbbbbbbbbbbbbb",
        "Crate archive member example-1.0.0/NOTICE",
    ];
    let evidence = json!({
        "basis": "archive_inspection_v2",
        "terms": ["Apache-2.0", "BSD-3-Clause"],
        "references": [
            {"label": archive_labels[0], "url": "https://example.invalid/archive/example-1.0.0.crate"},
            {"label": archive_labels[1]},
        ],
    });
    let mut bom = policy_evidence_bom(&evidence);
    let mut cargo = bom["components"][0].clone();
    cargo["bom-ref"] = json!("example-cargo");
    cargo["purl"] = json!("pkg:cargo/example@1.0.0");
    cargo["version"] = json!("1.0.0");
    bom["components"]
        .as_array_mut()
        .expect("components")
        .push(cargo);

    let output = evaluate(
        &bom,
        "version = 1\n[licenses]\nallow = [\"Apache-2.0\", \"BSD-3-Clause\"]\n",
        &["--json", "--quiet"],
    );
    assert_eq!(output.status.code(), Some(0));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("report");
    assert_eq!(report["components"], 2);
    assert_eq!(report["violations"], json!([]));

    let output = evaluate(
        &bom,
        "version = 1\n[licenses]\nallow = [\"Apache-2.0\"]\n",
        &["--json", "--quiet"],
    );
    assert_eq!(output.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("report");
    let violations = report["violations"].as_array().expect("violations");
    assert_eq!(violations.len(), 2);
    let mut denial = evidence;
    denial["rejected_ids"] = json!(["BSD-3-Clause"]);
    for violation in violations {
        assert_eq!(violation["reason"], "not_allowed");
        assert_eq!(violation.get("expression"), Some(&serde_json::Value::Null));
        assert_eq!(violation["license_policy_evidence"], denial);
    }

    let output = evaluate(
        &bom,
        "version = 1\n[licenses]\nallow = [\"Apache-2.0\"]\n",
        &["--quiet", "--details"],
    );
    assert_eq!(output.status.code(), Some(1));
    let human = stdout(&output);
    for label in archive_labels {
        assert_eq!(
            human
                .matches(&format!("Evidence location: {label}\n"))
                .count(),
            2
        );
    }
    assert_eq!(
        human
            .matches("Source URL: https://example.invalid/archive/example-1.0.0.crate\n")
            .count(),
        2
    );
    assert!(!human.contains("archive_inspection_v2"));
}

#[test]
fn license_check_offline_explains_rejected_provider_detections_without_a_url() {
    use serde_json::json;

    let commit = "a".repeat(40);
    let location = format!("module/LICENSE at commit {commit}");
    let evidence = json!({
        "basis": "provider_detection",
        "terms": ["Apache-2.0", "BSD-3-Clause"],
        "references": [{"label": location}],
    });
    let bom = policy_evidence_bom(&evidence);
    let policy = "version = 1\n[licenses]\nallow = [\"Apache-2.0\"]\n";
    let output = evaluate(&bom, policy, &["--json", "--quiet"]);
    assert_eq!(output.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("report");
    assert_eq!(report["schema_version"], 1);
    let mut denial = evidence;
    denial["rejected_ids"] = json!(["BSD-3-Clause"]);
    assert_eq!(
        report["violations"],
        json!([{
            "bom_ref": "example",
            "name": "example",
            "version": "v1.0.0",
            "purl": "pkg:golang/example.invalid/module@v1.0.0",
            "expression": null,
            "reason": "not_allowed",
            "license_policy_evidence": denial,
        }])
    );

    let output = evaluate(&bom, policy, &["--quiet"]);
    assert_eq!(output.status.code(), Some(1));
    let human = stdout(&output);
    for text in [
        "example v1.0.0",
        "Apache-2.0, BSD-3-Clause",
        "not on allowlist: BSD-3-Clause",
        &format!("Review source: {location}"),
    ] {
        assert!(human.contains(text), "missing {text:?} in {human}");
    }
    for internal in [
        "license_policy_evidence",
        "provider_detection",
        "rejected_ids",
        "Source URL:",
        "Apache-2.0 AND BSD-3-Clause",
    ] {
        assert!(
            !human.contains(internal),
            "unexpected {internal:?} in {human}"
        );
    }

    let mut standard = bom;
    standard["components"][0]["licenses"] = json!([{"expression": "BSD-3-Clause"}]);
    let output = evaluate(&standard, policy, &["--json", "--quiet"]);
    assert_eq!(output.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("report");
    assert_eq!(report["violations"][0]["expression"], "BSD-3-Clause");
    assert!(
        report["violations"][0]
            .get("license_policy_evidence")
            .is_none()
    );
}

#[test]
fn license_check_offline_shows_the_detection_link_and_expands_long_term_lists() {
    let commit = "a".repeat(40);
    let url = format!("https://example.invalid/repo/tree/LICENSE?id={commit}");
    let terms = [
        "Apache-2.0",
        "BSD-3-Clause",
        "GPL-3.0-only",
        "LGPL-3.0-only",
        "CC-BY-NC-SA-4.0",
        "BSD-4-Clause",
    ];
    let bom = policy_evidence_bom(&serde_json::json!({
        "basis": "provider_detection",
        "terms": terms,
        "references": [{"label": format!("LICENSE at commit {commit}"), "url": url}],
    }));
    let policy = "version = 1\n[licenses]\nallow = [\"Apache-2.0\"]\n";
    let output = evaluate(&bom, policy, &["--quiet"]);
    assert_eq!(output.status.code(), Some(1));
    let human = stdout(&output);
    assert!(
        human.contains(&format!("not on allowlist: {}", terms[1..].join(", "))),
        "{human}"
    );
    for (prefix, value) in [
        ("    Reported SPDX IDs", terms.join(", ")),
        ("      Source URL", url),
    ] {
        let line = format!("{prefix}: {value}");
        assert!(
            human.lines().any(|actual| actual == line),
            "missing {line:?} in {human}"
        );
    }
}

fn assert_coverage_warnings(output: &Output, expected: &[&str]) {
    let diagnostic = stderr(output);
    let actual: Vec<_> = diagnostic
        .lines()
        .filter(|line| line.starts_with("warning:"))
        .collect();
    assert_eq!(actual, expected, "{diagnostic}");
}

fn coverage_cases() -> [(serde_json::Value, usize, i32); 5] {
    use serde_json::json;
    let licensed = json!({"name":"demo","licenses":[{"expression":"MIT"}]});
    let project =
        json!({"name":"root","properties":[{"name":"githits:record_kind","value":"manifest"}]});
    let local = json!({"name":"local","properties":[{"name":"githits:source_kind","value":"LOCKED_PACKAGE_SOURCE_KIND_LOCAL"}]});
    let mut nested = project.clone();
    nested["components"] = json!([licensed]);
    let violation = json!({"name":"denied","licenses":[{"expression":"GPL-3.0-only"}]});
    [
        (json!([]), 0, 0),
        (json!([licensed]), 1, 0),
        (json!([violation]), 1, 1),
        (json!([project, local]), 0, 0),
        (json!([nested]), 1, 0),
    ]
}

fn assert_coverage_output(output: &Output, flags: &[&str], count: usize) {
    if flags.contains(&"--json") {
        let verdict: serde_json::Value = serde_json::from_slice(&output.stdout).expect("verdict");
        assert_eq!(verdict["schema_version"], 1);
        assert_eq!(verdict["components"], count);
        assert!(verdict.get("warnings").is_none());
    } else {
        assert!(!stdout(output).contains("warning:"));
    }
}

#[test]
fn license_check_offline_warnings_use_evaluated_coverage_in_human_json_and_quiet_modes() {
    for (components, count, exit) in coverage_cases() {
        for (completeness, warning) in [
            (Some("recorded_lockfile_inventory"), None),
            (Some("partial_manifest_inventory"), Some(PARTIAL_WARNING)),
            (None, Some(COMPLETENESS_WARNING)),
        ] {
            assert_coverage_modes(&components, count, exit, completeness, warning);
        }
    }
}

fn assert_coverage_modes(
    components: &serde_json::Value,
    count: usize,
    exit: i32,
    completeness: Option<&str>,
    warning: Option<&str>,
) {
    use serde_json::json;
    let mut doc = json!({"bomFormat":"CycloneDX","specVersion":"1.4","components":components});
    if let Some(value) = completeness {
        doc["properties"] = json!([{"name":"githits:completeness","value":value}]);
    }
    let expected: Vec<_> = (count == 0)
        .then_some(EMPTY_WARNING)
        .into_iter()
        .chain(warning)
        .collect();
    for flags in [
        vec![],
        vec!["--quiet"],
        vec!["--json"],
        vec!["--json", "--quiet"],
    ] {
        let result = evaluate(&doc, "version=1\n[licenses]\nallow=[\"MIT\"]\n", &flags);
        assert_eq!(result.status.code(), Some(exit), "{}", stderr(&result));
        assert_coverage_warnings(&result, &expected);
        assert_coverage_output(&result, &flags, count);
    }
}

#[test]
fn license_check_offline_warnings_stay_on_stderr_with_file_and_dash_output() {
    let repo = repository(&[
        ("bom.json", r#"{"bomFormat":"CycloneDX","components":[]}"#),
        ("githits-scan.toml", "version=1\n[licenses]\nallow=[]\n"),
    ]);
    let file = repo.path().join("bom.json");
    let target = repo.path().join("verdict.txt");
    for mode in [
        vec![],
        vec!["--quiet"],
        vec!["--json"],
        vec!["--json", "--quiet"],
    ] {
        let mut flags = vec!["--sbom", file.to_str().expect("path")];
        flags.extend(mode);
        let baseline = check(repo.path(), &flags);
        assert_eq!(baseline.status.code(), Some(0));
        for destination in [target.to_str().expect("path"), "-"] {
            let mut routed_flags = flags.clone();
            routed_flags.extend(["-o", destination]);
            let output = check(repo.path(), &routed_flags);
            assert_eq!(output.status.code(), baseline.status.code());
            assert_coverage_warnings(&output, &[EMPTY_WARNING, COMPLETENESS_WARNING]);
            assert_routed_verdict(&output, &baseline, destination, &target);
        }
    }
}

fn assert_routed_verdict(output: &Output, baseline: &Output, destination: &str, target: &Path) {
    if destination == "-" {
        assert_eq!(output.stdout, baseline.stdout);
    } else {
        assert_eq!(output.stdout, Vec::<u8>::new());
        assert_eq!(fs::read(target).expect("verdict"), baseline.stdout);
    }
}

#[test]
fn license_check_offline_invalid_inputs_fail_before_coverage_warnings_or_output() {
    for (document, policy) in [
        (
            serde_json::json!({"bomFormat":"CycloneDX","components":{}}),
            "version=1\n[licenses]\nallow=[]\n",
        ),
        (
            serde_json::json!({"bomFormat":"CycloneDX","components":[]}),
            "version=1\n[licenses]\nallow=[\"not a license\"]\n",
        ),
    ] {
        let result = evaluate(&document, policy, &["--json", "--quiet"]);
        assert_eq!(result.status.code(), Some(2), "{}", stderr(&result));
        assert_eq!(result.stdout, Vec::<u8>::new());
        assert_coverage_warnings(&result, &[]);
    }
}

#[test]
fn license_check_generated_warnings_cover_empty_and_partial_inventory_in_quiet_json() {
    for (components, completeness, expected) in [
        (serde_json::json!([]), None, vec![EMPTY_WARNING]),
        (
            serde_json::json!([]),
            Some("partial_manifest_inventory"),
            vec![EMPTY_WARNING, PARTIAL_WARNING],
        ),
        (
            serde_json::json!([{"name":"demo","licenses":[{"expression":"MIT"}]}]),
            Some("partial_manifest_inventory"),
            vec![PARTIAL_WARNING],
        ),
    ] {
        let mut doc = serde_json::json!({"bomFormat":"CycloneDX","components":components});
        if let Some(value) = completeness {
            doc["properties"] = serde_json::json!([{"name":"githits:completeness","value":value}]);
        }
        let repo = repository(&[
            (
                "githits-scan.toml",
                "version=1\n[lockfiles]\ninclude=[\"Cargo.lock\"]\n[licenses]\nallow=[\"MIT\"]\n",
            ),
            ("Cargo.lock", ""),
        ]);
        let server =
            ScriptedServer::success("cyclonedx", &serde_json::to_vec(&doc).expect("document"));
        let output = githits_scan()
            .args(["license", "check"])
            .arg(repo.path())
            .args(["--json", "--quiet"])
            .env("GITHITS_API_TOKEN", "test-token")
            .env("GITHITS_API_URL", server.origin())
            .output()
            .expect("generated check");
        assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
        assert_coverage_warnings(&output, &expected);
        let verdict: serde_json::Value = serde_json::from_slice(&output.stdout).expect("verdict");
        assert_eq!(verdict["completeness"].as_str(), completeness);
        assert_eq!(server.requests().len(), 3);
    }
}

#[test]
fn license_check_readiness_nested_types_and_derived_evidence_agree_with_verdict() {
    let doc = serde_json::json!({"bomFormat":"CycloneDX","specVersion":"1.4","components":[{"name":"outer","licenses":[{"expression":"MIT"}],"components":[
        {"name":"nested","licenses":[{"license":{"name":"MIT OR Apache-2.0"}},{"license":{"id":"GPL-3.0-only"}}]},
        {"name":"file","type":"file"}
    ]}]});
    let result = evaluate(
        &doc,
        "version=1\n[licenses]\nallow=[\"MIT\"]\n",
        &["--json"],
    );
    assert_eq!(result.status.code(), Some(1), "{}", stderr(&result));
    let json: serde_json::Value = serde_json::from_slice(&result.stdout).expect("verdict");
    assert_eq!(json["components"], 3);
    assert_eq!(json["schema_version"], 1);
    assert_eq!(json["violations"][0]["reason"], "no_license");
    assert_eq!(
        json["violations"][1]["expression"],
        "(MIT OR Apache-2.0) AND (GPL-3.0-only)"
    );
    assert_eq!(json["violations"][1]["reason"], "not_allowed");
    let empty = evaluate(
        &serde_json::json!({"bomFormat":"CycloneDX","components":[]}),
        "version=1\n[licenses]\nallow=[]\n",
        &[],
    );
    assert_eq!(empty.status.code(), Some(0));
    assert!(stdout(&empty).contains("no components evaluated"));
}

#[test]
fn license_check_readiness_checks_children_of_skipped_project_and_local_parents() {
    for (marker, value, local_count) in [
        ("githits:record_kind", "manifest", 0),
        ("githits:source_kind", "LOCKED_PACKAGE_SOURCE_KIND_LOCAL", 1),
    ] {
        let doc = serde_json::json!({"bomFormat":"CycloneDX","components":[
            {"name":"skipped","properties":[{"name":marker,"value":value}],"components":[
                {"name":"child","licenses":[{"expression":"GPL-3.0-only"}]}
            ]}
        ]});
        let output = evaluate(
            &doc,
            "version=1\n[licenses]\nallow=[\"MIT\"]\n",
            &["--json"],
        );
        assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
        let verdict: serde_json::Value = serde_json::from_slice(&output.stdout).expect("verdict");
        assert_eq!(verdict["components"], 1);
        assert_eq!(verdict["local_packages"], local_count);
        assert_eq!(verdict["violations"][0]["name"], "child");
        assert_eq!(verdict["violations"][0]["reason"], "not_allowed");
    }
}

#[test]
fn license_check_readiness_policy_errors_precede_document_evaluation() {
    for table in [
        "allow=[\"gnu gpl v2\"]",
        "allow=[\"MIT OR Apache-2.0\"]",
        "allow=[]\n[[licenses.exceptions]]\npurl=\"pkg:cargo/name@1\"\nreason=\"reviewed\"",
    ] {
        let text = format!("version=1\n[licenses]\n{table}\n");
        let repo = repository(&[("githits-scan.toml", &text), ("bom.json", "not JSON")]);
        let file = repo.path().join("bom.json");
        let output = check(repo.path(), &["--sbom", file.to_str().expect("path")]);
        assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
        assert_eq!(output.stdout, Vec::<u8>::new());
        assert!(stderr(&output).contains("licenses."));
        assert!(!stderr(&output).contains("cannot read"));
    }
}

#[test]
fn license_check_readiness_never_guesses_and_preserves_long_evidence_in_json() {
    let name = format!("display\n\u{1b}[31m{}", "a".repeat(300));
    let evidence = format!("full license\n{}\u{1b}[0m", "text ".repeat(600));
    let doc = serde_json::json!({"bomFormat":"CycloneDX","components":[
        {"name":name,"licenses":[{"license":{"name":evidence}}]},
        {"name":"slash","licenses":[{"expression":"Unlicense/MIT"}]}
    ]});
    let policy = "version=1\n[licenses]\nallow=[\"MIT\"]\n";
    let human = evaluate(&doc, policy, &[]);
    assert_eq!(human.status.code(), Some(1));
    let text = stdout(&human);
    assert!(!text.contains('\u{1b}'));
    assert!(!text.contains("display\n"));
    assert!(text.contains("use --json"));
    assert!(
        text.lines().all(|line| line.chars().count() < 320),
        "{text}"
    );
    let result = evaluate(&doc, policy, &["--json"]);
    let json: serde_json::Value = serde_json::from_slice(&result.stdout).expect("json");
    assert_eq!(json["violations"][0]["name"], name);
    assert_eq!(json["violations"][0]["expression"], evidence);
    assert_eq!(json["violations"][1]["reason"], "unparsable_expression");
}

#[test]
fn license_report_readiness_distinguishes_variants_and_retains_occurrences_and_bytes() {
    let mut value: serde_json::Value = serde_json::from_slice(REPORT).expect("fixture");
    let mut root = value["components"][0].clone();
    root["name"] = "z-project".into();
    let mut a = value["components"][1].clone();
    a["name"] = "nokogiri".into();
    a["purl"] = "pkg:gem/nokogiri@1.2.3?platform=arm64-darwin".into();
    let mut b = a.clone();
    b["purl"] = "pkg:gem/nokogiri@1.2.3?platform=x86_64-linux".into();
    value["components"] = serde_json::json!([root, b, a.clone(), a]);
    let human = replay(&value, &[]);
    assert_eq!(human.status.code(), Some(0));
    let text = stdout(&human);
    assert!(text.contains("?platform=arm64-darwin"));
    assert!(text.contains("?platform=x86_64-linux"));
    assert_eq!(
        text.lines()
            .filter(|line| line.starts_with("nokogiri "))
            .count(),
        3
    );
    assert!(text.find("nokogiri").expect("package") < text.find("z-project").expect("root"));
    assert!(text.contains("z-project 1.0.0 [project]"));
    assert_eq!(
        replay(&value, &["--json"]).stdout,
        serde_json::to_vec(&value).expect("original bytes")
    );
}

#[test]
fn license_report_readiness_details_compress_noise_without_erasing_issues_or_links() {
    let mut value: serde_json::Value = serde_json::from_slice(REPORT).expect("fixture");
    let component = &mut value["components"][1];
    component["external_references"] = serde_json::json!([
        {"type":"vcs","url":"https://example.invalid/repository"},
        {"type":"vcs","url":"https://example.invalid/repository"},
        {"type":"license","url":"https://example.invalid/repository"}
    ]);
    component["publisher_evidence"] = serde_json::json!({"observations":[
        {"relationship":"controlling","observation":{"scope":"release","field":"license","statements":[]},"interpretation":{"status":"absent"}},
        {"interpretation":{"status":"absent","issues":[{"code":"invalid_token"}]}},
        {"interpretation":{"status":"future_status"}}
    ]});
    value["components"] = serde_json::json!([component.clone()]);
    let result = replay(&value, &["--details"]);
    assert_eq!(result.status.code(), Some(0));
    let text = stdout(&result);
    assert_eq!(
        text.matches("  repository: https://example.invalid/repository")
            .count(),
        1
    );
    assert!(text.contains("  license: https://example.invalid/repository"));
    assert!(!text.contains("interpretation: absent"));
    assert!(!text.contains("publisher statement (scope: release)"));
    assert!(text.contains("issue: unrecognized text in license expression"));
    assert!(text.contains("interpretation: unrecognized evidence (retained in JSON)"));
}

#[test]
fn license_report_readiness_long_text_is_bounded_in_both_human_views() {
    let mut value: serde_json::Value = serde_json::from_slice(REPORT).expect("fixture");
    value["components"][0]["name"] = format!("name\n\u{1b}[31m{}", "x".repeat(500)).into();
    value["components"][0]["licenses"] =
        serde_json::json!([{"license":{"name":"full license\n".repeat(200)}}]);
    value["components"] = serde_json::json!([value["components"][0].clone()]);
    for flags in [vec![], vec!["--details"]] {
        let result = replay(&value, &flags);
        assert_eq!(result.status.code(), Some(0));
        let text = stdout(&result);
        assert!(!text.contains('\u{1b}'));
        assert!(!text.contains("name\n"));
        assert!(text.contains("--json"));
        assert!(
            text.lines().all(|line| line.chars().count() < 320),
            "{text}"
        );
    }
    assert_eq!(
        replay(&value, &["--json"]).stdout,
        serde_json::to_vec(&value).expect("bytes")
    );
}

#[cfg(unix)]
#[test]
fn license_report_readiness_diagnostics_escape_gitignore_config_and_selected_paths() {
    for (file, text) in [
        (".gitignore", "[z-\u{1b}]\n"),
        (
            "githits-scan.toml",
            "version=1\n[licenses]\nallow=[\"MIT\"\u{1b}]\n",
        ),
    ] {
        let repo = repository(&[(file, text)]);
        let output = githits_scan()
            .args(["license", "report"])
            .arg(repo.path())
            .env("GITHITS_API_TOKEN", "test-token")
            .env("GITHITS_API_URL", "http://127.0.0.1:9")
            .output()
            .expect("local failure");
        assert!(!output.status.success());
        assert!(!stderr(&output).contains('\u{1b}'));
        assert!(stderr(&output).contains("\\u{1b}"));
    }
    let repo = repository(&[("bad\u{1b}.json", "{}")]);
    let output = githits_scan()
        .args(["license", "report", "--from-report"])
        .arg(repo.path().join("bad\u{1b}.json"))
        .env_remove("GITHITS_API_TOKEN")
        .output()
        .expect("invalid report");
    assert_eq!(output.status.code(), Some(2));
    assert!(!stderr(&output).contains('\u{1b}'));
    assert_eq!(
        stderr(&output)
            .matches("invalid dependency-license report")
            .count(),
        1
    );
}

#[test]
fn license_report_readiness_details_retain_choices_hidden_by_the_compact_budget() {
    let mut value: serde_json::Value = serde_json::from_slice(REPORT).expect("fixture");
    let choices = [
        "MIT",
        "Apache-2.0",
        "BSD-3-Clause",
        "ISC",
        "Zlib",
        "BSL-1.0",
        "MPL-2.0",
        "GPL-3.0-only",
        "LGPL-2.1-only",
    ];
    value["components"][0]["licenses"] =
        serde_json::json!(choices.map(|id| serde_json::json!({"expression":id})));
    value["components"] = serde_json::json!([value["components"][0].clone()]);
    let result = replay(&value, &["--details"]);
    assert_eq!(result.status.code(), Some(0));
    assert!(stdout(&result).contains("reported license: LGPL-2.1-only"));
    assert_eq!(
        replay(&value, &["--json"]).stdout,
        serde_json::to_vec(&value).expect("source")
    );
}

#[cfg(unix)]
#[test]
fn license_report_readiness_inventory_path_diagnostics_escape_controls() {
    for case in ["upload", "skipped", "drift"] {
        let file = if case == "skipped" {
            "bad\n\u{1b}/package.json"
        } else {
            "bad\n\u{1b}/Cargo.lock"
        };
        let data = if case == "skipped" {
            "{}"
        } else {
            "version=4\n"
        };
        let repo = repository(&[(file, data)]);
        if case == "drift" {
            fs::write(repo.path().join("githits-scan.toml"), "version=1\n")
                .expect("inventory config");
        }
        let mut command = githits_scan();
        command
            .args(["license", "report"])
            .arg(repo.path())
            .env("GITHITS_API_TOKEN", "test-token")
            .env("GITHITS_API_URL", "http://127.0.0.1:9");
        if case == "skipped" {
            command.arg("--lockfiles-only");
        }
        let result = command.output().expect("local inventory error");
        assert_eq!(
            result.status.code(),
            Some(if case == "upload" { 2 } else { 1 }),
            "{}",
            stderr(&result)
        );
        let text = stderr(&result);
        assert!(!text.contains('\u{1b}'));
        assert!(!text.contains("bad\n"));
        assert!(text.contains("bad\\n\\u{1b}"), "{text}");
    }
}

#[test]
fn license_report_readiness_ordinary_coordinates_and_links_stay_whole() {
    for (name, version) in [
        (
            "github.com/open-telemetry/opentelemetry-collector-contrib/receiver/prometheusreceiver",
            "v0.99.0",
        ),
        (
            "org.springframework.boot:spring-boot-starter-data-elasticsearch",
            "3.2.5",
        ),
        ("@aws-sdk/client-secrets-manager", "3.758.0"),
    ] {
        let mut value: serde_json::Value = serde_json::from_slice(REPORT).expect("fixture");
        let component = &mut value["components"][1];
        component["name"] = name.into();
        component["version"] = version.into();
        component["licenses"] = serde_json::json!([{"expression":"MIT"}]);
        let url = format!("https://example.invalid/{}", "r".repeat(140));
        component["external_references"] = serde_json::json!([{"type":"vcs", "url":url}]);
        value["components"] = serde_json::json!([component.clone()]);
        let compact = replay(&value, &[]);
        assert_eq!(compact.status.code(), Some(0));
        let text = stdout(&compact);
        assert_eq!(text.lines().count(), 2, "{text}");
        assert!(
            text.lines()
                .nth(1)
                .expect("row")
                .starts_with(&format!("{name} {version}  MIT"))
        );
        let details = replay(&value, &["--details"]);
        assert!(
            stdout(&details)
                .lines()
                .any(|line| line == format!("  repository: {url}"))
        );
    }
}

#[test]
fn license_report_readiness_supplied_purl_bases_disambiguate_equal_names() {
    let mut value: serde_json::Value = serde_json::from_slice(REPORT).expect("fixture");
    let a = value["components"][1].clone();
    let mut b = a.clone();
    b["purl"] = "pkg:cargo/same-package@1.2.3".into();
    value["components"] = serde_json::json!([a, b]);
    let result = replay(&value, &[]);
    assert_eq!(result.status.code(), Some(0));
    let text = stdout(&result);
    assert!(text.contains("package URL: pkg:cargo/same-package@1.2.3"));
    assert!(text.contains("package URL: pkg:npm/same-package@1.2.3"));
    assert_eq!(
        text.lines()
            .filter(|line| line.starts_with("same-package 1.2.3"))
            .count(),
        2
    );
}

#[test]
fn license_check_readiness_help_explains_scope_setup_and_offline_input() {
    let output = githits_scan()
        .args(["license", "check", "--help"])
        .output()
        .expect("help");
    assert_eq!(output.status.code(), Some(0));
    let text = stdout(&output)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    for contract in [
        "nested assemblies",
        "including files",
        "not their children",
        "offline without a token",
        "inventory drift only",
        "not guessed",
        "detect --save",
        "Enable [licenses]",
        "--sbom bom.cdx.json --json",
    ] {
        assert!(text.contains(contract), "missing {contract}: {text}");
    }
}

#[test]
fn license_check_readiness_variants_and_expression_continuation_keep_the_verdict() {
    let expression = format!("{}GPL-3.0-only", "MIT AND ".repeat(12));
    let doc = serde_json::json!({"bomFormat":"CycloneDX","components":[
        {"name":"same","version":"1","purl":"pkg:gem/same@1?platform=arm64","licenses":[{"expression":expression}]},
        {"name":"same","version":"1","purl":"pkg:npm/same@1?platform=x86","licenses":[{"expression":"GPL-3.0-only"}]}
    ]});
    let output = evaluate(&doc, "version=1\n[licenses]\nallow=[\"MIT\"]\n", &[]);
    assert_eq!(output.status.code(), Some(1));
    let text = stdout(&output);
    for supplied in [
        "?platform=arm64",
        "?platform=x86",
        "pkg:gem/same@1",
        "pkg:npm/same@1",
        "license evidence:",
        "GPL-3.0-only",
    ] {
        assert!(text.contains(supplied), "missing {supplied}: {text}");
    }
    assert_eq!(text.matches("use --json").count(), 1);
    assert!(text.contains(&expression));
}

#[test]
fn license_check_readiness_bounds_all_auxiliary_text_and_aligns_unresolved_paths() {
    let long = format!("controlled\n\u{1b}{}", "a".repeat(300));
    let resolutions = serde_json::to_string(&serde_json::json!([
        {"path":"a/Cargo.toml","status":"partial"},
        {"path":"longer/Cargo.toml","status":"partial"},
        {"path":long,"status":long,"diagnostics":[{"reason":long}]}
    ]))
    .expect("resolutions");
    let doc = serde_json::json!({"bomFormat":"CycloneDX","properties":[
        {"name":"githits:completeness","value":long},
        {"name":"githits:resolutions","value":resolutions}],"components":[
        {"name":"excepted","purl":"pkg:cargo/excepted@1"}
    ]});
    let policy = format!(
        "version=1\n[licenses]\nallow=[]\n[[licenses.exceptions]]\npurl=\"pkg:cargo/excepted\"\nreason={}\n",
        serde_json::to_string(&long).expect("toml-compatible string")
    );
    let output = evaluate(&doc, &policy, &[]);
    assert_eq!(output.status.code(), Some(1));
    let text = stdout(&output);
    assert!(!text.contains('\u{1b}'));
    assert!(!text.contains("controlled\n"));
    assert!(
        text.lines().all(|line| line.chars().count() < 420),
        "{text}"
    );
    let paths: Vec<_> = text
        .lines()
        .filter(|line| line.contains("Cargo.toml"))
        .collect();
    assert_eq!(paths.len(), 2);
    assert_eq!(paths[0].find("partial"), paths[1].find("partial"));
    assert_eq!(text.matches("use --json").count(), 1);
    let json: serde_json::Value =
        serde_json::from_slice(&evaluate(&doc, &policy, &["--json"]).stdout).expect("json");
    assert_eq!(json["completeness"], long);
    assert_eq!(json["exceptions_applied"][0]["reason"], long);
    assert!(
        json["unresolved_projects"]
            .as_array()
            .expect("projects")
            .iter()
            .any(|p| p["status"] == long && p["path"] == long && p["reasons"][0] == long)
    );
}

#[test]
fn license_report_readiness_folds_free_text_beside_an_identifier() {
    let mut value: serde_json::Value = serde_json::from_slice(REPORT).expect("fixture");
    value["components"][0]["licenses"] =
        serde_json::json!([{"license":{"id":"MIT","name":"The MIT\n\nLicense"}}]);
    value["components"] = serde_json::json!([value["components"][0].clone()]);
    let output = replay(&value, &[]);
    assert_eq!(output.status.code(), Some(0));
    assert!(stdout(&output).contains("MIT (The MIT License)"));
    assert_eq!(
        replay(&value, &["--json"]).stdout,
        serde_json::to_vec(&value).expect("bytes")
    );
}

#[test]
fn license_check_readiness_malformed_nested_errors_identify_the_parent_chain() {
    let doc = serde_json::json!({"bomFormat":"CycloneDX","components":[
        {"name":"valid","licenses":[{"expression":"MIT"}]},
        {"name":"parent","components":[{"name":"child","licenses":null}]}
    ]});
    let output = evaluate(&doc, "version=1\n[licenses]\nallow=[\"MIT\"]\n", &[]);
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("component 1: component 0: `licenses` is not an array"));
    assert_eq!(output.stdout, Vec::<u8>::new());
}

#[cfg(unix)]
#[test]
fn license_setup_detect_readiness_escapes_paths_without_changing_json() {
    let path = "bad\n\u{1b}/Cargo.toml";
    let repo = repository(&[(path, "[package]\nname=\"example\"\nversion=\"1.0.0\"\n")]);
    let human = githits_scan()
        .arg("detect")
        .arg(repo.path())
        .arg("--no-color")
        .output()
        .expect("detect");
    assert_eq!(human.status.code(), Some(2), "{}", stderr(&human));
    assert!(!stdout(&human).contains('\u{1b}'));
    assert!(!stdout(&human).contains("bad\n"));
    assert!(stdout(&human).contains("bad\\n\\u{1b}/Cargo.toml"));
    let json = githits_scan()
        .arg("detect")
        .arg(repo.path())
        .arg("--json")
        .output()
        .expect("detect JSON");
    let value: serde_json::Value = serde_json::from_slice(&json.stdout).expect("json");
    assert_eq!(value["manifest_only"][0]["path"], path);
}
#[test]
fn license_check_offline_prefers_pinned_declarations_and_keeps_file_scope() {
    use serde_json::json;
    let mut bom = unresolved_license_bom();
    let component = &mut bom["components"][0];
    let refs = component["externalReferences"]
        .as_array_mut()
        .expect("references");
    refs.insert(
        0,
        json!({"type":"license","url":"https://example.invalid/latest",
        "comment":json!({"basis":"repository_declaration","path":"latest.md"}).to_string()}),
    );
    refs[3]["comment"] = json!({"basis":"repository_declaration","scope":"declaration",
        "commit_sha":"a".repeat(40),"path":"README.md","declared_expression":"MIT OR ISC"})
    .to_string()
    .into();
    let text = stdout(&evaluate(&bom, UNRESOLVED_POLICY, &[]));
    assert!(text.contains("/README.md"), "{text}");
    assert!(text.contains("Declared in this file: MIT OR ISC"), "{text}");
    assert!(!text.contains("latest.md"));
    let result = evaluate(&bom, UNRESOLVED_POLICY, &["--json"]);
    let report: serde_json::Value = serde_json::from_slice(&result.stdout).expect("report");
    let v = &report["violations"][0];
    assert_eq!(v["reason"], "no_license");
    assert!(v["expression"].is_null());
    assert_eq!(
        v["unresolved_license_evidence"]["locations"][3]["declared_expression"],
        "MIT OR ISC"
    );
}

#[test]
fn license_check_offline_counts_only_license_references_against_the_limit() {
    use serde_json::json;
    let mut refs = vec![json!({"type":"website","url":"https://example.invalid"}); 64];
    refs.push(json!({"type":"license","url":"https://example.invalid/LICENSE"}));
    let bom = json!({"bomFormat":"CycloneDX","components":[{"name":"example","externalReferences":refs}]});
    assert!(
        stdout(&evaluate(&bom, UNRESOLVED_POLICY, &[])).contains("https://example.invalid/LICENSE")
    );
}

#[test]
fn license_check_offline_explains_historical_checkout_failure_without_codes() {
    use serde_json::json;
    let mut bom = unresolved_license_bom();
    let message = "A release checkout outcome was first recorded at 2026-12-13T09:43:15Z: version_not_resolved: ref_not_found. This is historical inspection information, not current repository status.";
    bom["components"][0]["properties"][0]["value"] = json!({"limitations":[
        {"code":"inspection_unavailable","source":"repository","message":message}
    ]})
    .to_string()
    .into();
    for flags in [&[][..], &["--details"][..]] {
        let text = stdout(&evaluate(&bom, UNRESOLVED_POLICY, flags));
        assert!(
            text.contains("2026-12-13T09:43:15Z")
                && text
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ")
                    .contains("requested revision was not found"),
            "{text}"
        );
        assert!(!text.contains("ref_not_found"));
    }
    assert!(stdout(&evaluate(&bom, UNRESOLVED_POLICY, &["--json"])).contains(message));
    bom["components"][0]["properties"][0]["value"] =
        json!({"explanation":message}).to_string().into();
    let summary = stdout(&evaluate(&bom, UNRESOLVED_POLICY, &[]));
    assert!(!summary.contains("ref_not_found"), "{summary}");
}

#[test]
fn license_check_offline_distinguishes_oversized_explanation_from_missing() {
    use serde_json::json;
    let bom = json!({"bomFormat":"CycloneDX","components":[{"name":"example","properties":[
        {"name":"githits:license_information","value":json!({"explanation":"x".repeat(4097)}).to_string()}
    ]}]});
    let text = stdout(&evaluate(&bom, UNRESOLVED_POLICY, &[]));
    assert!(text.contains("explanation exceeds"), "{text}");
}

#[test]
fn license_check_offline_discloses_oversized_qualified_explanation() {
    use serde_json::json;
    let mut bom = policy_evidence_bom(
        &json!({"basis":"provider_detection","terms":["MIT","Apache-2.0"],"references":[{"label":"LICENSE"}]}),
    );
    bom["components"][0]["properties"].as_array_mut().expect("properties").push(
        json!({"name":"githits:license_information","value":json!({"explanation":"x".repeat(4097)}).to_string()})
    );
    let policy = "version = 1\n[licenses]\nallow = ['MIT']";
    for flags in [&[][..], &["--details"][..]] {
        let output = evaluate(&bom, policy, flags);
        assert_eq!(output.status.code(), Some(1));
        assert!(stdout(&output).contains("explanation exceeds"));
    }
    let report: serde_json::Value =
        serde_json::from_slice(&evaluate(&bom, policy, &["--json"]).stdout).expect("report");
    let denial = &report["violations"][0]["license_policy_evidence"];
    assert_eq!(denial["explanation_too_long"], true);
    assert!(denial.get("explanation").is_none());
    assert_eq!(denial["rejected_ids"], json!(["Apache-2.0"]));
}

#[test]
fn license_check_offline_retains_first_64_detail_rows() {
    use serde_json::json;
    let limits = (0..65).map(|i|json!({"code":"inspection_unavailable","source":"repository","message":format!("Reason {i}.")})).collect::<Vec<_>>();
    let files = (0..65)
        .map(|i| json!({"path":format!("LICENSE-{i}")}))
        .collect::<Vec<_>>();
    let bom = json!({"bomFormat":"CycloneDX","components":[{"name":"example","properties":[
        {"name":"githits:license_information","value":json!({"limitations":limits}).to_string()},
        {"name":"githits:repository_source_license_evidence","value":json!({"files":files}).to_string()}
    ]}]});
    let text = stdout(&evaluate(&bom, UNRESOLVED_POLICY, &[]));
    assert!(text.contains("Reason 0."), "{text}");
    let report: serde_json::Value =
        serde_json::from_slice(&evaluate(&bom, UNRESOLVED_POLICY, &["--json"]).stdout)
            .expect("report");
    let evidence = &report["violations"][0]["unresolved_license_evidence"];
    assert_eq!(evidence["limitations"], json!(&limits[..64]));
    assert_eq!(
        evidence["locations"].as_array().expect("locations").len(),
        64
    );
    assert_eq!(evidence["locations"][63]["path"], "LICENSE-63");
}

#[test]
fn license_check_offline_reports_matching_declared_and_concluded_terms_once() {
    use serde_json::json;
    let bom = json!({"bomFormat":"CycloneDX","components":[{"name":"example","licenses":[
        {"acknowledgement":"declared","expression":"CDLA-Permissive-2.0"},
        {"acknowledgement":"concluded","expression":"CDLA-Permissive-2.0"}
    ]}]});
    let output = evaluate(&bom, UNRESOLVED_POLICY, &[]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(stdout(&output).matches("CDLA-Permissive-2.0").count(), 1);
}

#[test]
fn license_check_offline_includes_distinct_qualified_limitations_in_details() {
    use serde_json::json;
    let mut bom = policy_evidence_bom(
        &json!({"basis":"provider_detection","terms":["MIT","Apache-2.0"],"references":[{"label":"LICENSE"}]}),
    );
    let info = json!({"explanation":"The terms have different scopes.","limitations":[
        {"code":"relationship_unresolved","source":"repository","message":"The terms have different scopes."},
        {"code":"capture_incomplete","source":"publisher","message":"The publisher provided no declaration."}
    ]});
    bom["components"][0]["properties"]
        .as_array_mut()
        .expect("properties")
        .push(json!({"name":"githits:license_information","value":info.to_string()}));
    let policy = "version = 1\n[licenses]\nallow = ['MIT']";
    let summary = stdout(&evaluate(&bom, policy, &[]));
    assert!(!summary.contains("publisher provided"));
    assert!(summary.contains("Use --details"));
    let text = stdout(&evaluate(&bom, policy, &["--details"]));
    assert_eq!(text.matches("The terms have different scopes.").count(), 1);
    assert!(
        text.contains("Publisher: The publisher provided no declaration."),
        "{text}"
    );
    let result = evaluate(&bom, policy, &["--json"]);
    let report: serde_json::Value = serde_json::from_slice(&result.stdout).expect("report");
    let denial = &report["violations"][0]["license_policy_evidence"];
    assert_eq!(denial["explanation"], info["explanation"]);
    assert_eq!(denial["limitations"], json!([info["limitations"][1]]));
}

#[test]
fn license_check_offline_never_loses_the_tail_of_a_long_rejected_list() {
    use serde_json::json;
    let terms = [
        "MIT",
        "Apache-2.0",
        "BSD-2-Clause",
        "BSD-3-Clause",
        "CC-BY-NC-SA-4.0",
        "CC-BY-NC-ND-4.0",
        "GPL-2.0-only",
        "GPL-3.0-only",
        "AGPL-3.0-only",
        "AGPL-3.0-or-later",
        "LGPL-2.1-only",
        "LGPL-3.0-only",
        "LGPL-3.0-or-later",
        "EPL-1.0",
        "EPL-2.0",
        "MPL-2.0",
        "CDLA-Permissive-2.0",
        "CC-BY-SA-4.0",
        "CC-BY-ND-4.0",
        "CC-BY-4.0",
        "EUPL-1.2",
        "Zlib",
    ];
    let bom = policy_evidence_bom(
        &json!({"basis":"archive","terms":terms,"references":[{"label":"LICENSE"}]}),
    );
    let policy = "version = 1\n[licenses]\nallow = ['MIT']";
    let text = stdout(&evaluate(&bom, policy, &["--details"]));
    let (_, denied) = text
        .split_once("Rejected SPDX IDs: ")
        .expect("full rejection list");
    let ids = denied.split_once("Reported SPDX IDs:").expect("location").0;
    assert_eq!(
        ids.split_whitespace().collect::<Vec<_>>().join(" "),
        terms[1..].join(", ")
    );

    let policy = "version = 1\n[licenses]\nallow = ['GPL-3.0-only']";
    let text = stdout(&evaluate(&bom, policy, &["--details"]));
    let reported = text
        .split_once("Reported SPDX IDs: ")
        .expect("all terms")
        .1
        .split_once("Evidence location:")
        .expect("location")
        .0;
    assert_eq!(
        reported.split_whitespace().collect::<Vec<_>>().join(" "),
        terms.join(", ")
    );
}
