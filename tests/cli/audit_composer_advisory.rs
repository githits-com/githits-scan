//! Composer selection controls projected from a retained producer v2 result.

use super::*;
use crate::support::audit::facet;
use serde_json::{Value, json};

fn controls() -> Value {
    serde_json::from_str(include_str!("../fixtures/audit/composer-advisory.json"))
        .expect("pinned Composer controls")
}

fn inputs(control: &Value) -> tempfile::TempDir {
    let manifest = |name: &str| control["manifests"][name].to_string();
    let lock = json!({"packages": control["locked_packages"], "packages-dev": []}).to_string();
    repository(&[
        ("default/composer.json", &manifest("default")),
        ("disabled/composer.json", &manifest("disabled")),
        ("locked/composer.json", &manifest("locked")),
        ("locked/composer.lock", &lock),
    ])
}

fn producer(control: &Value) -> Value {
    // Keep the producer-observed selection and lock occurrences. The v3
    // fixture supplies native lifecycle bookkeeping and omits remediation.
    let mut report = clean();
    report["summary"]["dependencies"] = 8.into();
    report["summary"]["incomplete_sources"] = 1.into();
    report["summary"]["incomplete_checks"] = 2.into();
    report["summary"]["duplicates"] = 1.into();
    report["summary"]["vulnerabilities"] = 26.into();
    for (check, checked, unverified) in [("outdated", 8, 0), ("vulnerabilities", 6, 2)] {
        report["coverage"][check]["candidates_count"] = 8.into();
        report["coverage"][check]["checked_count"] = checked.into();
        report["coverage"][check]["unknown_count"] = unverified.into();
    }
    for name in [
        "deprecation",
        "withdrawal",
        "registry_archival",
        "repository_archival",
    ] {
        report["lifecycle"]["coverage"][name] = facet(8, 8, 0, 0, 0, "packagist");
    }
    report["findings"]["duplicates"] = json!([control["twig_origins"]]);
    report["findings"]["vulnerabilities"] = json!(twig_findings(control));
    report["unknowns"]["sources"] = control["default_source_gaps"].clone();
    report["unknowns"]["resolution"] = control["default_resolution"].clone();
    let resolution = report["unknowns"]["resolution"]
        .as_array_mut()
        .expect("resolution rows");
    resolution.extend(resolution.clone());
    report
}

fn twig_findings(control: &Value) -> Vec<Value> {
    let advisories = control["twig_advisories"].as_array().expect("advisories");
    [
        ("default/composer.json", "2.16.1"),
        ("locked/composer.lock", "v2.16.1"),
    ]
    .into_iter()
    .flat_map(|(path, version)| {
        advisories.iter().map(move |advisory| {
            json!({
                "coordinate": {"registry": "packagist", "name": "twig/twig", "version": version},
                "paths": [path], "advisory_id": advisory, "aliases": [],
                "summary": null, "severity_score": null, "severity_type": null, "malicious": false,
                "fixed_in_versions": [], "verified_remedies": []
            })
        })
    })
    .collect()
}

fn twig_remediation() -> Value {
    let proposals: Vec<_> = [
        ("2.16.1", "default/composer.json", "default/composer.json", 0..13),
        ("v2.16.1", "locked/composer.lock", "locked/composer.json", 13..26),
    ]
    .into_iter()
    .map(|(from, source, manifest, refs)| {
        let refs: Vec<_> = refs.collect();
        json!({
            "outcome": "proposed", "subject": {"registry": "packagist", "name": "twig/twig", "version": from},
            "checks": {
                "release_availability": "observed", "availability_source": "catalog",
                "withdrawal": "unknown", "advisories": "non_affecting", "requirements": "blocked",
                "preference_differences": 0, "native_resolution": "not_checked", "parent_search": "not_assessed",
                "catalog_freshness": "unknown", "prerelease_target": false, "deprecated_target": false
            },
            "changes": [{
                "name": "twig/twig", "registry": "packagist", "strategy": "upgrade",
                "paths": [source], "from_version": from, "target_version": "3.27.0",
                "added_dependencies": [{
                    "name": "symfony/deprecation-contracts", "scope": "runtime", "registry": "packagist",
                    "selected_version": "3.8.1", "selection_basis": "registry_resolution",
                    "coordinates": [{"name": "symfony/deprecation-contracts", "version": "3.8.1",
                        "registry": "packagist", "advisory_ids": [], "advisory_status": "non_affecting"}],
                    "authored_name": "symfony/deprecation-contracts", "requested_requirement": "^2.5|^3",
                    "requirement_status": "recorded", "issues": []
                }]
            }],
            "causes": [{
                "kind": "blocker", "operation": "request", "reason": "project_request_change", "next_action": "review_requirement",
                "witness": {
                    "path": manifest, "owner": {"name": "fixture/root", "version": null},
                    "owner_role": "project", "kind": "runtime", "dependency_name": "twig/twig",
                    "requested_requirement": "2.16.1", "requirement_status": "recorded", "basis": "manifest", "context": {},
                    "declaration_ref": null, "occurrence_refs": []
                }
            }],
            "finding_refs": refs, "occurrence_refs": [], "addressed_finding_refs": refs,
            "remaining_finding_refs": [], "request_checks": [], "limitations": ["withdrawal_not_observed"],
            "detail_status": "retained"
        })
    })
    .collect();
    json!({
        "status": "completed", "recommendations": proposals,
        "trace": {"status": "retained", "occurrences": [], "relations": []},
        "limits": {"reasons": [], "omitted_recommendations": 0, "omitted_occurrences": 0, "omitted_relations": 0}
    })
}

fn audit(root: &Path, report: &Value, flags: &[&str]) -> Output {
    let mock = server(&serde_json::to_vec(report).expect("report"));
    let output = run(root, Some(&mock.origin()), flags);
    assert_eq!(mock.requests().len(), 3);
    output
}

#[test]
fn audit_composer_advisory_explains_the_pin_once_and_keeps_locked_findings() {
    let control = controls();
    let report = producer(&control);
    let root = inputs(&control);
    let file = root.path().join("analysis.json");
    let saved = audit(
        root.path(),
        &report,
        &["--save-analysis", file.to_str().expect("path"), "-q"],
    );
    assert_eq!(saved.status.code(), Some(1), "{}", stderr(&saved));
    assert_human(&stdout(&saved), &file, &control);
    let json = offline(&file, &["--json"]);
    assert_eq!(json.status.code(), Some(1), "{}", stderr(&json));
    let compact: Value = serde_json::from_slice(&json.stdout).expect("compact audit");
    assert_compact(&compact, &control);
}

fn assert_human(text: &str, file: &Path, control: &Value) {
    for phrase in [
        "Composer advisory selection",
        "Composer's default policy blocked the pinned twig/twig 2.16.1 (20 Packagist advisories).",
        "The remaining releases cannot satisfy all constraints. Before changing the pin, check whether your project can use a version these Packagist advisories don't flag.",
        "Composer policies for malware, abandoned packages, release cooldown, custom lists were not checked.",
    ] {
        assert_eq!(text.matches(phrase).count(), 1, "{phrase}: {text}");
    }
    assert!(text.contains("  default/composer.json\n"));
    assert!(text.contains("26 vulnerabilities"));
    assert!(text.contains("[default/composer.json] — 13 findings for a candidate retained after Composer selection failed."));
    for hidden in [
        "composer_advisory_",
        "untargeted_requirement",
        "recorded link",
        "PKSA-",
        "disable",
    ] {
        assert!(!text.contains(hidden), "{hidden}: {text}");
    }
    let details = stdout(&offline(file, &["--details"]));
    for advisory in control["twig_advisories"].as_array().expect("ids") {
        let id = advisory.as_str().expect("id");
        assert_eq!(text.matches(id).count(), 1, "{id}: {text}");
        assert_eq!(details.matches(id).count(), 2, "{id}: {details}");
    }
    assert!(text.contains("locked/composer.lock"));
    assert!(!details.contains("composer_advisory_"));
}

fn assert_compact(compact: &Value, control: &Value) {
    assert_eq!(compact["schema_version"], 2);
    assert_eq!(compact["summary"]["dependencies"], 8);
    assert_eq!(compact["summary"]["vulnerabilities"], 26);
    let selection = &compact["composer_advisory_selection"];
    assert_eq!(selection.as_object().expect("selection by path").len(), 1);
    let selection = &selection["default/composer.json"];
    let candidates = selection["blocked_candidates"]
        .as_array()
        .expect("candidates");
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0]["package"], "twig/twig");
    assert_eq!(candidates[0]["version"], "2.16.1");
    assert_eq!(candidates[0]["advisory_count"], 20);
    assert_eq!(candidates[0]["exact_requirement"], "2.16.1");
    assert_eq!(
        candidates[0]["advisories"]
            .as_array()
            .expect("bounded examples")
            .len(),
        5
    );
    assert_eq!(selection["filtered_pool_unsatisfied"]["removed_count"], 1);
    assert_eq!(
        selection["limitations"].as_array().expect("limits").len(),
        1
    );
    let findings = compact["vulnerabilities"].as_array().expect("findings");
    assert_eq!(findings.len(), 26);
    for observed in twig_findings(control) {
        let version = observed["coordinate"]["version"].as_str().expect("version");
        assert!(findings.iter().any(|finding| {
            finding["advisory"] == observed["advisory_id"]
                && finding["package"] == format!("packagist:twig/twig@{version}")
                && finding["files"] == observed["paths"]
        }));
    }
    let issues = compact["issues"].as_array().expect("issues");
    assert!(issues.iter().all(|issue| issue["check"] != "report"));
    assert_eq!(
        issues
            .iter()
            .filter(|issue| {
                issue["actionable"] == true
                    && issue["reason"] == "composer_advisory_blocked_candidate"
                    && issue["files"] == json!(["default/composer.json"])
            })
            .count(),
        1
    );
}

#[test]
fn audit_composer_advisory_uses_the_proposed_bump_and_qualifies_project_resolution() {
    let control = controls();
    let root = inputs(&control);
    let mut report = producer(&control);
    report["remediation"] = twig_remediation();
    let file = root.path().join("analysis.json");
    let saved = audit(
        root.path(),
        &report,
        &["--save-analysis", file.to_str().expect("path"), "-q"],
    );
    assert_eq!(saved.status.code(), Some(1), "{}", stderr(&saved));
    let text = stdout(&saved);
    let (selection, recommendations) = text
        .split_once("Needs a decision")
        .expect("recommendations");
    assert!(selection.contains("The remaining releases cannot satisfy all constraints."));
    assert!(
        !selection.contains("Before changing the pin"),
        "{selection}"
    );
    for (from, manifest) in [
        ("2.16.1", "default/composer.json"),
        ("v2.16.1", "locked/composer.json"),
    ] {
        assert!(
            recommendations.contains(&format!("Candidate: packagist:twig/twig {from} -> 3.27.0"))
        );
        let prose = prose(recommendations);
        assert!(prose.contains(&format!("This project requirement needs an edit. fixture/root requires twig/twig 2.16.1 [{manifest}].")), "{prose}");
    }
    let check = "This report contains no project verification for these changes.";
    assert_eq!(recommendations.matches(check).count(), 2, "{text}");
    assert!(recommendations.contains("13 findings on a candidate retained after Composer selection failed [default/composer.json]."));
    assert!(recommendations.contains("Advisories [locked/composer.lock]"));
    let details = stdout(&offline(&file, &["--details"]));
    assert_eq!(details.matches(check).count(), 2, "{details}");
    for text in [&text, &details] {
        assert!(!text.contains("Verify in Composer"), "{text}");
    }
    for advisory in control["twig_advisories"].as_array().expect("ids") {
        let id = advisory.as_str().expect("id");
        assert_eq!(text.matches(id).count(), 1, "{id}: {text}");
        assert!(details.matches(id).count() >= 2, "{id}: {details}");
    }
    let output = offline(&file, &["--json"]);
    let compact: Value = serde_json::from_slice(&output.stdout).expect("compact audit");
    assert_compact(&compact, &control);
    assert_eq!(
        compact["remediation"]["recommendations"][0]["checks"]["native_resolution"],
        "not_checked"
    );
}

#[test]
fn audit_composer_advisory_keeps_advisory_guidance_when_the_proposal_conflicts() {
    let control = controls();
    let root = inputs(&control);
    let mut report = producer(&control);
    report["remediation"] = twig_remediation();
    let mut verification =
        super::audit_project_verification::cases()["rejection"]["project_verification"].clone();
    verification["scopes"][0]["edits"][0]["proposed"] = "3.27.0".into();
    report["remediation"]["recommendations"][0]["project_verification"] = verification;
    let shown = audit(root.path(), &report, &["-q"]);
    assert_eq!(shown.status.code(), Some(1), "{}", stderr(&shown));
    let text = prose(&stdout(&shown));
    assert!(text.contains("Before changing the pin"), "{text}");
    assert!(
        text.contains("Project verification found a conflict for these changes."),
        "{text}"
    );
    assert!(
        text.contains("13 findings on a candidate retained after Composer selection failed"),
        "{text}"
    );
}

#[test]
fn audit_composer_advisory_does_not_substitute_a_proposal_for_a_different_manifest() {
    let control = controls();
    let root = inputs(&control);
    let mut report = producer(&control);
    let remediation = twig_remediation();
    report["remediation"] = remediation.clone();
    report["remediation"]["recommendations"] = json!([remediation["recommendations"][1]]);
    let mut different_occurrence = remediation["recommendations"][0].clone();
    different_occurrence["changes"][0]["paths"] = json!(["locked/composer.lock"]);
    for proposals in [
        json!([remediation["recommendations"][1]]),
        json!([different_occurrence]),
    ] {
        report["remediation"]["recommendations"] = proposals;
        let output = audit(root.path(), &report, &["--quiet"]);
        assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
        assert!(stdout(&output).contains("Before changing the pin, check whether your project"));
    }
}

#[test]
fn audit_composer_advisory_keeps_guidance_for_another_pin_without_a_proposal() {
    let control = controls();
    let root = inputs(&control);
    let mut report = producer(&control);
    report["remediation"] = twig_remediation();
    report["unknowns"]["resolution"]
        .as_array_mut()
        .expect("resolution rows")
        .push(json!({
            "reason": "composer_advisory_blocked_candidate", "path": "default/composer.json",
            "name": "vendor/other", "requested_requirement": "1.0.0",
            "declaration_contexts": [{
                "kind": "composer_advisory_block", "version": "1.0.0", "advisory_count": 1
            }]
        }));
    let output = audit(root.path(), &report, &["--quiet"]);
    let text = stdout(&output);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert!(text.contains("blocked the pinned vendor/other 1.0.0"));
    assert!(text.contains("Before changing the pin, check whether your project"));
    assert!(text.contains("Candidate: packagist:twig/twig 2.16.1 -> 3.27.0"));
}

#[test]
fn audit_composer_advisory_distinguishes_unavailable_evidence_from_a_block() {
    let root = inputs(&controls());
    for (code, context, reason, check) in [
        (
            "source",
            json!({"outcome":"strict","source_reason":"http_503"}),
            "Dependency selection stopped. Packagist returned HTTP 503.",
            "whether Packagist's advisory service is reachable",
        ),
        (
            "source",
            json!({"outcome":"continued","source_reason":"timeout"}),
            "Selection continued with incomplete advisory coverage. The Packagist request timed out.",
            "whether Packagist's advisory service is reachable",
        ),
        (
            "policy",
            json!({"source_reason":"producer_absent"}),
            "received no policy settings from the manifest parser",
            "manifest's advisory settings with Composer",
        ),
        (
            "data",
            json!({"source_reason":"unsupported_range"}),
            "An affected version range could not be evaluated.",
            "affected version ranges in Packagist",
        ),
        (
            "alias_target",
            json!({"version":"2.x-dev"}),
            "The release behind the Composer alias could not be verified.",
            "which release the alias refers to",
        ),
        (
            "admission",
            json!({"source_reason":"local_rate_limit"}),
            "The advisory check reached the service's rate limit.",
            "directly against Packagist advisories",
        ),
    ] {
        let mut report = clean();
        let mut context = context;
        context["kind"] = "composer_advisory_policy".into();
        let code = format!("composer_advisory_{code}_unavailable");
        report["unknowns"]["resolution"] = json!([{
            "path": "default/composer.json", "name": "twig/twig", "reason": code,
            "declaration_contexts": [context, {"kind":"future", "version": 1}, {}]
        }]);
        let output = audit(root.path(), &report, &["--quiet", "--no-color"]);
        assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
        let text = stdout(&output);
        assert!(
            text.contains(reason) && text.contains(check),
            "{code}: {text}"
        );
        for absent in [
            "blocked twig/twig",
            "Before changing the pin",
            "composer_advisory_",
        ] {
            assert!(!text.contains(absent), "{absent}: {text}");
        }
        let output = audit(root.path(), &report, &["--json"]);
        let compact: Value = serde_json::from_slice(&output.stdout).expect("compact audit");
        assert_eq!(compact["issues"][0]["reason"], code);
        assert_eq!(compact["issues"][0]["actionable"], true);
        assert_eq!(
            compact["issues"][0]["files"],
            json!(["default/composer.json"])
        );
    }
}

#[test]
fn audit_composer_advisory_identifies_the_replaced_package_to_check() {
    let mut report = clean();
    report["unknowns"]["resolution"] = json!([{
        "path": "composer.json", "name": "vendor/replacement", "reason": "composer_advisory_blocked_candidate",
        "declaration_contexts": [{
            "kind": "composer_advisory_block", "version": "1.0.0", "advisory_count": 1,
            "advisories": [{"advisory_id": "PKSA-example", "affected_package": "vendor/original"}]
        }]
    }]);
    let root = repository(&[(
        "composer.json",
        r#"{"require":{"vendor/original":"1.0.0"}}"#,
    )]);
    let output = audit(root.path(), &report, &["--quiet"]);
    let text = stdout(&output);
    assert!(text.contains("blocked vendor/replacement 1.0.0 (1 Packagist advisory)."));
    assert!(text.contains("Check the candidate's replacement declarations and Packagist affected ranges for vendor/original."));
    assert!(!text.contains("Before changing the pin"));
    assert!(!text.contains("PKSA-example"));
}

#[test]
fn audit_composer_advisory_keeps_legacy_report_version_boundary() {
    let control = controls();
    let mut report = producer(&control);
    report["schema_version"] = 2.into();
    let output = audit(inputs(&control).path(), &report, &["--json"]);
    assert_eq!(output.status.code(), Some(3));
    assert_eq!(output.stdout, [] as [u8; 0]);
    assert!(stderr(&output).contains("returned report schema version 2"));
    assert!(stderr(&output).contains("this Scan requires version 5"));
}

#[test]
fn audit_composer_advisory_does_not_borrow_a_pin_from_another_manifest() {
    let control = controls();
    let mut report = producer(&control);
    report["findings"]["duplicates"][0]["versions"][0]["origins"][0]["path"] =
        "disabled/composer.json".into();
    let root = inputs(&control);
    let output = audit(root.path(), &report, &["--quiet"]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("blocked twig/twig 2.16.1 (20 Packagist advisories)."));
    assert!(text.contains("The remaining releases cannot satisfy all constraints."));
    assert!(text.contains("Check Packagist's affected ranges before changing constraints."));
    assert!(!text.contains("pinned twig/twig"));
    assert!(!text.contains("Before changing the pin"));

    let output = audit(root.path(), &report, &["--json"]);
    let compact: Value = serde_json::from_slice(&output.stdout).expect("compact audit");
    let candidate =
        &compact["composer_advisory_selection"]["default/composer.json"]["blocked_candidates"][0];
    assert_eq!(candidate["package"], "twig/twig");
    assert!(candidate.get("exact_requirement").is_none());
}
