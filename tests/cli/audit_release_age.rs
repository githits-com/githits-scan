//! Evidence and transport for the routine audit release grace period.
use super::*;
use serde_json::{Value, json};

fn write_config(root: &Path, days: &str) {
    fs::write(
        root.join("githits-scan.toml"),
        format!(
            "version = 1\n[lockfiles]\ninclude = [\"package-lock.json\"]\n[audit]\nminimum_release_age_days = {days}\n"
        ),
    )
    .expect("audit config");
}

#[test]
fn audit_release_age_submits_default_and_override_and_omits_disabled() {
    for (configured, expected) in [(None, Some(3)), (Some("7"), Some(7)), (Some("0"), None)] {
        let r = repo();
        if let Some(value) = configured {
            write_config(r.path(), value);
        }
        let mut report = combined(clean());
        if let Some(value) = expected {
            report["minimum_release_age_days"] = value.into();
        }
        let s = raw_server(&serde_json::to_vec(&report).expect("report"));
        let output = run(r.path(), Some(&s.origin()), &["--json"]);
        assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
        let requests = s.requests();
        assert_eq!(requests.len(), 3);
        let request = crate::support::head(&requests[0]);
        if let Some(value) = expected {
            assert!(request.contains(&format!("&minimum_release_age_days={value} ")));
        } else {
            assert!(!request.contains("minimum_release_age_days"));
        }
    }
}

#[test]
fn audit_release_age_invalid_config_prevents_submission() {
    for value in ["-1", "65536", "1.5", "\"three\""] {
        let r = repo();
        write_config(r.path(), value);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listen");
        listener.set_nonblocking(true).expect("nonblocking");
        let origin = format!("http://{}", listener.local_addr().expect("address"));
        let output = run(r.path(), Some(&origin), &["--json"]);
        assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
        assert!(stderr(&output).contains("minimum_release_age_days"));
        assert_eq!(
            listener.accept().expect_err("no HTTP request").kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}

#[test]
fn audit_release_age_unconfirmed_result_writes_no_archive() {
    for confirmed in [None, Some(0), Some(2)] {
        let r = repo();
        let archive = r.path().join("audit.json");
        let mut report = combined(clean());
        if let Some(days) = confirmed {
            report["minimum_release_age_days"] = days.into();
        }
        let s = raw_server(&serde_json::to_vec(&report).expect("report"));
        let output = run(
            r.path(),
            Some(&s.origin()),
            &["--save-analysis", archive.to_str().expect("archive path")],
        );
        assert_eq!(output.status.code(), Some(3), "{}", stderr(&output));
        let error = prose(&stderr(&output));
        assert!(error.contains("did not confirm the requested release grace period"));
        assert!(error.contains("minimum_release_age_days to 0 in [audit]"));
        assert!(error.contains("request id req-audit-result"));
        assert_eq!(output.stdout, [] as [u8; 0]);
        assert!(!archive.exists());
        assert_eq!(s.requests().len(), 3);
    }
}

#[test]
fn audit_release_age_outdated_guidance_keeps_release_and_scope_in_replay() {
    let r = repo();
    let archive = r.path().join("audit.json");
    let mut report = combined(fixture());
    report["minimum_release_age_days"] = 3.into();
    let outdated = &mut report["findings"]["outdated"][0];
    outdated["paths"] = json!(["package-lock.json", "web/package-lock.json"]);
    let update = json!({
        "status":"recommended","paths":["package-lock.json"],"target_version":"1.0.4",
        "age_status":"eligible","published_at":"2026-11-20T12:00:00Z",
        "held_release":{"version":"1.1.0","published_at":"2026-11-29T12:00:00Z",
            "eligible_at":"2026-12-02T12:00:00Z"}
    });
    outdated["latest_version"] = "1.1.0".into();
    outdated["routine_update"] = update.clone();
    let s = raw_server(&serde_json::to_vec(&report).expect("report"));
    let output = run(
        r.path(),
        Some(&s.origin()),
        &[
            "--details",
            "--save-analysis",
            archive.to_str().expect("archive path"),
        ],
    );
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    let human = prose(&stdout(&output));
    assert!(human.contains("has latest release 1.1.0"));
    assert!(human.contains("Consider 1.0.4"));
    assert!(human.contains("1.1.0 is inside the release grace period until 2026-12-02T12:00:00Z"));
    assert!(human.contains("Applies in: package-lock.json"));
    assert!(!human.contains("Applies in: package-lock.json, web/package-lock.json"));
    let replay = offline(&archive, &["--json"]);
    assert_eq!(replay.status.code(), Some(1), "{}", stderr(&replay));
    let json: Value = serde_json::from_slice(&replay.stdout).expect("report JSON");
    assert_eq!(json["minimum_release_age_days"], 3);
    assert_eq!(json["outdated"][0]["latest"], "1.1.0");
    assert_eq!(json["outdated"][0]["routine_update"], update);
    assert!(prose(&stdout(&offline(&archive, &["--details"]))).contains("Consider 1.0.4"));
}

#[test]
fn audit_release_age_discloses_missing_dates_and_rejects_unscoped_advice() {
    let r = repo();
    let mut report = fixture();
    let mut update = json!({
        "status":"recommended","target_version":"1.1.0",
        "age_status":"publication_time_unavailable","paths":["package-lock.json"]
    });
    report["findings"]["outdated"][0]["paths"] = json!(["package-lock.json"]);
    report["findings"]["outdated"][0]["routine_update"] = update.clone();
    let s = server(&serde_json::to_vec(&report).expect("report"));
    let output = run(r.path(), Some(&s.origin()), &["--details"]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    let human = prose(&stdout(&output));
    assert!(human.contains("Consider 1.1.0"));
    assert!(
        human.contains(
            "The grace period could not be applied because the release date is unavailable"
        )
    );
    assert!(!human.contains("publication_time_unavailable"));

    update["paths"] = json!(["web/package-lock.json"]);
    report["findings"]["outdated"][0]["routine_update"] = update;
    let s = server(&serde_json::to_vec(&report).expect("report"));
    let output = run(r.path(), Some(&s.origin()), &["--details"]);
    assert_eq!(output.status.code(), Some(3), "{}", stderr(&output));
    assert_eq!(output.stdout, [] as [u8; 0]);
    assert!(stderr(&output).contains("invalid routine update guidance"));
}

#[test]
fn audit_release_age_held_only_names_the_release_and_when_it_qualifies() {
    let r = repo();
    let mut report = fixture();
    let outdated = &mut report["findings"]["outdated"][0];
    outdated["paths"] = json!(["package-lock.json"]);
    outdated["routine_update"] = json!({
        "status":"held","paths":["package-lock.json"],
        "held_release":{"version":"1.1.0","published_at":"2026-11-29T12:00:00Z",
            "eligible_at":"2026-12-02T12:00:00Z"}
    });
    let s = server(&serde_json::to_vec(&report).expect("report"));
    let output = run(r.path(), Some(&s.origin()), &["--details"]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    let human = prose(&stdout(&output));
    assert!(human.contains("1.1.0 is inside the release grace period until 2026-12-02T12:00:00Z"));
    assert!(human.contains("Applies in: package-lock.json"));
    assert!(!human.contains("Consider 1.1.0"));
}

#[test]
fn audit_release_age_routine_hold_does_not_hide_security_fix_for_different_file() {
    let r = repo();
    let mut report = fixture();
    report["remediation"] =
        serde_json::from_slice(include_bytes!("../fixtures/audit/remediation.json"))
            .expect("security guidance");
    let outdated = &mut report["findings"]["outdated"][0];
    outdated["paths"] = json!(["package-lock.json", "web/package-lock.json"]);
    outdated["latest_version"] = "1.1.1".into();
    outdated["change_type"] = "minor".into();
    outdated["routine_update"] = json!({
        "status":"held","paths":["web/package-lock.json"],
        "held_release":{"version":"1.1.1","published_at":"2026-11-29T12:00:00Z",
            "eligible_at":"2026-12-02T12:00:00Z"}
    });
    let s = server(&serde_json::to_vec(&report).expect("report"));
    let output = run(r.path(), Some(&s.origin()), &["--details"]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    let human = prose(&stdout(&output));
    assert!(human.contains("Upgrade npm:demo 1.0.0 -> 1.1.1"), "{human}");
    assert!(human.contains(
        "1.1.1 is inside the release grace period until 2026-12-02T12:00:00Z. Applies in: web/package-lock.json"
    ));
}

#[test]
fn audit_release_age_preserves_unfamiliar_statuses_without_recommending_a_target() {
    for update in [
        json!({"status":"future_status","paths":["package-lock.json"],
            "workspace_requirements":{"reason":"future explanation"}}),
        json!({"status":"recommended","age_status":"future_age","target_version":"1.0.4",
            "paths":["package-lock.json"],"clock_evidence":["future date source"]}),
    ] {
        let r = repo();
        let archive = r.path().join("audit.json");
        let mut report = fixture();
        report["findings"]["outdated"][0]["routine_update"] = update.clone();
        let bytes = serde_json::to_vec(&report).expect("report");
        let s = server(&bytes);
        let output = run(
            r.path(),
            Some(&s.origin()),
            &[
                "--details",
                "--save-analysis",
                archive.to_str().expect("archive path"),
            ],
        );
        assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
        let human = prose(&stdout(&output));
        assert!(
            human.contains(
                "This Scan version could not interpret the service's routine update advice"
            )
        );
        assert!(!human.contains("Consider 1.0.4"));
        assert!(!human.contains("future_"));
        let output = offline(&archive, &["--json"]);
        let json: Value = serde_json::from_slice(&output.stdout).expect("report JSON");
        assert_eq!(json["outdated"][0]["routine_update"], update);
    }
}

#[test]
fn audit_release_age_rejects_malformed_known_advice() {
    let r = repo();
    for update in [
        json!({"status":"held","paths":["package-lock.json"]}),
        json!({"status":"recommended","age_status":"eligible","target_version":"1.0.4",
            "paths":["package-lock.json"]}),
    ] {
        let mut report = fixture();
        report["findings"]["outdated"][0]["routine_update"] = update;
        let s = server(&serde_json::to_vec(&report).expect("report"));
        let output = run(r.path(), Some(&s.origin()), &["--details"]);
        assert_eq!(output.status.code(), Some(3), "{}", stderr(&output));
        assert_eq!(output.stdout, [] as [u8; 0]);
    }
}
