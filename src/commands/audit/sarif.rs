//! SARIF projection of assessed findings. Only repository evidence can anchor an alert.
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write};

use serde_json::{Value, json};

use super::view::{BundledMatch, Finding, View};
use crate::api::upload::check_path;
use crate::commands::safe;

mod messages;
use messages::{message, notice};

/// Stream the advisory × file expansion, retaining only rule metadata and identities.
pub(super) fn write(view: &View, out: &mut dyn Write) -> io::Result<()> {
    out.write_all(br#"{"$schema":"https://json.schemastore.org/sarif-2.1.0.json","version":"2.1.0","runs":[{"results":["#)?;
    let mut run = Run {
        out,
        rules: Vec::new(),
        indices: BTreeMap::new(),
        seen: BTreeSet::new(),
        notes: messages::coverage(view)?,
    };
    let guidance = messages::guidance(view, &mut run.notes);
    for (index, finding) in view.vulnerabilities.iter().enumerate() {
        package(
            &mut run,
            view,
            finding,
            guidance.get(&index).map_or(&[], Vec::as_slice),
        )?;
    }
    if let Some(bundle) = &view.bundled {
        for group in &bundle.groups {
            bundled(&mut run, group)?;
        }
    }
    run.finish(view)
}

struct Run<'a> {
    out: &'a mut dyn Write,
    rules: Vec<Value>,
    indices: BTreeMap<String, usize>,
    seen: BTreeSet<u64>,
    notes: Vec<Value>,
}

struct Alert<'a> {
    id: &'a str,
    package: &'a str,
    archive: &'a [&'a str],
    score: Option<f64>,
    level: &'static str,
}

fn package(
    run: &mut Run<'_>,
    view: &View,
    f: &Finding,
    guidance: &[std::rc::Rc<messages::Candidate<'_>>],
) -> io::Result<()> {
    let id = f.advisory.as_deref().unwrap_or_default();
    let text = messages::package(f, id);
    if let Some(ignore) = &f.ignore {
        run.notes.push(notice(
            "note",
            &format!("Ignored {text} Reason: {}", safe(&ignore.reason)),
        ));
        return Ok(());
    }
    let score = f.severity_score.filter(|s| *s > 0.0 && *s <= 10.0);
    let alert = Alert {
        id,
        package: &f.package,
        archive: &[],
        score,
        level: if f.malicious || score.is_some_and(|s| s >= 7.0) {
            "error"
        } else {
            "warning"
        },
    };
    if f.files.is_empty() || id.trim().is_empty() {
        run.notes.push(notice(
            "warning",
            &format!("Missing file or advisory identifier. {text}"),
        ));
        return Ok(());
    }
    for file in &f.files {
        let tentative = !f.malicious && view.failed_composer_selection(file);
        run.result(
            &alert,
            file,
            &messages::for_file(&text, file, guidance, tentative),
        )?;
    }
    Ok(())
}

fn bundled(run: &mut Run<'_>, group: &BundledMatch) -> io::Result<()> {
    let g = &group.facts;
    let package = g.coordinate.to_string();
    let files: BTreeSet<_> = g.inputs.iter().flatten().map(|i| &i.path).collect();
    let archive = [
        g.platform.as_str(),
        &g.artifact_path,
        &g.artifact_digest,
        &g.component,
        &g.component_version,
    ];
    for id in &g.advisory_ids {
        let text = messages::bundled(group, id);
        if let Some(ignore) = group.ignored_advisories.iter().find(|i| i.id == *id) {
            run.notes.push(notice(
                "note",
                &format!("Ignored {text} Reason: {}", safe(&ignore.reason)),
            ));
            continue;
        }
        if group.attribution_unverified || files.is_empty() {
            run.notes.push(notice(
                "warning",
                &format!("No verified repository location. {text}"),
            ));
            continue;
        }
        let alert = Alert {
            id,
            package: &package,
            archive: &archive,
            score: None,
            level: "warning",
        };
        for file in &files {
            run.result(&alert, file, &text)?;
        }
    }
    Ok(())
}

fn valid_path(file: &str) -> bool {
    check_path(file).is_ok()
        && !matches!(file.as_bytes(), [b'a'..=b'z' | b'A'..=b'Z', b':', b'/', ..])
}

impl Run<'_> {
    fn result(&mut self, alert: &Alert<'_>, file: &str, text: &str) -> io::Result<()> {
        if !valid_path(file) {
            self.notes.push(notice(
                "warning",
                &format!("Invalid repository-relative location. {text}"),
            ));
            return Ok(());
        }
        let hash = fingerprint(alert, file);
        if !self.seen.insert(hash) {
            return Ok(());
        }
        let rule_id = if alert.archive.is_empty() {
            format!(
                "package/{}/{}",
                encode(alert.id, false),
                encode(alert.package, false)
            )
        } else {
            format!("bundled/{}", encode(alert.id, false))
        };
        let index = *self.indices.entry(rule_id.clone()).or_insert_with(|| {
            self.rules.push(rule(&rule_id, alert));
            self.rules.len() - 1
        });
        if self.seen.len() > 1 {
            self.out.write_all(b",")?;
        }
        let result = json!({
            "ruleId":rule_id,"ruleIndex":index,"level":alert.level,
            "message":message(text),
            "locations":[{"physicalLocation":{
                "artifactLocation":{"uri":encode(file,true)},
                "region":{"startLine":1,"startColumn":1,"endLine":1,"endColumn":1}
            }}],
            "partialFingerprints":{"primaryLocationLineHash":format!("{hash:016x}:1")},
            "properties":{"package":alert.package,"advisory":alert.id}
        });
        serde_json::to_writer(&mut *self.out, &result).map_err(io::Error::other)
    }

    fn finish(self, view: &View) -> io::Result<()> {
        self.out.write_all(br#"],"tool":"#)?;
        let tool = json!({"driver":{
            "name":"githits-scan","version":env!("CARGO_PKG_VERSION"),"rules":self.rules
        }});
        serde_json::to_writer(&mut *self.out, &tool).map_err(io::Error::other)?;
        self.out.write_all(br#","invocations":"#)?;
        let invocations =
            json!([{"executionSuccessful":true,"toolExecutionNotifications":self.notes}]);
        serde_json::to_writer(&mut *self.out, &invocations).map_err(io::Error::other)?;
        self.out.write_all(br#","properties":"#)?;
        let properties = json!({"incomplete":view.incomplete,"actionableIncomplete":view.actionable_incomplete,"summary":view.summary});
        serde_json::to_writer(&mut *self.out, &properties).map_err(io::Error::other)?;
        self.out.write_all(b"}]}\n")
    }
}

fn rule(rule_id: &str, alert: &Alert<'_>) -> Value {
    let id = alert.id;
    let (title, description, help) = if alert.archive.is_empty() {
        (
            "Dependency advisory",
            "A dependency in the indicated file matches a security advisory.",
            "Check the affected versions and any proposed changes against your project requirements. The location marks the beginning of the file.",
        )
    } else {
        (
            "Conditional bundled component advisory",
            "A component shipped inside a selected package archive matches a security advisory.",
            "Compare the installed archive’s platform and digest with the reported archive. The location marks the beginning of the input file.",
        )
    };
    let mut rule = json!({
        "id":rule_id,"shortDescription":message(&format!("{title} {}",safe(id))),
        "fullDescription":{"text":description},"help":{"text":help},
        "properties":{"tags":["security"]}
    });
    if let Some(score) = alert.score {
        rule["properties"]["security-severity"] = score.to_string().into();
    }
    if id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        let base = if id.starts_with("GHSA-") {
            "https://github.com/advisories/"
        } else if id.starts_with("CVE-") {
            "https://nvd.nist.gov/vuln/detail/"
        } else {
            "https://osv.dev/vulnerability/"
        };
        rule["helpUri"] = format!("{base}{id}").into();
    }
    rule
}

// FNV-1a over length-prefixed UTF-8 fields. A reproducible comparison key,
// independent of Rust's hasher, input order, prose, scores and fix suggestions.
fn fingerprint(alert: &Alert<'_>, file: &str) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    for field in [alert.id, alert.package, file]
        .into_iter()
        .chain(alert.archive.iter().copied())
    {
        for byte in (field.len() as u64)
            .to_le_bytes()
            .into_iter()
            .chain(field.bytes())
        {
            hash = (hash ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
    hash
}

fn encode(value: &str, path: bool) -> String {
    use std::fmt::Write as _;
    let mut encoded = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || b"-_.~".contains(&byte) || (path && byte == b'/') {
            encoded.push(char::from(byte));
        } else {
            let _ = write!(encoded, "%{byte:02X}");
        }
    }
    encoded
}
