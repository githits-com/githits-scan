//! SARIF projection of assessed findings. Only repository evidence can anchor an alert.
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write};

use serde_json::{Value, json};

use super::view::{BundledMatch, View};
use crate::api::upload::check_path;
use crate::commands::safe;

mod components;
mod messages;
use messages::{message, notice};

/// Group borrowed findings and stream results without buffering the expanded report.
pub(super) fn write(view: &View, out: &mut dyn Write) -> io::Result<()> {
    out.write_all(br#"{"$schema":"https://json.schemastore.org/sarif-2.1.0.json","version":"2.1.0","runs":[{"results":["#)?;
    let mut run = Run {
        out,
        rules: Vec::new(),
        indices: BTreeMap::new(),
        seen: BTreeSet::new(),
        notes: messages::coverage(view)?,
    };
    packages(&mut run, view)?;
    let manifest = components::manifest(view);
    if let Some(data) = &view.components {
        components::write(&mut run, data, manifest)?;
    }
    if let Some(bundle) = &view.bundled {
        for group in &bundle.groups {
            bundled(&mut run, group, view, manifest)?;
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

enum Source<'a> {
    Package,
    Bundled(&'a [&'a str]),
    Component { usage: &'a str, scope: &'a str },
}

struct Alert<'a> {
    id: &'a str,
    package: &'a str,
    source: Source<'a>,
    score: Option<f64>,
    level: &'static str,
}

// Each GitHub rule has one severity. Keep the highest reported score for
// this package and advisory, while each file keeps its own affected versions.
#[derive(Default)]
struct PackageRule<'a> {
    score: Option<f64>,
    files: BTreeMap<&'a str, Vec<usize>>,
}

fn packages(run: &mut Run<'_>, view: &View) -> io::Result<()> {
    let guidance = messages::guidance(view, &mut run.notes);
    for ((id, package), group) in package_rules(view, &mut run.notes) {
        for (file, indices) in group.files {
            let (level, text) = messages::package_alert(view, id, file, &indices, &guidance);
            let alert = Alert {
                id,
                package,
                source: Source::Package,
                score: group.score,
                level,
            };
            run.result(&alert, file, &text)?;
        }
    }
    Ok(())
}

fn package_rules<'a>(
    view: &'a View,
    notes: &mut Vec<Value>,
) -> BTreeMap<(&'a str, &'a str), PackageRule<'a>> {
    let mut groups = BTreeMap::<_, PackageRule<'_>>::new();
    for (index, f) in view.vulnerabilities.iter().enumerate() {
        let id = f.advisory.as_deref().unwrap_or_default();
        if let Some(ignore) = &f.ignore {
            notes.push(notice(
                "note",
                &format!(
                    "Ignored {} Reason: {}",
                    messages::package(f, id),
                    safe(&ignore.reason)
                ),
            ));
            continue;
        }
        if f.files.is_empty() || id.trim().is_empty() {
            notes.push(notice(
                "warning",
                &format!(
                    "Missing file or advisory identifier. {}",
                    messages::package(f, id)
                ),
            ));
            continue;
        }
        let invalid: Vec<_> = f
            .files
            .iter()
            .filter(|file| !valid_path(file))
            .map(|file| location_label(file))
            .collect();
        if !invalid.is_empty() {
            notes.push(notice(
                "warning",
                &format!(
                    "Invalid repository-relative location ({}). {}",
                    invalid.join(", "),
                    messages::package(f, id)
                ),
            ));
        }
        for file in f.files.iter().filter(|file| valid_path(file)) {
            let rule = groups.entry((id, f.package_name.as_str())).or_default();
            rule.score = rule
                .score
                .into_iter()
                .chain(score(f))
                .max_by(f64::total_cmp);
            rule.files.entry(file).or_default().push(index);
        }
    }
    groups
}

fn score(f: &super::view::Finding) -> Option<f64> {
    f.severity_score.filter(|s| *s > 0.0 && *s <= 10.0)
}

fn bundled(
    run: &mut Run<'_>,
    group: &BundledMatch,
    view: &View,
    manifest: Option<&str>,
) -> io::Result<()> {
    let g = &group.facts;
    let package = g.coordinate.to_string();
    let mut files: BTreeSet<_> = g.inputs.iter().flatten().map(|i| i.path.as_str()).collect();
    if let Some(path) = manifest
        && components::bound(group, view)
    {
        files.insert(path);
    }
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
            source: Source::Bundled(&archive),
            score: None,
            level: "warning",
        };
        for file in &files {
            run.result(&alert, file, &text)?;
        }
    }
    Ok(())
}

fn location_label(file: &str) -> String {
    if file.is_empty() {
        "empty path".into()
    } else {
        safe(file)
    }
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
                &format!(
                    "Invalid repository-relative location ({}). {text}",
                    location_label(file)
                ),
            ));
            return Ok(());
        }
        let id = encode(alert.id, false);
        let rule_id = match alert.source {
            Source::Package => format!("package/{id}/{}", encode(alert.package, false)),
            Source::Bundled(_) => format!("bundled/{id}"),
            Source::Component { usage, scope } => format!(
                "component/{id}/{}/{}",
                encode(usage, false),
                encode(scope, false)
            ),
        };
        let hash = fingerprint(alert, &rule_id, file);
        if !self.seen.insert(hash) {
            return Ok(());
        }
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
    let (title, description, help) = match alert.source {
        Source::Component { .. } => (
            "Observed component advisory",
            "An observed component version or source commit matches a security advisory.",
            "Check the declared usage against the deployed component and review any limits on applicability.",
        ),
        Source::Package => (
            "Dependency advisory",
            "A dependency in the indicated file matches a security advisory.",
            "Check the affected versions and any proposed changes against your project requirements. The location marks the beginning of the file.",
        ),
        Source::Bundled(_) => (
            "Conditional bundled component advisory",
            "A component shipped inside a selected package archive matches a security advisory.",
            "Compare the installed archive’s platform and digest with the reported archive. The location marks the beginning of the input file.",
        ),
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
fn fingerprint(alert: &Alert<'_>, rule_id: &str, file: &str) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    let extra = match alert.source {
        Source::Bundled(archive) => archive,
        Source::Package | Source::Component { .. } => &[][..],
    };
    for field in [rule_id, file].into_iter().chain(extra.iter().copied()) {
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
