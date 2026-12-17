//! SARIF projection of assessed findings. Only repository evidence can anchor an alert.
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write};

use serde_json::{Value, json};

use super::view::{BundledMatch, View};
use crate::api::upload::check_path;
use crate::audit::locations::{Locations, Site};
use crate::commands::safe;

mod components;
mod messages;
use messages::{message, notice};

/// Group borrowed findings and stream results without buffering the expanded report.
pub(super) fn write(view: &View, out: &mut dyn Write) -> io::Result<()> {
    out.write_all(br#"{"$schema":"https://json.schemastore.org/sarif-2.1.0.json","version":"2.1.0","runs":[{"results":["#)?;
    let mut run = Run {
        out,
        locations: &view.locations,
        rules: Vec::new(),
        indices: BTreeMap::new(),
        notes: messages::coverage(view)?,
    };
    // A standalone inventory records no checkout paths, even when the
    // service supplies lockfile metadata for an archive.
    if let Some(skipped) = &view.skipped_components {
        messages::inventory(view, skipped, &mut run.notes)?;
        return run.finish(view);
    }
    packages(&mut run, view)?;
    let manifest = components::manifest(view);
    if let Some(data) = &view.components {
        components::write(&mut run, data, manifest)?;
    }
    if let Some(bundle) = &view.bundled {
        bundled(&mut run, &bundle.groups, view, manifest)?;
    }
    run.finish(view)
}

struct Run<'a> {
    out: &'a mut dyn Write,
    locations: &'a Locations,
    rules: Vec<Value>,
    indices: BTreeMap<String, usize>,
    notes: Vec<Value>,
}

enum Source<'a> {
    Package,
    Bundled {
        archive: &'a [&'a str],
        groups: &'a [&'a BundledMatch],
    },
    Component {
        usage: &'a str,
        scope: &'a str,
    },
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
    files: BTreeMap<&'a str, BTreeMap<Option<&'a Site>, Vec<usize>>>,
}

fn packages(run: &mut Run<'_>, view: &View) -> io::Result<()> {
    let guidance = messages::guidance(view, &mut run.notes);
    for ((id, package), group) in package_rules(view, &mut run.notes) {
        write_package(group, run, view, id, package, &guidance)?;
    }
    Ok(())
}

fn write_package(
    group: PackageRule<'_>,
    run: &mut Run<'_>,
    view: &View,
    id: &str,
    package: &str,
    guidance: &messages::Guidance<'_>,
) -> io::Result<()> {
    for (file, occurrences) in group.files {
        let multiple = occurrences.len() > 1;
        for (site, indices) in occurrences {
            let (level, text) = messages::package_alert(view, id, file, &indices, guidance);
            let alert = Alert {
                id,
                package,
                source: Source::Package,
                score: group.score,
                level,
            };
            run.result(&alert, file, &text, site, multiple)?;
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
            rule.add(file, sites(&view.locations, file, &f.package), index);
        }
    }
    groups
}

impl<'a> PackageRule<'a> {
    fn add(&mut self, file: &'a str, sites: &'a [Site], index: usize) {
        let entries = self.files.entry(file).or_default();
        if sites.is_empty() {
            entries.entry(None).or_default().push(index);
        }
        for site in sites {
            entries.entry(Some(site)).or_default().push(index);
        }
    }
}

fn sites<'a>(locations: &'a Locations, file: &str, subject: &str) -> &'a [Site] {
    locations
        .get(file)
        .and_then(|f| f.subjects.get(subject))
        .map_or(&[], Vec::as_slice)
}

fn score(f: &super::view::Finding) -> Option<f64> {
    f.severity_score.filter(|s| *s > 0.0 && *s <= 10.0)
}

// Group by supplying release and exact archive first, so repeated matches can
// share a location without discarding evidence or collecting every result.
fn bundled(
    run: &mut Run<'_>,
    groups: &[BundledMatch],
    view: &View,
    manifest: Option<&str>,
) -> io::Result<()> {
    let mut archives = BTreeMap::<_, Vec<_>>::new();
    for group in groups {
        let g = &group.facts;
        let key = [
            g.coordinate.registry.as_str(),
            &g.coordinate.name,
            &g.coordinate.version,
            &g.platform,
            &g.artifact_path,
            &g.artifact_digest,
            &g.component,
            &g.component_version,
        ];
        archives.entry(key).or_default().push(group);
    }
    for (archive, groups) in archives {
        archive_files(run, &archive, &groups, view, manifest)?;
    }
    Ok(())
}

fn archive_files(
    run: &mut Run<'_>,
    archive: &[&str],
    groups: &[&BundledMatch],
    view: &View,
    manifest: Option<&str>,
) -> io::Result<()> {
    let package = groups[0].facts.coordinate.to_string();
    let mut files = BTreeMap::<_, Vec<_>>::new();
    for &group in groups {
        let g = &group.facts;
        let mut paths: BTreeSet<_> = g.inputs.iter().flatten().map(|i| i.path.as_str()).collect();
        paths.extend(manifest.filter(|_| components::bound(group, view)));
        let unlocated = group.attribution_unverified || paths.is_empty();
        bundle_notes(run, group, unlocated);
        if unlocated {
            continue;
        }
        for path in paths {
            files.entry(path).or_default().push(group);
        }
    }
    for (file, matches) in files {
        archive_results(run, &package, archive, file, &matches)?;
    }
    Ok(())
}

fn bundle_notes(run: &mut Run<'_>, group: &BundledMatch, unlocated: bool) {
    for id in &group.facts.advisory_ids {
        let ignore = group.ignored_advisories.iter().find(|i| i.id == *id);
        if !unlocated && ignore.is_none() {
            continue;
        }
        let text = messages::bundled(group, id);
        if let Some(ignore) = ignore {
            run.notes.push(notice(
                "note",
                &format!("Ignored {text} Reason: {}", safe(&ignore.reason)),
            ));
        } else {
            run.notes.push(notice(
                "warning",
                &format!("No verified repository location. {text}"),
            ));
        }
    }
}

fn archive_results(
    run: &mut Run<'_>,
    package: &str,
    archive: &[&str],
    file: &str,
    groups: &[&BundledMatch],
) -> io::Result<()> {
    let mut matches = BTreeMap::<_, Vec<_>>::new();
    for group in groups {
        for id in group
            .facts
            .advisory_ids
            .iter()
            .filter(|id| !group.ignored_advisories.iter().any(|i| i.id == **id))
        {
            matches.entry(id).or_default().push(*group);
        }
    }
    for (id, groups) in matches {
        let rows: BTreeSet<_> = groups.iter().map(|g| messages::bundled(g, id)).collect();
        let text = rows.into_iter().collect::<Vec<_>>().join("\n");
        let alert = Alert {
            id,
            package,
            source: Source::Bundled {
                archive,
                groups: &groups,
            },
            score: None,
            level: "warning",
        };
        let mut subjects = BTreeSet::from([package]);
        for group in &groups {
            subjects.extend(
                group
                    .facts
                    .component_observation_ids
                    .iter()
                    .flatten()
                    .map(String::as_str),
            );
        }
        let locations = run.locations;
        let found: BTreeSet<_> = subjects
            .into_iter()
            .flat_map(|key| sites(locations, file, key))
            .collect();
        if found.is_empty() {
            run.result(&alert, file, &text, None, false)?;
        }
        let multiple = found.len() > 1;
        for site in found {
            run.result(&alert, file, &text, Some(site), multiple)?;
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
    fn result(
        &mut self,
        alert: &Alert<'_>,
        file: &str,
        text: &str,
        site: Option<&Site>,
        multiple: bool,
    ) -> io::Result<()> {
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
            Source::Bundled { .. } => format!("bundled/{id}"),
            Source::Component { usage, scope } => format!(
                "component/{id}/{}/{}",
                encode(usage, false),
                encode(scope, false)
            ),
        };
        // Preserve existing file identity for a single alert, including version bumps.
        let hash = fingerprint(alert, &rule_id, file, site.filter(|_| multiple));
        if !self.indices.is_empty() {
            self.out.write_all(b",")?;
        }
        let index = *self.indices.entry(rule_id.clone()).or_insert_with(|| {
            self.rules.push(rule(&rule_id, alert));
            self.rules.len() - 1
        });

        let mut properties = match alert.source {
            Source::Component { usage, scope } => {
                json!({"componentUsage":usage,"scope":scope,"advisory":alert.id})
            }
            Source::Bundled { groups, .. } => json!({"package":alert.package,"advisory":alert.id,
               "matches":groups.iter().map(|g|json!({"basis":g.facts.match_basis,"members":g.facts.member_paths})).collect::<Vec<_>>()}),
            Source::Package => json!({"package":alert.package,"advisory":alert.id}),
        };
        let mut physical = json!({"artifactLocation":{"uri":encode(file,true)}});
        if let Some(site) = site {
            physical["region"] = json!({"startLine":site.line,"endLine":site.line,
                "startColumn":site.column,"endColumn":u64::from(site.column.get())+u64::from(site.width.get())});
            properties["sourceSha256"] = json!(self.locations[file].sha256);
        }
        let result = json!({
            "ruleId":rule_id,"ruleIndex":index,"level":alert.level,
            "message":message(text),
            "locations":[{"physicalLocation":physical}],
            "partialFingerprints":{"primaryLocationLineHash":format!("{hash:016x}:1")},
            "properties":properties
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
        let mut seen = BTreeSet::new();
        let notes: Vec<_> = self
            .notes
            .iter()
            .filter(|note| seen.insert((note["level"].as_str(), note["message"]["text"].as_str())))
            .collect();
        let invocations = json!([{"executionSuccessful":true,"toolExecutionNotifications":notes}]);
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
            "Check the affected versions and any proposed changes against your project requirements.",
        ),
        Source::Bundled { .. } => (
            "Conditional bundled component advisory",
            "A component shipped inside a selected package archive matches a security advisory.",
            "Compare the installed archive’s platform and digest with the reported archive.",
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
fn fingerprint(alert: &Alert<'_>, rule_id: &str, file: &str, site: Option<&Site>) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    let extra = match alert.source {
        Source::Bundled { archive, .. } => archive,
        Source::Package | Source::Component { .. } => &[][..],
    };
    for field in [rule_id, file]
        .into_iter()
        .chain(extra.iter().copied())
        .chain(site.map(|s| s.slot.as_str()))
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
