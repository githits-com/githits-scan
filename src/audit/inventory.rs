//! Extract only package identities. Never send document text or infer a registry from a name.
mod json;

use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Serialize, Deserialize, Clone)]
pub(crate) struct Skipped {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub position: Option<usize>,
    pub name: String,
    pub reason: Reason,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package_type: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Reason {
    Missing,
    Unsupported,
    Invalid,
    Conflict,
    ActionRange,
    Version,
    Resolution,
    Composition,
}

impl Reason {
    pub(crate) const fn actionable(self) -> bool {
        !matches!(self, Self::Composition)
    }

    pub(crate) const fn message(self) -> &'static str {
        match self {
            Self::Composition => {
                "the SBOM declares an incomplete composition, so some components or relationships may be missing"
            }
            Self::Resolution => {
                "dependency resolution was incomplete when the SBOM was generated, so some packages may be absent"
            }
            Self::Missing => "the entry has no package URL",
            Self::Unsupported => {
                "Scan cannot map this package URL to a supported registry or repository"
            }
            Self::Invalid => "the package URL or version is malformed",
            Self::Conflict => "the entry gives conflicting package URLs or versions",
            Self::ActionRange => {
                "the SBOM gives a version range for this GitHub Actions dependency. Scan needs an exact tag or commit"
            }
            Self::Version => "the entry has no installed version",
        }
    }
}

#[derive(Debug, Serialize)]
pub(crate) struct Observation {
    pub id: String,
    pub target: String,
    #[serde(flatten)]
    pub scope: Scope,
}

/// Artifact selectors require a Git ref in the target. Releases use a separate version.
#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum Scope {
    GithubAction {
        #[serde(skip_serializing_if = "Option::is_none")]
        path: Option<String>,
    },
    GithubWorkflow {
        path: String,
    },
    #[serde(untagged)]
    Package {
        version: String,
    },
}

impl Observation {
    pub(crate) fn position(id: &str) -> Option<usize> {
        id.strip_prefix("item-")?.parse().ok()
    }
}

#[derive(Default)]
pub(crate) struct Inventory {
    pub entries: Vec<Observation>,
    pub skipped: Vec<Skipped>,
    partial: bool,
}

#[derive(Default)]
struct Entry<'a> {
    name: Option<&'a str>,
    purl: Option<&'a str>,
    version: Option<&'a str>,
    conflict: bool,
    structural: bool,
}

impl Inventory {
    fn add(&mut self, entry: &Entry<'_>) {
        // Scan emits project and import records alongside the packages they describe.
        if entry.structural && entry.purl.is_none() {
            return;
        }
        let position = self.entries.len() + self.skipped.len() + 1;
        match identity(entry) {
            Ok((target, scope)) => self.entries.push(Observation {
                id: format!("item-{position}"),
                target,
                scope,
            }),
            Err(reason) => self.skipped.push(Skipped {
                position: Some(position),
                package_type: entry
                    .purl
                    .and_then(|url| url.strip_prefix("pkg:")?.split_once('/'))
                    .map(|(kind, _)| kind)
                    .filter(|kind| segment(kind))
                    .map(str::to_ascii_lowercase),
                name: entry.name.unwrap_or_default().chars().take(120).collect(),
                reason,
                reasons: Vec::new(),
            }),
        }
    }

    pub(crate) fn parse(bytes: &[u8]) -> Result<Self, String> {
        let text = std::str::from_utf8(bytes)
            .map_err(|_| "expected a UTF-8 document")?
            .trim_start_matches('\u{feff}')
            .trim_start();
        let mut inventory = Self::default();
        let mut lines = text.lines().map(str::trim);
        if let Some(version) = lines
            .find(is_tag)
            .and_then(|line| line.strip_prefix("SPDXVersion:"))
        {
            let version = spdx_version(version.trim(), "tag-value")?;
            spdx_tags(&mut inventory, lines).map_err(parse_error("SPDX", version, "tag-value"))?;
        } else {
            inventory.json(text)?;
        }
        if inventory.partial {
            inventory.skipped.push(Skipped {
                position: None,
                package_type: None,
                name: String::new(),
                reason: Reason::Resolution,
                reasons: Vec::new(),
            });
        }
        Ok(inventory)
    }

    fn json(&mut self, text: &str) -> Result<(), String> {
        let root = json::document(text)?;
        // GitHub's REST response wraps the exported SPDX document in one field.
        let doc = match root.get("sbom") {
            Some(inner)
                if root.as_object().is_some_and(|o| o.len() == 1)
                    && inner.get("spdxVersion").is_some() =>
            {
                inner
            }
            Some(_) => return Err(format!("cannot identify the SBOM format. {FORMATS}")),
            None => &root,
        };
        match (doc.get("bomFormat"), doc.get("spdxVersion")) {
            (Some(format), None) if format == "CycloneDX" => {
                let version = doc["specVersion"].as_str().unwrap_or_default();
                check_cyclonedx_version(version)?;
                self.cyclonedx(doc)
                    .map_err(parse_error("CycloneDX", version, "JSON"))
            }
            (None, Some(version)) => {
                let version = spdx_version(version.as_str().unwrap_or_default(), "JSON")?;
                spdx_json(self, doc).map_err(parse_error("SPDX", version, "JSON"))
            }
            _ => Err(format!("cannot identify the SBOM format. {FORMATS}")),
        }
    }

    fn cyclonedx(&mut self, doc: &Value) -> Result<(), &'static str> {
        self.partial = crate::cyclonedx::property_values(doc, "githits:completeness")
            .any(|v| v == Some("partial_manifest_inventory"));
        if let Some(root) = doc.pointer("/metadata/component") {
            self.component(root, true)?;
        }
        self.children(doc)?;
        if let Some(compositions) = doc.get("compositions") {
            check_compositions(self, compositions)?;
        }
        let projects = crate::cyclonedx::unresolved(doc)?;
        self.partial &= projects.is_empty();
        self.skipped
            .extend(projects.into_iter().map(|project| Skipped {
                position: None,
                package_type: None,
                name: project.path,
                reasons: project.reasons,
                reason: Reason::Resolution,
            }));
        Ok(())
    }
    fn component(&mut self, item: &Value, subject: bool) -> Result<(), &'static str> {
        if !item.is_object() {
            return Err("expected a CycloneDX component object");
        }
        // A PURL is explicit package evidence even on the document subject or a file.
        // Without one, only package-bearing records can represent a missing identity.
        if item.get("purl").is_none() && !package_role(item, subject) {
            return self.children(item);
        }
        self.add(&Entry {
            structural: false,
            name: item["name"].as_str(),
            purl: item["purl"].as_str(),
            version: item["version"].as_str(),
            conflict: item.get("version").is_some_and(|v| !v.is_string()),
        });
        self.children(item)
    }

    fn children(&mut self, item: &Value) -> Result<(), &'static str> {
        let Some(children) = item.get("components") else {
            return Ok(());
        };
        for child in children
            .as_array()
            .ok_or("expected an array of CycloneDX components")?
        {
            self.component(child, false)?;
        }
        Ok(())
    }
}

fn package_role(item: &Value, subject: bool) -> bool {
    use crate::cyclonedx::property;
    match property(item, "githits:record_kind") {
        Some("manifest" | "lock_subject") => return false,
        Some("locked_package") => return true,
        _ if subject => return false,
        _ => {}
    }
    match item["type"].as_str() {
        Some("library" | "framework") => true,
        Some("application") => property(item, "aquasecurity:trivy:Class") != Some("lang-pkgs"),
        _ => false,
    }
}

fn check_compositions(inventory: &mut Inventory, value: &Value) -> Result<(), &'static str> {
    let items = value
        .as_array()
        .ok_or("expected an array of CycloneDX compositions")?;
    for item in items {
        let aggregate = item["aggregate"]
            .as_str()
            .ok_or("missing CycloneDX composition aggregate")?;
        if aggregate == "incomplete" || aggregate.starts_with("incomplete_") {
            inventory.skipped.push(Skipped {
                position: None,
                package_type: None,
                name: item["bom-ref"].as_str().unwrap_or_default().into(),
                reason: Reason::Composition,
                reasons: Vec::new(),
            });
        }
    }
    Ok(())
}

const FORMATS: &str = "Use CycloneDX 1.4–1.7 (JSON) or SPDX 2.2 or 2.3 (JSON or tag-value).";

fn parse_error<'a>(
    format: &'static str,
    version: &'a str,
    encoding: &'static str,
) -> impl FnOnce(&str) -> String + 'a {
    move |reason| format!("{format} {version} {encoding} detected ({reason}). {FORMATS}")
}

fn check_cyclonedx_version(version: &str) -> Result<(), String> {
    if matches!(version, "1.4" | "1.5" | "1.6" | "1.7") {
        return Ok(());
    }
    Err(version_error("CycloneDX", version, "JSON"))
}

fn spdx_version<'a>(marker: &'a str, encoding: &str) -> Result<&'a str, String> {
    let version = marker.strip_prefix("SPDX-").unwrap_or_default();
    if matches!(version, "2.2" | "2.3") {
        return Ok(version);
    }
    Err(version_error("SPDX", version, encoding))
}

fn version_error(format: &str, version: &str, encoding: &str) -> String {
    // Only echo short numeric versions, never arbitrary document text.
    if version.len() <= 32
        && version
            .split('.')
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
    {
        return format!("{format} {version} {encoding} is not supported. {FORMATS}");
    }
    format!("{format} {encoding} has a missing or invalid version. {FORMATS}")
}

fn spdx_json(inventory: &mut Inventory, doc: &Value) -> Result<(), &'static str> {
    if let Some(block) = doc["comment"].as_str() {
        comment(inventory, None, "DocumentComment", block);
    }
    let packages = doc["packages"]
        .as_array()
        .ok_or("expected an array of SPDX packages")?;
    let subjects = json_subjects(doc);
    for package in packages {
        if !package.is_object() {
            return Err("expected an SPDX package object");
        }
        let mut entry = Entry {
            name: package["name"].as_str(),
            version: package["versionInfo"].as_str(),
            conflict: package.get("versionInfo").is_some_and(|v| !v.is_string()),
            ..Entry::default()
        };
        if let Some(block) = package["comment"].as_str() {
            comment(inventory, Some(&mut entry), "PackageComment", block);
        }
        entry.structural |= trivy_group(package);
        if let Some(refs) = package.get("externalRefs") {
            spdx_refs(&mut entry, refs)?;
        }
        add_spdx(inventory, &entry, package["SPDXID"].as_str(), &subjects);
    }
    Ok(())
}

fn trivy_group(package: &Value) -> bool {
    package["primaryPackagePurpose"] == "APPLICATION"
        && package["annotations"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|note| {
                note["comment"] == "Class: lang-pkgs"
                    && note["annotator"].as_str().is_some_and(trivy_tool)
            })
}

fn trivy_tool(value: &str) -> bool {
    value.starts_with("Tool: trivy-")
}

fn add_spdx(
    inventory: &mut Inventory,
    entry: &Entry<'_>,
    id: Option<&str>,
    subjects: &HashSet<&str>,
) {
    // A PURL-less document subject describes the scan input, as in CycloneDX.
    // GitHub also assigns a repository PURL to the exported project itself.
    let scope = entry.purl.is_none_or(|url| {
        url.strip_prefix("pkg:")
            .and_then(|p| p.split_once('/'))
            .is_some_and(|(kind, _)| kind.eq_ignore_ascii_case("github"))
    });
    if scope && !entry.conflict && id.is_some_and(|id| subjects.contains(id)) {
        return;
    }
    inventory.add(entry);
}

fn subject<'a>(from: &'a str, relation: &str, to: &'a str) -> Option<&'a str> {
    match (from, relation, to) {
        ("SPDXRef-DOCUMENT", "DESCRIBES", id) | (id, "DESCRIBED_BY", "SPDXRef-DOCUMENT") => {
            Some(id)
        }
        _ => None,
    }
}

#[derive(Default)]
struct TagScope<'a> {
    subjects: HashSet<&'a str>,
    trivy: bool,
    groups: HashSet<&'a str>,
}

impl<'a> TagScope<'a> {
    fn relationship(&mut self, value: &'a str) {
        let mut fields = value.split_whitespace();
        let (Some(from), Some(kind), Some(to), None) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            return;
        };
        self.subjects.extend(subject(from, kind, to));
        // Trivy omits its lang-pkgs annotations in tag-value. Its application
        // groups are contained records with distinct IDs from actual packages.
        if self.trivy && kind == "CONTAINS" && to.starts_with("SPDXRef-Application-") {
            self.groups.insert(to);
        }
    }
}

fn json_subjects(doc: &Value) -> HashSet<&str> {
    let direct = doc["documentDescribes"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str);
    let links = doc["relationships"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|r| {
            subject(
                r["spdxElementId"].as_str()?,
                r["relationshipType"].as_str()?,
                r["relatedSpdxElement"].as_str()?,
            )
        });
    direct.chain(links).collect()
}

fn spdx_refs<'a>(entry: &mut Entry<'a>, refs: &'a Value) -> Result<(), &'static str> {
    for reference in refs
        .as_array()
        .ok_or("expected an array of SPDX external references")?
    {
        if is_purl(
            reference["referenceCategory"].as_str(),
            reference["referenceType"].as_str(),
        ) {
            entry.record_purl(reference["referenceLocator"].as_str().unwrap_or_default());
        }
    }
    Ok(())
}

fn is_purl(category: Option<&str>, kind: Option<&str>) -> bool {
    matches!(category, Some("PACKAGE-MANAGER" | "PACKAGE_MANAGER")) && kind == Some("purl")
}

impl<'a> Entry<'a> {
    fn record_purl(&mut self, value: &'a str) {
        self.conflict |= self.purl.replace(value).is_some_and(|old| old != value);
    }
}

// A hash is a comment marker only outside a multiline text field.
fn is_tag(line: &&str) -> bool {
    !line.is_empty() && !line.starts_with('#')
}

fn spdx_tags<'a>(
    inventory: &mut Inventory,
    mut lines: impl Iterator<Item = &'a str>,
) -> Result<(), &'static str> {
    // Relationships can follow the packages they describe. Keep borrowed
    // fields until the document's subject IDs are known.
    let mut packages = Vec::new();
    let mut scope = TagScope::default();
    let mut id = None;
    let mut application = false;
    let mut pending: Option<Entry<'_>> = None;
    while let Some(line) = lines.find(is_tag) {
        let (tag, value) = line.split_once(':').ok_or("invalid SPDX tag-value line")?;
        if tag == "SPDXVersion" {
            return Err("duplicate SPDXVersion tag");
        }
        let value = value.trim();
        if let Some(first) = value.strip_prefix("<text>") {
            let block = spdx_text(first, &mut lines)?;
            comment(inventory, pending.as_mut(), tag, &block);
            continue;
        }
        if matches!(
            tag,
            "PackageName"
                | "FileName"
                | "SnippetSPDXID"
                | "LicenseID"
                | "Relationship"
                | "Annotator"
        ) && let Some(entry) = pending.take()
        {
            packages.push((id.take(), application, entry));
        }
        if tag == "Creator" {
            scope.trivy |= trivy_tool(value);
        }
        if tag == "Relationship" {
            scope.relationship(value);
        }
        if tag == "SPDXID" && pending.is_some() {
            id = Some(value);
        }
        if tag == "PrimaryPackagePurpose" {
            application = value == "APPLICATION";
        }
        if tag == "PackageName" {
            application = false;
            pending = Some(Entry {
                name: Some(value),
                ..Entry::default()
            });
            continue;
        }
        if let Some(entry) = &mut pending {
            record_tag(entry, tag, value);
        }
    }
    if let Some(entry) = pending {
        packages.push((id.take(), application, entry));
    }
    for (id, application, mut entry) in packages {
        entry.structural |= application
            && entry.version.is_none()
            && id.is_some_and(|id| scope.groups.contains(id));
        add_spdx(inventory, &entry, id, &scope.subjects);
    }
    Ok(())
}

fn spdx_text<'a>(
    first: &'a str,
    lines: &mut impl Iterator<Item = &'a str>,
) -> Result<String, &'static str> {
    let mut block = String::new();
    for line in std::iter::once(first).chain(lines) {
        if let Some(end) = line.strip_suffix("</text>") {
            block.push_str(end);
            return Ok(block);
        }
        block.push_str(line);
        block.push('\n');
    }
    Err("unterminated SPDX text field")
}

// Only Scan's structured scope and record markers affect selection. Text cannot supply identities.
fn comment(inventory: &mut Inventory, entry: Option<&mut Entry<'_>>, tag: &str, block: &str) {
    #[derive(Deserialize)]
    struct Facts {
        record_kind: Option<String>,
        scope: Option<String>,
    }
    let Ok(facts) = serde_json::from_str::<Facts>(block) else {
        return;
    };
    if tag == "DocumentComment" {
        inventory.partial |= facts.scope.as_deref() == Some("partial_manifest_inventory");
    }
    if tag == "PackageComment"
        && let Some(entry) = entry
    {
        entry.structural = matches!(
            facts.record_kind.as_deref(),
            Some("manifest" | "lock_subject")
        );
    }
}

fn record_tag<'a>(entry: &mut Entry<'a>, tag: &str, value: &'a str) {
    match tag {
        "PackageVersion" => {
            entry.conflict |= entry.version.replace(value).is_some_and(|old| old != value);
        }
        "ExternalRef" => {
            let mut parts = value.split_whitespace();
            if is_purl(parts.next(), parts.next()) {
                entry.record_purl(parts.next().unwrap_or_default());
                entry.conflict |= parts.next().is_some();
            }
        }
        _ => {}
    }
}

fn identity(entry: &Entry<'_>) -> Result<(String, Scope), Reason> {
    if entry.conflict {
        return Err(Reason::Conflict);
    }
    let purl = entry
        .purl
        .ok_or(Reason::Missing)?
        .strip_prefix("pkg:")
        .ok_or(Reason::Invalid)?;
    let (kind, body) = purl.split_once('/').ok_or(Reason::Invalid)?;
    let (body, subpath) = body
        .split_once('#')
        .map_or((body, None), |(body, path)| (body, Some(path)));
    let body = if let Some((base, query)) = body.split_once('?') {
        if query.split('&').any(|q| {
            !q.starts_with("type=") && !q.starts_with("classifier=") && !q.starts_with("arch=")
        }) {
            return Err(Reason::Unsupported);
        }
        base
    } else {
        body
    };
    let (path, encoded) = body
        .rsplit_once('@')
        .filter(|(name, _)| !name.is_empty())
        .map_or((body, None), |(name, v)| (name, Some(v)));
    let name = decode(path)?;
    let supplied = entry
        .version
        .filter(|v| !matches!(*v, "" | "NOASSERTION" | "NONE"));
    let version = match encoded {
        Some(v) => decode(v)?.into_owned(),
        None => supplied.ok_or(Reason::Version)?.to_owned(),
    };
    if supplied.is_some_and(|v| v != version) {
        return Err(Reason::Conflict);
    }
    if kind.eq_ignore_ascii_case("githubactions") {
        return action(&name, &version, subpath);
    }
    // Versions travel separately from compact targets. Preserve epochs and port revisions.
    if version.is_empty()
        || version.chars().any(|c| c.is_control() || c.is_whitespace())
        || version.contains(['/', '@', ':', '?', '%', '\\'])
    {
        return Err(Reason::Invalid);
    }
    Ok((
        target(&kind.to_ascii_lowercase(), &name)?,
        Scope::Package { version },
    ))
}

fn action(name: &str, git_ref: &str, subpath: Option<&str>) -> Result<(String, Scope), Reason> {
    let (owner, rest) = name.split_once('/').ok_or(Reason::Invalid)?;
    let (repo, inline) = rest
        .split_once('/')
        .map_or((rest, None), |(repo, path)| (repo, Some(path)));
    if git_ref.contains('*') {
        return Err(Reason::ActionRange);
    }
    if !segment(owner) || !segment(repo) || !git_ref.split('/').all(segment) {
        return Err(Reason::Invalid);
    }
    let path = match (inline, subpath) {
        (Some(_), Some(_)) => return Err(Reason::Conflict),
        (Some(path), None) => Some(path.to_owned()),
        (None, Some(path)) => Some(decode(path)?.into_owned()),
        (None, None) => None,
    };
    if path
        .as_ref()
        .is_some_and(|p| p.len() > 500 || !p.split('/').all(segment))
    {
        return Err(Reason::Invalid);
    }
    // GitHub exports vX.Y.Z as X.Y.Z. Only a repository version lets the
    // service check both tag spellings without inventing a literal ref.
    if numeric_release(git_ref) {
        return Ok((
            format!("github:{owner}/{repo}"),
            Scope::Package {
                version: git_ref.into(),
            },
        ));
    }
    let scope = match path {
        Some(path) if workflow(&path) => Scope::GithubWorkflow { path },
        path => Scope::GithubAction { path },
    };
    Ok((format!("github:{owner}/{repo}@{git_ref}"), scope))
}

fn numeric_release(version: &str) -> bool {
    let mut parts = version.split('.');
    parts.clone().count() == 3
        && parts.all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
}

fn workflow(path: &str) -> bool {
    path.strip_prefix(".github/workflows/").is_some_and(|file| {
        matches!(file.rsplit_once('.'), Some((stem,"yml" | "yaml")) if !stem.is_empty() && !stem.contains('/'))
    })
}

fn decode(value: &str) -> Result<std::borrow::Cow<'_, str>, Reason> {
    percent_encoding::percent_decode_str(value)
        .decode_utf8()
        .map_err(|_| Reason::Invalid)
}

fn segment(value: &str) -> bool {
    !matches!(value, "" | "." | "..")
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._+-~".contains(&b))
}

fn target(kind: &str, name: &str) -> Result<String, Reason> {
    let pair = name
        .split_once('/')
        .filter(|(a, b)| segment(a) && segment(b));
    let registry = match kind {
        "maven" => {
            let (group, artifact) = pair.ok_or(Reason::Invalid)?;
            return Ok(format!("maven:{group}:{artifact}"));
        }
        "npm"
            if name.starts_with('@')
                && name[1..]
                    .split_once('/')
                    .is_some_and(|(a, b)| segment(a) && segment(b)) =>
        {
            "npm"
        }
        "golang" if name.split('/').all(segment) => "go",
        "composer" if pair.is_some() => "packagist",
        "github" if pair.is_some() => "github",
        "golang" | "composer" | "github" => return Err(Reason::Invalid),
        "npm" | "cargo" | "gem" | "pypi" | "nuget" | "hex" | "pub" | "vcpkg" if !segment(name) => {
            return Err(Reason::Invalid);
        }
        "cargo" => "crates",
        "gem" => "rubygems",
        "npm" | "pypi" | "nuget" | "hex" | "pub" | "vcpkg" => kind,
        _ => return Err(Reason::Unsupported),
    };
    Ok(format!("{registry}:{name}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn package(version: &str) -> Scope {
        Scope::Package {
            version: version.into(),
        }
    }
    #[test]
    fn audit_sbom_version_syntax_and_partial_scope() {
        let docs = [
            r#"{"bomFormat":"CycloneDX","specVersion":"1.7","properties":[{"name":"githits:completeness","value":"partial_manifest_inventory"}],"components":[{"purl":"pkg:pypi/demo@1%211.0"}]}"#,
            "SPDXVersion: SPDX-2.3\nDocumentComment: <text>{\"scope\":\"partial_manifest_inventory\"}</text>\nPackageName: demo\nExternalRef: PACKAGE-MANAGER purl pkg:vcpkg/demo@1.2%233",
        ];
        for (doc, version) in docs.into_iter().zip(["1!1.0", "1.2#3"]) {
            let inventory = Inventory::parse(doc.as_bytes()).expect("document");
            assert_eq!(inventory.entries[0].scope, package(version));
            assert!(matches!(inventory.skipped[0].reason, Reason::Resolution));
        }
    }

    #[test]
    fn audit_sbom_registry_identities() {
        for (purl, expected) in [
            ("pkg:npm/%40scope/demo@1", "npm:@scope/demo"),
            ("pkg:cargo/serde@1", "crates:serde"),
            ("pkg:gem/rake@1", "rubygems:rake"),
            (
                "pkg:maven/com.example/demo@1?type=jar",
                "maven:com.example:demo",
            ),
            ("pkg:composer/vendor/demo@1", "packagist:vendor/demo"),
            ("pkg:golang/example.org/a/b@1", "go:example.org/a/b"),
            ("pkg:github/example/demo@1", "github:example/demo"),
            ("pkg:pypi/project", "pypi:project"),
            ("pkg:nuget/Name@1", "nuget:Name"),
            ("pkg:hex/example@1", "hex:example"),
            ("pkg:pub/example@1", "pub:example"),
        ] {
            let entry = Entry {
                purl: Some(purl),
                version: Some("1"),
                ..Entry::default()
            };
            assert_eq!(
                identity(&entry).expect("supported"),
                (expected.into(), package("1"))
            );
        }
    }

    #[test]
    fn audit_sbom_mixed_resolution() {
        let input = serde_json::json!({"bomFormat":"CycloneDX","specVersion":"1.7","components":[{"purl":"pkg:npm/demo@1"}],
            "properties":[{"name":"githits:completeness","value":"mixed_dependency_inventory"},
            {"name":"githits:resolutions","value":r#"[{"path":"app/pom.xml","status":"partial"}]"#}]});
        let inventory = Inventory::parse(input.to_string().as_bytes()).expect("mixed");
        assert_eq!(inventory.skipped[0].name, "app/pom.xml");
        assert_eq!(inventory.entries[0].id, "item-1");
    }

    #[test]
    fn audit_sbom_nested_entries_and_ambiguous_evidence() {
        let input=br#"{"bomFormat":"CycloneDX","specVersion":"1.7","metadata":{"component":{"name":"root"}},"components":[
          {"name":"demo","purl":"pkg:npm/demo@1","components":[{"purl":"pkg:npm/demo@1"}]},
          {"purl":"pkg:npm/demo@1?repository_url=private"},
          {"purl":"pkg:npm/demo%0aevil@1"},
          {"purl":"pkg:npm/demo"},
          {"purl":"pkg:generic/example@1"}
        ]}"#;
        let inventory = Inventory::parse(input).expect("inventory");
        assert_eq!(inventory.entries.len(), 2);
        assert_eq!(inventory.entries[0].id, "item-1");
        assert_eq!(inventory.entries[1].id, "item-2");
        assert_eq!(inventory.skipped.len(), 4);
    }
    #[test]
    fn audit_sbom_package_roles_and_explicit_identities() {
        let input = br#"{"bomFormat":"CycloneDX","specVersion":"1.7","components":[
          {"type":"data","name":"dataset"},
          {"type":"file","name":"archive","purl":"pkg:npm/demo@1"},
          {"type":"platform","components":[{"type":"framework","name":"framework"}]},
          {"type":"application","name":"app"},
          {"type":"library","name":"lib"},
          {"type":"file","name":"broken","purl":"invalid"}
        ]}"#;
        let inventory = Inventory::parse(input).expect("inventory");
        assert_eq!(inventory.entries[0].target, "npm:demo");
        assert_eq!(
            inventory
                .skipped
                .iter()
                .map(|s| s.name.as_str())
                .collect::<Vec<_>>(),
            ["framework", "app", "lib", "broken"]
        );
    }

    #[test]
    fn audit_sbom_cyclonedx_versions() {
        for version in ["1.4", "1.5", "1.6", "1.7"] {
            let doc = serde_json::json!({
                "specVersion": version, "bomFormat":"CycloneDX",
                "metadata":{"component":{"name":"root","purl":"pkg:npm/root@1",
                    "components":[{"name":"child","purl":"pkg:cargo/child","version":"2"}]}},
                "components":[{"type":"library","name":"local"}],
                "compositions":[{"aggregate":"incomplete"}]
            });
            let inventory = Inventory::parse(doc.to_string().as_bytes()).expect("CycloneDX");
            assert_eq!(inventory.entries.len(), 2);
            assert_eq!(inventory.entries[0].target, "npm:root");
            assert_eq!(inventory.entries[1].target, "crates:child");
            assert_eq!(inventory.entries[1].scope, package("2"));
            assert_eq!(inventory.skipped[0].name, "local");
            assert!(matches!(inventory.skipped[1].reason, Reason::Composition));
        }
    }

    #[test]
    fn audit_sbom_spdx_22_encodings() {
        for doc in [
            "# comment\nSPDXVersion: SPDX-2.2\nPackageName: demo\nPackageVersion: 1\nExternalRef: PACKAGE-MANAGER purl pkg:npm/demo",
            r#"{"packages":[{"name":"demo","versionInfo":"1","externalRefs":[
                {"referenceCategory":"PACKAGE_MANAGER","referenceType":"purl","referenceLocator":"pkg:npm/demo"}
            ]}],"spdxVersion":"SPDX-2.2"}"#,
        ] {
            let inventory = Inventory::parse(doc.as_bytes()).expect("SPDX 2.2");
            assert_eq!(inventory.entries[0].target, "npm:demo");
            assert_eq!(inventory.entries[0].scope, package("1"));
            assert!(inventory.skipped.is_empty());
        }
    }

    #[test]
    fn audit_sbom_spdx_json_evidence() {
        let purl = |url: &str| {
            serde_json::json!({
                "referenceCategory":"PACKAGE-MANAGER","referenceType":"purl","referenceLocator":url
            })
        };
        let doc = serde_json::json!({
            "spdxVersion":"SPDX-2.3",
            "comment":r#"{"scope":"partial_manifest_inventory"}"#,
            "packages":[
                {"name":"project","comment":r#"{"record_kind":"manifest"}"#},
                {"name":"demo","externalRefs":[purl("pkg:npm/demo@1"),purl("pkg:npm/demo@1")]},
                {"name":"local","versionInfo":"1","comment":"pkg:npm/fake@1","externalRefs":[
                    {"referenceCategory":"OTHER","referenceType":"purl","referenceLocator":"pkg:npm/fake@1"},
                    {"referenceCategory":"PACKAGE-MANAGER","referenceType":"npm","referenceLocator":"pkg:npm/fake@1"}
                ]},
                {"externalRefs":[purl("pkg:npm/a@1"),purl("pkg:npm/b@1")]},
                {"versionInfo":"2","externalRefs":[purl("pkg:npm/demo@1")]}
            ]
        });
        let inventory = Inventory::parse(doc.to_string().as_bytes()).expect("SPDX JSON");
        assert_eq!(inventory.entries.len(), 1);
        assert_eq!(inventory.entries[0].id, "item-1");
        assert_eq!(inventory.skipped[0].name, "local");
        assert!(matches!(inventory.skipped[0].reason, Reason::Missing));
        assert!(matches!(inventory.skipped[1].reason, Reason::Conflict));
        assert!(matches!(inventory.skipped[2].reason, Reason::Conflict));
        assert!(matches!(inventory.skipped[3].reason, Reason::Resolution));
    }

    #[test]
    fn audit_sbom_spdx_repository_subjects() {
        let tags = "SPDXVersion: SPDX-2.2
PackageName: project
SPDXID: SPDXRef-root
ExternalRef: PACKAGE-MANAGER purl pkg:github/example/project@main
PackageName: dependency
SPDXID: SPDXRef-lib
ExternalRef: PACKAGE-MANAGER purl pkg:github/example/lib@1
PackageComment: <text>example
Relationship: SPDXRef-DOCUMENT DESCRIBES SPDXRef-lib
</text>
Relationship: SPDXRef-root DESCRIBED_BY SPDXRef-DOCUMENT";
        let json = r#"{"spdxVersion":"SPDX-2.2","documentDescribes":["SPDXRef-root"],"packages":[
          {"SPDXID":"SPDXRef-root","externalRefs":[{"referenceCategory":"PACKAGE_MANAGER","referenceType":"purl","referenceLocator":"pkg:github/example/project@main"}]},
          {"SPDXID":"SPDXRef-lib","externalRefs":[{"referenceCategory":"PACKAGE_MANAGER","referenceType":"purl","referenceLocator":"pkg:github/example/lib@1"}]}
        ]}"#;
        for doc in [tags, json] {
            let inventory = Inventory::parse(doc.as_bytes()).expect("document");
            assert_eq!(inventory.entries.len(), 1);
            assert_eq!(inventory.entries[0].target, "github:example/lib");
            assert_eq!(inventory.entries[0].id, "item-1");
            assert!(inventory.skipped.is_empty());
        }
    }

    #[test]
    fn audit_sbom_action_refs_and_selectors() {
        let parse = |purl: &str| {
            identity(&Entry {
                purl: Some(purl),
                ..Entry::default()
            })
        };
        let (target, scope) =
            parse("pkg:githubactions/example/tools/build/linux@release%2Fv2").expect("action");
        assert_eq!(target, "github:example/tools@release/v2");
        assert_eq!(
            scope,
            Scope::GithubAction {
                path: Some("build/linux".into())
            }
        );
        for purl in [
            "pkg:githubactions/example/tools@4.*.*",
            "pkg:githubactions/example/tools",
            "pkg:githubactions/example/tools@v1#%2e%2e/script",
            "pkg:githubactions/example/tools/build@v1#test",
        ] {
            assert!(parse(purl).is_err(), "{purl}");
        }
        let prefix = "pkg:githubactions/example/tools@v1#";
        assert!(parse(&format!("{prefix}{}", "a".repeat(500))).is_ok());
        assert!(parse(&format!("{prefix}{}", "a".repeat(501))).is_err());
    }

    #[test]
    fn audit_sbom_trivy_groups_preserve_package_evidence() {
        let tags = include_str!("../../tests/fixtures/sbom/audit/trivy.spdx");
        let group = "SPDXRef-Application-e3e02950a537b746";
        for input in [
            tags.replace("Tool: trivy-", "Tool: other-"),
            tags.replace("CONTAINS", "DEPENDS_ON"),
            tags.replace(group, "SPDXRef-Package-real"),
            tags.replace("APPLICATION", "LIBRARY"),
            tags.replace(
                "PackageName: Cargo.lock",
                "PackageName: Cargo.lock\nPackageVersion: 1",
            ),
        ] {
            let inventory = Inventory::parse(input.as_bytes()).expect("tag-value");
            assert_eq!(inventory.skipped.len(), 1);
            assert_eq!(inventory.skipped[0].name, "Cargo.lock");
        }
        let input = tags.replace(
            "PackageName: Cargo.lock",
            "PackageName: Cargo.lock\nExternalRef: PACKAGE-MANAGER purl pkg:npm/real@1",
        );
        let inventory = Inventory::parse(input.as_bytes()).expect("explicit evidence");
        assert_eq!(inventory.entries[0].target, "npm:real");
        assert_eq!(inventory.entries.len(), 2);
    }

    #[test]
    fn audit_sbom_conflicting_tags_are_skipped() {
        let doc = "SPDXVersion: SPDX-2.3\nPackageName: package\nExternalRef: PACKAGE-MANAGER purl pkg:npm/a@1\nExternalRef: PACKAGE-MANAGER purl pkg:npm/b@1";
        let inventory = Inventory::parse(doc.as_bytes()).expect("valid tags");
        assert!(inventory.entries.is_empty());
        assert!(matches!(inventory.skipped[0].reason, Reason::Conflict));
    }

    #[test]
    fn audit_sbom_malformed_documents() {
        for doc in [
            "{",
            "{}",
            r#"{"sbom":{"spdxVersion":"SPDX-2.3","packages":[]},"extra":1}"#,
            r#"{"sbom":{"bomFormat":"CycloneDX","specVersion":"1.7","components":[]}}"#,
            r#"{"spdxVersion":"SPDX-2.3","bomFormat":"CycloneDX","specVersion":"1.7","components":[{"purl":"pkg:npm/demo@1"}]}"#,
            r#"{"spdxVersion":"SPDX-2.3","packages":{}}"#,
            r#"{"spdxVersion":"SPDX-2.3","packages":[{"externalRefs":{}}]}"#,
            "SPDXVersion: SPDX-2.1",
            "SPDXVersion: SPDX-2.3\nPackageName: package\nExternalRef: PACKAGE-MANAGER purl pkg:npm/a@1\nPackageComment: <text>unterminated",
        ] {
            assert!(Inventory::parse(doc.as_bytes()).is_err());
        }
    }
}
