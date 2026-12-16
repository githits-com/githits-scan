//! Bind exact audit subjects to the validated input snapshot, before it is discarded.
use crate::api::{UploadSet, audit::Report};
use crate::catalog::{self, WorkspaceFamily};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;

mod npm;
mod records;
mod yaml;

pub(crate) type Locations = BTreeMap<String, File>;

#[derive(Deserialize, Serialize)]
pub(crate) struct File {
    #[serde(deserialize_with = "read_digest")]
    pub sha256: String,
    pub subjects: BTreeMap<String, Vec<Site>>,
}

#[derive(Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Site {
    pub line: NonZeroU32,
    pub column: NonZeroU32,
    pub width: NonZeroU32,
    // A native installation slot, hashed so no extra source text enters the archive.
    #[serde(deserialize_with = "read_digest")]
    pub slot: String,
}

fn read_digest<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    let value = String::deserialize(d)?;
    if value.len() != 64 || !value.bytes().all(|b| matches!(b,b'0'..=b'9'|b'a'..=b'f')) {
        return Err(serde::de::Error::custom("invalid SHA-256 digest"));
    }
    Ok(value)
}

fn digest(bytes: &str) -> String {
    use std::fmt::Write as _;
    let mut result = String::with_capacity(64);
    for byte in Sha256::digest(bytes.as_bytes()) {
        let _ = write!(result, "{byte:02x}");
    }
    result
}

pub(crate) fn collect(
    upload: &UploadSet,
    component: Option<(&str, &str)>,
    report: &Report,
) -> Locations {
    let mut wanted = BTreeMap::<&str, BTreeSet<_>>::new();
    for finding in &report.data.findings.vulnerabilities {
        for path in &finding.paths {
            wanted
                .entry(path)
                .or_default()
                .insert(key(&finding.coordinate));
        }
    }
    for group in report.data.bundled.iter().flat_map(|b| &b.groups) {
        for input in group.inputs.iter().flatten() {
            wanted
                .entry(&input.path)
                .or_default()
                .insert(key(&group.coordinate));
        }
    }
    upload
        .files()
        .iter()
        .filter_map(|file| {
            let source = file.contents.as_str();
            let mut spans = Vec::new();
            let path = if let Some((_, original)) = component.filter(|(wire, _)| *wire == file.path)
            {
                spans = yaml::components(source, report.data.components.as_ref()?)?;
                original
            } else {
                let keys = wanted.get(file.path.as_str())?;
                let mut input = Input {
                    source,
                    keys,
                    spans: &mut spans,
                };
                input.parse(&file.path)?;
                &file.path
            };
            Some((path.to_owned(), locate(source, spans)?))
        })
        .collect()
}

type Key<'a> = (&'a str, &'a str, &'a str);

fn key(c: &crate::api::audit::wire::Coordinate) -> Key<'_> {
    (&c.registry, &c.name, &c.version)
}

struct Span {
    subject: String,
    offset: usize,
    width: usize,
    slot: String,
}

struct Input<'a> {
    source: &'a str,
    keys: &'a BTreeSet<Key<'a>>,
    spans: &'a mut Vec<Span>,
}

impl Input<'_> {
    fn parse(&mut self, path: &str) -> Option<()> {
        match catalog::workspace_family(path) {
            Some(WorkspaceFamily::Npm) => npm::packages(self),
            Some(WorkspaceFamily::Bun) => npm::bun(self),
            Some(WorkspaceFamily::Cargo) => self.toml("crates"),
            _ if catalog::is_pnpm_lock(path) => yaml::pnpm(self),
            _ if catalog::is_go_manifest(path) => records::go(self),
            _ if catalog::is_yarn_lock(path) => records::yarn(self),
            _ => self.lockfile(catalog::classify(std::path::Path::new(path))?),
        }
    }

    fn lockfile(&mut self, file: catalog::Classification) -> Option<()> {
        if !matches!(file.role, catalog::Role::Lockfile(_)) {
            return None;
        }
        match file.ecosystem {
            catalog::Ecosystem::Python => self.toml("pypi"),
            catalog::Ecosystem::Elixir => records::mix(self),
            catalog::Ecosystem::Php => records::composer(self),
            catalog::Ecosystem::DotNet => records::nuget(self),
            _ => None,
        }
    }

    fn record(&mut self, (registry, name, version): Key<'_>, offset: usize, slot: &str) {
        if self.keys.contains(&(registry, name, version))
            && !version.is_empty()
            && self
                .source
                .get(offset..)
                .is_some_and(|s| s.starts_with(version))
        {
            self.spans.push(Span {
                subject: format!("{registry}:{name}@{version}"),
                offset,
                width: version.len(),
                slot: digest(slot),
            });
        }
    }

    fn toml(&mut self, registry: &str) -> Option<()> {
        let doc = toml_edit::Document::parse(self.source).ok()?;
        for entry in doc.get("package")?.as_array_of_tables()? {
            self.package(entry, registry);
        }
        Some(())
    }

    fn package(&mut self, entry: &toml_edit::Table, registry: &str) -> Option<()> {
        let name = entry.get("name")?.as_str()?;
        let item = entry.get("version")?;
        let version = item.as_str()?;
        let source = entry.get("source");
        if registry == "crates"
            && !matches!(
                source?.as_str()?,
                "registry+https://github.com/rust-lang/crates.io-index"
                    | "sparse+https://index.crates.io/"
            )
        {
            return None;
        }
        if registry == "pypi" && source.is_some_and(|s| s.get("registry").is_none()) {
            return None;
        }
        let normalized;
        let name = if registry == "pypi" && !self.keys.contains(&(registry, name, version)) {
            normalized = super::pypi_name(name);
            normalized.as_str()
        } else {
            name
        };
        let slot = self.toml_slot(entry, registry, name, version);
        self.record((registry, name, version), item.span()?.start + 1, &slot);
        Some(())
    }

    // PDM repeats a release for different extras. Poetry's extras table
    // describes available options instead and does not identify a selection.
    fn toml_slot(
        &self,
        entry: &toml_edit::Table,
        registry: &str,
        name: &str,
        version: &str,
    ) -> String {
        let mut extras: Vec<_> = entry
            .get("extras")
            .and_then(toml_edit::Item::as_array)
            .into_iter()
            .flatten()
            .filter_map(toml_edit::Value::as_str)
            .collect();
        extras.sort_unstable();
        let index = entry
            .get("source")
            .and_then(|s| s.get("registry")?.as_str())
            .unwrap_or_default();
        // Keep identities through upgrades unless concurrent releases need
        // disambiguation. Only the digest of this key enters the archive.
        let multiple = self
            .keys
            .range((registry, name, "")..)
            .take_while(|(r, n, _)| (*r, *n) == (registry, name))
            .nth(1)
            .is_some();
        let release = if multiple { version } else { "" };
        format!("{release}\0{index}\0{}", extras.join(","))
    }
}

// SARIF's default newline sequences and Git diff hunks both require LF.
// A bare CR can delimit YAML scalars but stays on the same diff line.
fn advance(text: &str, mut line: u32, mut column: u32) -> Option<(u32, u32)> {
    for c in text.chars() {
        if c == '\n' {
            line += 1;
            column = 1;
        } else {
            column += u32::try_from(c.len_utf16()).ok()?;
        }
    }
    Some((line, column))
}

// Sorted byte offsets allow one forward pass even for minified files. SARIF
// defaults to UTF-16 code units and the end column is exclusive.
fn locate(source: &str, mut spans: Vec<Span>) -> Option<File> {
    if spans.is_empty() {
        return None;
    }
    spans.sort_unstable_by_key(|s| s.offset);
    let mut subjects = BTreeMap::<_, Vec<_>>::new();
    let (mut cursor, mut line, mut column) = (0, 1_u32, 1_u32);
    for span in spans {
        (line, column) = advance(source.get(cursor..span.offset)?, line, column)?;
        cursor = span.offset;
        let token = source.get(cursor..cursor + span.width)?;
        if token.contains(['\n', '\r']) {
            continue;
        }
        subjects.entry(span.subject).or_default().push(Site {
            line: NonZeroU32::new(line)?,
            column: NonZeroU32::new(column)?,
            width: NonZeroU32::new(token.encode_utf16().count().try_into().ok()?)?,
            slot: span.slot,
        });
    }
    Some(File {
        sha256: digest(source),
        subjects,
    })
}
