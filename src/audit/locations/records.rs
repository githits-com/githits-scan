//! Records whose grammar supplies an exact version together with its owner.
use super::Input;
use serde::Deserialize;
use std::collections::BTreeMap;

#[derive(Deserialize)]
struct Composer<'a> {
    #[serde(borrow)]
    packages: Vec<Package<'a>>,
    #[serde(borrow, rename = "packages-dev")]
    dev: Option<Vec<Package<'a>>>,
}
#[derive(Deserialize)]
struct Package<'a> {
    name: String,
    version: &'a str,
}

pub(super) fn composer(input: &mut Input<'_>) -> Option<()> {
    let lock: Composer<'_> = serde_json::from_str(input.source).ok()?;
    for (scope, entries) in [
        ("runtime", lock.packages),
        ("dev", lock.dev.unwrap_or_default()),
    ] {
        composer_entries(input, scope, entries)?;
    }
    Some(())
}

fn composer_entries(input: &mut Input<'_>, scope: &str, entries: Vec<Package<'_>>) -> Option<()> {
    for entry in entries {
        let version = entry.version;
        let name = entry.name.as_str();
        let version = if input.keys.contains(&("packagist", name, version)) {
            version
        } else {
            version.strip_prefix('v').unwrap_or(version)
        };
        input.record(
            ("packagist", name, version),
            input.source.substr_range(version)?.start,
            scope,
        );
    }
    Some(())
}

#[derive(Deserialize)]
struct Nuget<'a> {
    #[serde(borrow)]
    dependencies: BTreeMap<String, BTreeMap<String, Resolution<'a>>>,
}

#[derive(Deserialize)]
struct Resolution<'a> {
    #[serde(borrow)]
    resolved: Option<&'a str>,
}

pub(super) fn nuget(input: &mut Input<'_>) -> Option<()> {
    let lock: Nuget<'_> = serde_json::from_str(input.source).ok()?;
    for (framework, packages) in lock.dependencies {
        nuget_entries(input, &framework, packages)?;
    }
    Some(())
}

fn nuget_entries(
    input: &mut Input<'_>,
    framework: &str,
    packages: BTreeMap<String, Resolution<'_>>,
) -> Option<()> {
    for (name, entry) in packages {
        let Some(version) = entry.resolved else {
            continue;
        };
        let lower = name.to_ascii_lowercase();
        let name = if input.keys.contains(&("nuget", &name, version)) {
            &name
        } else {
            &lower
        };
        input.record(
            ("nuget", name, version),
            input.source.substr_range(version)?.start,
            framework,
        );
    }
    Some(())
}

pub(super) fn go(input: &mut Input<'_>) -> Option<()> {
    let mut block = false;
    for line in input.source.lines() {
        let code = line.split("//").next()?.trim();
        let mut words = code.split_whitespace();
        let (name, version) = match (words.next(), words.next(), words.next(), words.next()) {
            (Some("require"), Some("("), None, None) => {
                block = true;
                continue;
            }
            (Some(")"), None, None, None) => {
                block = false;
                continue;
            }
            (Some("require"), Some(name), Some(version), None) => (name, version),
            (Some(name), Some(version), None, None) if block => (name, version),
            _ => continue,
        };
        let name = unquote(name);
        let version = unquote(version);
        input.record(
            ("go", name, version),
            input.source.substr_range(version)?.start,
            name,
        );
    }
    Some(())
}

fn unquote(value: &str) -> &str {
    value
        .strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .unwrap_or(value)
}

fn selector_slot(selector: &str) -> String {
    let mut parts: Vec<_> = selector
        .split(", ")
        .map(|part| part.trim_matches('"'))
        .collect();
    parts.sort_unstable();
    parts.join(", ")
}

// A Yarn classic stanza identifies its package by the selector. Modern
// workspaces and aliases can have different identities, so use the explicit
// npm resolution from Yarn Berry instead.
pub(super) fn yarn(input: &mut Input<'_>) -> Option<()> {
    let mut selector = "";
    let mut version = None;
    let mut resolution = None;
    for line in input.source.lines() {
        if !line.starts_with(' ') {
            berry(input, selector, version.take(), resolution.take())?;
            selector = line.strip_suffix(':').unwrap_or_default();
            continue;
        }
        let Some(field) = line.strip_prefix("  ") else {
            continue;
        };
        if let Some(value) = field.strip_prefix("version ") {
            classic(input, selector, value)?;
        } else if let Some(value) = field.strip_prefix("version: ") {
            version = Some(value.trim_matches('"'));
        } else if let Some(value) = field.strip_prefix("resolution: ") {
            resolution = Some(value);
        }
    }
    berry(input, selector, version, resolution)
}

fn classic(input: &mut Input<'_>, selector: &str, value: &str) -> Option<()> {
    let Some(version) = value.strip_prefix('"').and_then(|v| v.strip_suffix('"')) else {
        return Some(());
    };
    let mut names = selector
        .split(", ")
        .map(|s| s.trim_matches('"').rsplit_once('@'));
    let Some(Some((name, range))) = names.next() else {
        return Some(());
    };
    if name.contains("@npm:")
        || range.contains(':')
        || !names.all(|pair| pair.is_some_and(|(n, _)| n == name))
    {
        return Some(());
    }
    input.record(
        ("npm", name, version),
        input.source.substr_range(version)?.start,
        &selector_slot(selector),
    );
    Some(())
}

fn berry(
    input: &mut Input<'_>,
    selector: &str,
    version: Option<&str>,
    resolution: Option<&str>,
) -> Option<()> {
    if let Some((name, resolved)) = resolution.and_then(|v| unquote(v).rsplit_once("@npm:"))
        && let Some(version) = version
        && version == resolved
        && !selector.is_empty()
    {
        input.record(
            ("npm", name, version),
            input.source.substr_range(version)?.start,
            &selector_slot(selector),
        );
    }
    Some(())
}

// Generated Mix locks put each application on one line. The outer Hex
// tuple names the actual package, which can differ from the application.
// Nested tuples describe requirements and must never supply a location.
pub(super) fn mix(input: &mut Input<'_>) -> Option<()> {
    for line in input.source.lines() {
        let Some((app, name, version)) = hex_entry(line.trim()) else {
            continue;
        };
        input.record(
            ("hex", name, version),
            input.source.substr_range(version)?.start,
            app,
        );
    }
    Some(())
}

fn hex_entry(line: &str) -> Option<(&str, &str, &str)> {
    let (app, tuple) = line.strip_prefix('"')?.split_once("\": {:hex, :")?;
    let (name, rest) = tuple.split_once(", \"")?;
    let (version, fields) = rest.split_once("\", ")?;
    let fields = fields
        .strip_suffix(',')
        .unwrap_or(fields)
        .strip_suffix('}')?;
    // A public registry can be the last field or precede the outer checksum.
    let (_, tail) = fields.rsplit_once("], ")?;
    let registry = tail.split(", ").next()?;
    if registry != "\"hexpm\"" || app.contains('"') || name.contains(',') {
        return None;
    }
    Some((app, name, version))
}
