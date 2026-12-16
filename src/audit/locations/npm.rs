//! Borrow raw JSON version tokens so repeated values cannot move the location.
use super::Input;
use serde::Deserialize;
use serde_json::value::RawValue;
use std::collections::BTreeMap;

#[derive(Deserialize)]
struct Lock<'a> {
    #[serde(borrow)]
    packages: BTreeMap<String, Entry<'a>>,
}

#[derive(Deserialize)]
struct Entry<'a> {
    name: Option<String>,
    #[serde(borrow)]
    version: Option<&'a RawValue>,
    #[serde(default)]
    link: bool,
}

pub(super) fn packages(input: &mut Input<'_>) -> Option<()> {
    let lock: Lock<'_> = serde_json::from_str(input.source).ok()?;
    for (path, entry) in lock.packages {
        let Some((prefix, installed)) = path.rsplit_once("node_modules/") else {
            continue;
        };
        if entry.link || (!prefix.is_empty() && !prefix.ends_with('/')) {
            continue;
        }
        let Some(raw) = entry.version else { continue };
        let Ok(version) = serde_json::from_str::<&str>(raw.get()) else {
            continue;
        };
        let name = entry.name.as_deref().unwrap_or(installed);
        let offset = input.source.substr_range(version)?.start;
        input.record(("npm", name, version), offset, &path);
    }
    Some(())
}

#[derive(Deserialize)]
struct Bun<'a> {
    #[serde(borrow)]
    packages: BTreeMap<String, Vec<&'a RawValue>>,
}

pub(super) fn bun(input: &mut Input<'_>) -> Option<()> {
    // Whitespace substitution preserves byte offsets into the original upload.
    let mut json = input.source.to_owned();
    json_strip_comments::strip_comments_in_place(&mut json).ok()?;
    let lock: Bun<'_> = serde_json::from_str(&json).ok()?;
    for (path, tuple) in lock.packages {
        let Some(raw) = tuple.first() else { continue };
        let Ok(resolution) = serde_json::from_str::<&str>(raw.get()) else {
            continue;
        };
        let Some((name, version)) = resolution.rsplit_once('@') else {
            continue;
        };
        if !version.starts_with(|c: char| c.is_ascii_digit()) {
            continue;
        }
        input.record(
            ("npm", name, version),
            json.substr_range(version)?.start,
            &path,
        );
    }
    Some(())
}
