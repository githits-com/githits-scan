//! Shared CycloneDX scalar and property access for policy and audit readers.
use serde_json::Value;

pub(crate) fn string<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value.get(key).and_then(Value::as_str)
}

/// A named entry of a CycloneDX `properties` array.
pub(crate) fn property<'a>(value: &'a Value, name: &str) -> Option<&'a str> {
    property_values(value, name).next().flatten()
}

// Keep non-string values in the iterator so callers can distinguish a malformed
// property from an absent one, including when a second occurrence is malformed.
pub(crate) fn property_values<'a>(
    value: &'a Value,
    name: &str,
) -> impl Iterator<Item = Option<&'a str>> {
    value
        .get("properties")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(move |property| string(property, "name") == Some(name))
        .map(|property| string(property, "value"))
}

/// A project whose dependencies were not fully resolved in the inventory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unresolved {
    /// The manifest path, relative to the scanned directory.
    pub path: String,
    /// The resolution status the service reported, such as `partial`.
    pub status: String,
    /// Distinct diagnostic reasons, such as `unsupported_ecosystem`.
    pub reasons: Vec<String>,
}

/// Projects whose `githits:resolutions` status is anything but `complete`. A
/// resolutions property that cannot be read is malformed: treating it as
/// absent would let unresolved dependencies pass unseen.
pub(crate) fn unresolved(document: &Value) -> Result<Vec<Unresolved>, &'static str> {
    let mut projects = Vec::new();
    for text in property_values(document, "githits:resolutions") {
        projects.extend(resolutions(
            text.ok_or("invalid project resolution property")?,
        )?);
    }
    projects.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(projects)
}
fn resolutions(text: &str) -> Result<Vec<Unresolved>, &'static str> {
    let malformed = "`githits:resolutions` is not a list of resolutions";
    let entries: Vec<Value> = serde_json::from_str(text).map_err(|_| malformed)?;
    let mut unresolved = Vec::new();
    for entry in &entries {
        let (Some(path), Some(status)) = (string(entry, "path"), string(entry, "status")) else {
            return Err(malformed);
        };
        if status == "complete" {
            continue;
        }
        let mut reasons: Vec<String> = entry
            .get("diagnostics")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or_default()
            .iter()
            .filter_map(|diagnostic| string(diagnostic, "reason").map(str::to_owned))
            .collect();
        reasons.sort();
        reasons.dedup();
        unresolved.push(Unresolved {
            path: path.to_owned(),
            status: status.to_owned(),
            reasons,
        });
    }

    Ok(unresolved)
}
