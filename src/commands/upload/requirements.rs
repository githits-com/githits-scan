//! Expand local pip directives against admitted inventory paths only.
//! Package parsing and the distinction between requirements and constraints
//! belong to the service, which receives the unmodified files together.

use super::{Error, Evaluation, Inventory, Plan, Status, api, catalog};
use crate::commands::safe;

pub(super) fn expand(
    plan: &mut Plan,
    inventory: &Inventory,
    evaluation: Option<&Evaluation>,
    path: &str,
    contents: &str,
) -> Result<(), Error> {
    if !catalog::is_requirements(path) && !inventory.python_supplements.contains_key(path) {
        return Ok(());
    }
    // Comments leave the machine too. Never echo a URL or directive.
    if let Some(index) = contents.lines().position(sensitive) {
        return Err(Error::Requirements {
            path: safe(path),
            line: index + 1,
            reason: SENSITIVE,
        });
    }
    let mut logical = String::new();
    for (index, line) in contents.trim_start_matches('\u{feff}').lines().enumerate() {
        if line.trim_start().starts_with('#') {
            continue;
        }
        if let Some(prefix) = line.strip_suffix('\\') {
            logical.push_str(prefix);
            continue;
        }
        logical.push_str(line);
        let invalid = |reason| Error::Requirements {
            path: safe(path),
            line: index + 1,
            reason,
        };
        let link = directive(&logical)
            .map_err(invalid)?
            .map(|target| relative(path, target).ok_or_else(|| invalid(LOCAL)))
            .transpose()?;
        if let Some(target) = link
            && let Some(size) =
                target_size(plan, inventory, evaluation, &target).map_err(invalid)?
        {
            plan.files.insert(target, size);
            api::upload::check_plan(plan.entries())?;
        }
        logical.clear();
    }
    if !logical.is_empty() {
        return Err(Error::Requirements {
            path: safe(path),
            line: contents.lines().count(),
            reason: "unfinished line continuation",
        });
    }
    Ok(())
}

const LOCAL: &str = "use a local requirements or constraints file within the scan root";

const SENSITIVE: &str = "URLs, direct references and environment substitutions may contain credentials; remove them or exclude the project";

fn sensitive(line: &str) -> bool {
    line.contains("://") || line.contains('@') || line.contains("${")
}

fn directive(line: &str) -> Result<Option<&str>, &'static str> {
    if sensitive(line) {
        return Err(SENSITIVE);
    }
    let mut line = line.trim();
    if let Some((at, _)) = line
        .match_indices('#')
        .find(|(at, _)| line[..*at].ends_with(char::is_whitespace))
    {
        line = line[..at].trim_end();
    }
    for option in ["--requirement", "--constraint"] {
        if let Some(rest) = line.strip_prefix(option) {
            let value = rest
                .strip_prefix('=')
                .or_else(|| rest.strip_prefix(char::is_whitespace))
                .ok_or(LOCAL)?;
            return Ok(Some(value.trim()));
        }
    }
    if let Some(rest) = line.strip_prefix("-r").or_else(|| line.strip_prefix("-c")) {
        return Ok(Some(rest.trim()));
    }
    if line.starts_with('-') && !line.starts_with("--hash=") && line != "--require-hashes" {
        return Err("unsupported pip option; exclude this input or use a lockfile");
    }
    Ok(None)
}

fn relative(source: &str, target: &str) -> Option<String> {
    let target = match target.chars().next()? {
        quote @ ('\'' | '"') => target[1..].strip_suffix(quote)?,
        _ if target.contains(char::is_whitespace) => return None,
        _ => target,
    };
    if target.is_empty()
        || target.starts_with(['/', '~', '-'])
        || target.ends_with('/')
        || matches!(target.rsplit('/').next(), Some("." | ".."))
        || target.contains(['*', '#', ':', '\\', '$', '"', '\''])
    {
        return None;
    }
    let mut path = source
        .rsplit_once('/')
        .map_or("", |(dir, _)| dir)
        .to_owned();
    for part in target.split('/') {
        match part {
            "." => (),
            "" => return None,
            ".." if path.is_empty() => return None,
            ".." => path.truncate(path.rfind('/').unwrap_or(0)),
            component if path.is_empty() => path.push_str(component),
            component => {
                path.push('/');
                path.push_str(component);
            }
        }
    }
    Some(path)
}

fn target_size(
    plan: &Plan,
    inventory: &Inventory,
    evaluation: Option<&Evaluation>,
    target: &str,
) -> Result<Option<u64>, &'static str> {
    let candidate = inventory.python_supplements.get(target);
    if plan.files.contains_key(target) && (catalog::is_requirements(target) || candidate.is_some())
    {
        return Ok(None);
    }
    let Some(bytes) = candidate else {
        return Err(
            "linked file is missing, unselected or outside the supported requirements and constraints paths; check the local include",
        );
    };
    if evaluation.and_then(|e| e.status(target)) == Some(Status::Excluded) {
        return Err(
            "linked requirements or constraints file is excluded; check the include and exclusions",
        );
    }
    Ok(Some(*bytes))
}
