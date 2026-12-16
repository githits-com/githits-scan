//! Consume only the relevant YAML collections. Reject aliases, duplicate keys
//! and ambiguous streams instead of assigning another node's source span.
use super::{Input, Span, digest};
use crate::api::audit::components::{Components, Observation};
use saphyr_parser::{Event, Parser};
use std::collections::{BTreeMap, BTreeSet};

type Node<'a> = (Event<'a>, usize);
type Events<'a, 'b> = dyn Iterator<Item = Option<Node<'a>>> + 'b;

fn events(source: &str) -> impl Iterator<Item = Option<Node<'_>>> {
    let mut chars = source.char_indices().peekable();
    let mut index = 0;
    Parser::new_from_str(source).map(move |next| {
        let (event, span) = next.ok()?;
        if !matches!(event, Event::Scalar(..)) {
            return Some((event, 0));
        }
        let start = span.start.index();
        for _ in index..start {
            chars.next()?;
        }
        index = start;
        Some((event, chars.peek()?.0))
    })
}

fn section<'a>(
    events: &mut Events<'a, '_>,
    name: &str,
    mut visit: impl FnMut(&mut Events<'a, '_>) -> Option<()>,
) -> Option<()> {
    let (Event::StreamStart, _) = events.next()?? else {
        return None;
    };
    let (Event::DocumentStart(_), _) = events.next()?? else {
        return None;
    };
    let (Event::MappingStart(..), _) = events.next()?? else {
        return None;
    };
    let mut seen = false;
    while let Key::Field(key, _) = next_key(events)? {
        if key == name && seen {
            return None;
        }
        if key == name {
            seen = true;
            visit(events)?;
        } else {
            skip(events)?;
        }
    }
    let (Event::DocumentEnd, _) = events.next()?? else {
        return None;
    };
    let (Event::StreamEnd, _) = events.next()?? else {
        return None;
    };
    Some(())
}

enum Key {
    Field(String, usize),
    End,
}

fn next_key(events: &mut Events<'_, '_>) -> Option<Key> {
    match events.next()?? {
        (Event::MappingEnd, _) => Some(Key::End),
        (Event::Scalar(key, _, 0, None), offset) => Some(Key::Field(key.into_owned(), offset)),
        _ => None,
    }
}

fn skip(events: &mut Events<'_, '_>) -> Option<()> {
    let mut depth = 0;
    loop {
        match events.next()??.0 {
            Event::SequenceStart(..) | Event::MappingStart(..) => depth += 1,
            Event::SequenceEnd | Event::MappingEnd => depth -= 1,
            Event::Scalar(..) => {}
            _ => return None,
        }
        if depth == 0 {
            return Some(());
        }
    }
}

fn literal(source: &str, offset: usize, value: &str) -> Option<usize> {
    let s = source.get(offset..)?;
    let start = offset + usize::from(s.starts_with(['\'', '"']));
    source.get(start..)?.starts_with(value).then_some(start)
}

pub(super) fn pnpm(input: &mut Input<'_>) -> Option<()> {
    // pnpm can prepend a package-manager environment, delimited by two
    // explicit document starts. Only the project document supplies sites.
    let mut lines = input.source.split_inclusive('\n');
    let marker = |line: &str| matches!(line, "---\n" | "---\r\n");
    let base = if let Some(first) = lines.next()
        && marker(first.trim_start_matches('\u{feff}'))
        && let Some(boundary) = lines.find(|line| marker(line))
    {
        input.source.substr_range(boundary)?.end
    } else {
        0
    };
    let stream = events(&input.source[base..]);
    let mut original = stream.map(|node| node.map(|(event, offset)| (event, base + offset)));
    section(&mut original, "packages", |items| package_map(items, input))
}

fn package_map(items: &mut Events<'_, '_>, input: &mut Input<'_>) -> Option<()> {
    let (Event::MappingStart(..), _) = items.next()?? else {
        return None;
    };
    let mut seen = BTreeSet::new();
    while let Key::Field(key, offset) = next_key(items)? {
        skip(items)?;
        let id = key.strip_prefix('/').unwrap_or(&key);
        let coord = id.split('(').next()?;
        if let Some((name, version)) = coord.rsplit_once('@')
            && !name.is_empty()
            && version.starts_with(|c: char| c.is_ascii_digit())
        {
            let start =
                literal(input.source, offset, &key)? + key.len() - id.len() + name.len() + 1;
            input.record(("npm", name, version), start, &key);
        }
        if !seen.insert(key) {
            return None;
        }
    }
    Some(())
}

pub(super) fn components(source: &str, data: &Components) -> Option<Vec<Span>> {
    let mut rows = BTreeMap::new();
    for row in &data.rows {
        if rows.insert(&row.observation.id, &row.observation).is_some() {
            return None;
        }
    }
    let mut spans = Vec::new();
    section(&mut events(source), "components", |items| {
        component_list(items, source, &rows, &mut spans)
    })?;
    Some(spans)
}

fn component_list(
    items: &mut Events<'_, '_>,
    source: &str,
    rows: &BTreeMap<&String, &Observation>,
    spans: &mut Vec<Span>,
) -> Option<()> {
    let mut ids = BTreeSet::new();
    let (Event::SequenceStart(..), _) = items.next()?? else {
        return None;
    };
    loop {
        match items.next()??.0 {
            Event::SequenceEnd => return Some(()),
            Event::MappingStart(0, None) => {}
            _ => return None,
        }
        let fields = fields(items)?;
        let id = fields.get("id")?.0.to_string();
        if !ids.insert(id.clone()) {
            return None;
        }
        let Some(row) = rows.get(&id) else { continue };

        if let Some(span) = component(source, &fields, row) {
            spans.push(span);
        }
    }
}

type Fields<'a> = BTreeMap<String, (std::borrow::Cow<'a, str>, usize)>;
fn fields<'a>(items: &mut Events<'a, '_>) -> Option<Fields<'a>> {
    let mut fields = BTreeMap::new();
    while let Key::Field(key, _) = next_key(items)? {
        let (Event::Scalar(value, _, 0, None), offset) = items.next()?? else {
            return None;
        };
        if fields.insert(key, (value, offset)).is_some() {
            return None;
        }
    }
    Some(fields)
}

fn component(source: &str, fields: &Fields<'_>, row: &Observation) -> Option<Span> {
    let target = fields.get("target")?;
    if target.0 != row.target
        || fields.get("kind").map(|v| v.0.as_ref()) != row.kind.as_deref()
        || fields.get("path").map(|v| v.0.as_ref()) != row.path.as_deref()
        || fields
            .get("version")
            .is_some_and(|v| Some(v.0.as_ref()) != row.version.as_deref())
    {
        return None;
    }
    let (value, start) = fields.get("version").unwrap_or(target);
    Some(Span {
        subject: row.id.clone(),
        offset: literal(source, *start, value)?,
        width: value.len(),
        slot: digest(&row.id),
    })
}
