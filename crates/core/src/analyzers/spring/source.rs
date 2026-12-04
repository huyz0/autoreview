use std::collections::{BTreeMap, BTreeSet};

use anyhow::Context;
use yaml_rust2::parser::{Event, MarkedEventReceiver, Parser};
use yaml_rust2::scanner::Marker;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Origin {
    pub path: String,
    pub line: u32,
}

#[derive(Clone, Debug)]
pub(super) struct Property {
    pub value: String,
    pub origin: Origin,
}

#[derive(Default)]
pub(super) struct Document {
    pub properties: BTreeMap<String, Property>,
    pub duplicates: Vec<(String, Origin)>,
}

impl Document {
    fn insert(&mut self, key: String, value: String, path: &str, line: u32) {
        let origin = Origin {
            path: path.to_owned(),
            line,
        };
        if self
            .properties
            .insert(
                key.clone(),
                Property {
                    value,
                    origin: origin.clone(),
                },
            )
            .is_some()
        {
            self.duplicates.push((key, origin));
        }
    }
}

pub(super) fn parse(path: &str, text: &str) -> anyhow::Result<Vec<Document>> {
    if path.ends_with(".properties") {
        return Ok(parse_properties(path, text));
    }
    let mut events = Events::default();
    Parser::new_from_str(text)
        .load(&mut events, true)
        .context("invalid YAML")?;
    let mut input = events.0.into_iter().peekable();
    let mut documents = Vec::new();
    while let Some((event, _)) = input.next() {
        if event != Event::DocumentStart {
            continue;
        }
        let mut document = Document::default();
        let mut keys = BTreeSet::new();
        flatten(&mut input, path, "", &mut document, &mut keys, 0)?;
        documents.push(document);
    }
    Ok(documents)
}

#[derive(Default)]
struct Events(Vec<(Event, Marker)>);

impl MarkedEventReceiver for Events {
    fn on_event(&mut self, event: Event, marker: Marker) {
        self.0.push((event, marker));
    }
}

fn flatten(
    input: &mut std::iter::Peekable<impl Iterator<Item = (Event, Marker)>>,
    path: &str,
    prefix: &str,
    document: &mut Document,
    keys: &mut BTreeSet<String>,
    depth: usize,
) -> anyhow::Result<()> {
    anyhow::ensure!(depth < 32, "YAML nesting exceeds the review limit");
    let (event, marker) = input.next().context("unexpected end of YAML document")?;
    match event {
        Event::MappingStart(_, _) => {
            while !matches!(input.peek(), Some((Event::MappingEnd, _))) {
                let Some((Event::Scalar(key, _, _, _), key_marker)) = input.next() else {
                    anyhow::bail!("complex YAML keys are outside the supported config subset");
                };
                anyhow::ensure!(
                    key != "<<",
                    "YAML merge keys are outside the supported config subset"
                );
                let key = if prefix.is_empty() {
                    key
                } else {
                    format!("{prefix}.{key}")
                };
                if !keys.insert(key.clone()) {
                    document.duplicates.push((
                        key.clone(),
                        Origin {
                            path: path.to_owned(),
                            line: key_marker.line() as u32,
                        },
                    ));
                }
                flatten(input, path, &key, document, keys, depth + 1)?;
            }
            input.next();
        }
        Event::SequenceStart(_, _) => {
            anyhow::ensure!(
                !prefix.is_empty(),
                "expected a YAML mapping at the document root"
            );
            let mut index = 0;
            while !matches!(input.peek(), Some((Event::SequenceEnd, _))) {
                flatten(
                    input,
                    path,
                    &format!("{prefix}[{index}]"),
                    document,
                    keys,
                    depth + 1,
                )?;
                index += 1;
            }
            if index == 0 {
                document.properties.insert(
                    prefix.to_owned(),
                    Property {
                        value: String::new(),
                        origin: Origin {
                            path: path.to_owned(),
                            line: marker.line() as u32,
                        },
                    },
                );
            }
            input.next();
        }
        Event::Scalar(value, _, _, _) if !prefix.is_empty() => {
            document.properties.insert(
                prefix.to_owned(),
                Property {
                    value,
                    origin: Origin {
                        path: path.to_owned(),
                        line: marker.line() as u32,
                    },
                },
            );
        }
        Event::Scalar(value, _, _, _) if value.is_empty() => {}
        _ => anyhow::bail!("YAML aliases or unsupported config document structure"),
    }
    Ok(())
}

fn parse_properties(path: &str, text: &str) -> Vec<Document> {
    let mut documents = vec![Document::default()];
    let mut pending = String::new();
    let mut start = 0;
    for (index, raw) in text.lines().enumerate() {
        let line = raw.trim_start_matches([' ', '\t', '\x0c']);
        if pending.is_empty() {
            if line == "#---" || line == "!---" {
                documents.push(Document::default());
                continue;
            }
            if line.is_empty() || line.starts_with(['#', '!']) {
                continue;
            }
            start = (index + 1) as u32;
        }
        pending.push_str(line);
        if pending
            .bytes()
            .rev()
            .take_while(|byte| *byte == b'\\')
            .count()
            % 2
            == 1
        {
            pending.pop();
            continue;
        }
        insert_property(documents.last_mut().unwrap(), path, &pending, start);
        pending.clear();
    }
    if !pending.is_empty() {
        insert_property(documents.last_mut().unwrap(), path, &pending, start);
    }
    documents
}

fn insert_property(document: &mut Document, path: &str, line: &str, start: u32) {
    let mut escaped = false;
    let separator = line
        .char_indices()
        .find_map(|(index, ch)| {
            if escaped {
                escaped = false;
                return None;
            }
            escaped = ch == '\\';
            matches!(ch, '=' | ':' | ' ' | '\t' | '\x0c').then_some(index)
        })
        .unwrap_or(line.len());
    let value = line[separator..].trim_start_matches([' ', '\t', '\x0c']);
    let value = value
        .strip_prefix(['=', ':'])
        .unwrap_or(value)
        .trim_start_matches([' ', '\t', '\x0c']);
    document.insert(unescape(&line[..separator]), unescape(value), path, start);
}

fn unescape(text: &str) -> String {
    let mut result = String::new();
    let mut chars = text.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            result.push(ch);
            continue;
        }
        match chars.next() {
            Some('n') => result.push('\n'),
            Some('r') => result.push('\r'),
            Some('t') => result.push('\t'),
            Some('f') => result.push('\x0c'),
            Some('u') => {
                let hex: String = chars.by_ref().take(4).collect();
                match u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32) {
                    Some(decoded) if hex.len() == 4 => result.push(decoded),
                    _ => result.push_str(&format!("\\u{hex}")),
                }
            }
            Some(other) => result.push(other),
            None => break,
        }
    }
    result
}
