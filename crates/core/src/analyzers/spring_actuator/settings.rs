use std::collections::BTreeMap;

use crate::analyzers::{
    marked_yaml::{self, Aliases, Resolved, Unresolved},
    spring_config::{Format, property, property_space},
};

pub(super) struct Setting {
    pub(super) values: Option<Vec<String>>,
    pub(super) start: u32,
    pub(super) end: u32,
    pub(super) linked: Vec<u32>,
}

impl Setting {
    pub(super) fn scalar(&self) -> Option<&str> {
        let [value] = self.values.as_deref()? else {
            return None;
        };
        (!value.contains("${")).then_some(value)
    }

    pub(super) fn endpoints(&self) -> Option<Vec<String>> {
        self.values
            .as_ref()?
            .iter()
            .flat_map(|part| part.split(','))
            .map(|name| {
                let name = name.trim();
                (name == "*"
                    || name
                        .bytes()
                        .all(|ch| ch.is_ascii_alphanumeric() || ch == b'-'))
                .then(|| name.to_ascii_lowercase())
            })
            .filter(|name| !matches!(name, Some(value) if value.is_empty()))
            .collect()
    }
}

pub(super) type Document = BTreeMap<String, Setting>;

pub(super) fn parse(source: &str, format: Format, keys: &[String]) -> Vec<Document> {
    match format {
        Format::Yaml => marked_yaml::documents(source)
            .collect::<Result<Vec<_>, _>>()
            .map(|roots| {
                roots
                    .iter()
                    .map(|root| yaml_document(root, keys))
                    .collect::<Option<Vec<_>>>()
                    .unwrap_or_default()
            })
            .unwrap_or_default(),
        Format::Properties => properties(source, keys).unwrap_or_default(),
    }
}

fn yaml_document(root: &marked_yaml::Node, keys: &[String]) -> Option<Document> {
    let aliases = Aliases::new(root);
    let mut doc = Document::new();
    for key in keys {
        let value = yaml_setting(&aliases, Resolved::new(root), key).ok()?;
        let Some(value) = value else {
            continue;
        };
        let node = value.node;
        let mut linked = Vec::new();
        let values = if node.is_sequence() {
            node.sequence()
                .iter()
                .map(|item| {
                    let resolved = aliases.resolve(Resolved::new(item)).ok()?;
                    if !resolved.evidence.is_empty() {
                        linked.push(resolved.node.line);
                    }
                    yaml_text(resolved.node)
                })
                .collect()
        } else {
            yaml_text(node).map(|text| vec![text])
        };
        // Retain the concrete key as the anchor when its value comes from an alias.
        let start = value
            .evidence
            .last()
            .map_or(node.line, |evidence| evidence.line);
        linked.extend(value.evidence.iter().map(|evidence| evidence.line));
        linked.push(node.line);
        let end = if start <= node.line {
            node.end_line
        } else {
            start
        };
        doc.insert(
            key.clone(),
            Setting {
                values,
                start,
                end,
                linked,
            },
        );
    }
    Some(doc)
}

fn yaml_text(node: &marked_yaml::Node) -> Option<String> {
    (!node.is_null())
        .then(|| node.text().map(str::to_owned))
        .flatten()
}

fn yaml_setting<'a>(
    aliases: &Aliases<'a>,
    parent: Resolved<'a>,
    full: &str,
) -> Result<Option<Resolved<'a>>, Unresolved> {
    if !parent.node.is_mapping() {
        return Ok(None);
    }
    let mut result = yaml_field(aliases, parent.clone(), full)?;
    for (split, _) in full.match_indices('.') {
        let Some(prefix) = yaml_field(aliases, parent.clone(), &full[..split])? else {
            continue;
        };
        if let Some(value) = yaml_setting(aliases, prefix, &full[split + 1..])? {
            if result.replace(value).is_some() {
                return Err(Unresolved);
            }
        }
    }
    Ok(result)
}

fn yaml_field<'a>(
    aliases: &Aliases<'a>,
    parent: Resolved<'a>,
    name: &str,
) -> Result<Option<Resolved<'a>>, Unresolved> {
    let expected = relaxed(name);
    let resolved = aliases.resolve(parent)?;
    let mut alternative_names = resolved.node.fields().iter().filter_map(|(key, _)| {
        let spelling = key.text()?;
        (spelling != name && relaxed(spelling) == expected).then_some(spelling)
    });
    let exact = aliases.field(resolved.clone(), name)?;
    let Some(alternative) = alternative_names.next() else {
        return Ok(exact);
    };
    if exact.is_some() || alternative_names.next().is_some() {
        return Err(Unresolved);
    }
    aliases.field(resolved, alternative)
}

fn relaxed(name: &str) -> String {
    name.chars()
        .filter(|ch| !matches!(ch, '-' | '_'))
        .map(|ch| ch.to_ascii_lowercase())
        .collect()
}

#[derive(Default)]
struct PropertyGroup {
    spelling: String,
    entries: BTreeMap<Option<usize>, Setting>,
}

impl PropertyGroup {
    fn setting(mut self) -> Option<Setting> {
        if self.entries.len() == 1 && self.entries.contains_key(&None) {
            return self.entries.remove(&None);
        }
        let start = self.entries.values().map(|value| value.start).min()?;
        let mut linked = Vec::with_capacity(self.entries.len());
        let mut values = Vec::with_capacity(self.entries.len());
        let mut consecutive = true;
        for (expected, (actual, setting)) in self.entries.into_iter().enumerate() {
            consecutive &= actual == Some(expected);
            linked.extend(setting.start..=setting.end);
            if let Some(entries) = setting.values {
                values.extend(entries);
            } else {
                consecutive = false;
            }
        }
        Some(Setting {
            values: consecutive.then_some(values),
            start,
            end: start,
            linked,
        })
    }
}

fn properties(source: &str, keys: &[String]) -> Option<Vec<Document>> {
    let mut result = Vec::new();
    let mut doc = BTreeMap::<String, PropertyGroup>::new();
    let canonical: BTreeMap<_, _> = keys.iter().map(|key| (relaxed(key), key)).collect();
    let mut lines = source.trim_start_matches('\u{feff}').lines().enumerate();
    while let Some((start, text)) = lines.next() {
        if matches!(text, "#---" | "!---") {
            result.push(property_document(std::mem::take(&mut doc)));
            continue;
        }
        let text = text.trim_start_matches(property_space);
        if text.is_empty() || text.starts_with(['#', '!']) {
            continue;
        }
        let mut end = start;
        let mut logical = text.to_owned();
        while logical
            .bytes()
            .rev()
            .take_while(|byte| *byte == b'\\')
            .count()
            % 2
            == 1
        {
            logical.pop();
            if let Some((index, continuation)) = lines.next() {
                logical.push_str(continuation.trim_start_matches(property_space));
                end = index;
            } else {
                break;
            }
        }
        let (key, value) = property(&logical);
        if key.contains('\\') {
            return None;
        }
        let (base, index) = key
            .split_once('[')
            .map_or((key, None), |(base, index)| (base, Some(index)));
        let Some(&key) = canonical.get(&relaxed(base)) else {
            continue;
        };
        let index = match index {
            Some(index) => Some(index.strip_suffix(']')?.parse().ok()?),
            None => None,
        };
        let group = doc.entry(key.clone()).or_default();
        if !group.spelling.is_empty() && group.spelling != base {
            return None;
        }
        group.spelling = base.into();
        let values = (!value.contains('\\')).then(|| vec![value.to_owned()]);
        group.entries.insert(
            index,
            Setting {
                values,
                start: start as u32 + 1,
                end: end as u32 + 1,
                linked: Vec::new(),
            },
        );
    }
    result.push(property_document(doc));
    Some(result)
}

fn property_document(groups: BTreeMap<String, PropertyGroup>) -> Document {
    groups
        .into_iter()
        .filter_map(|(key, group)| Some((key, group.setting()?)))
        .collect()
}
