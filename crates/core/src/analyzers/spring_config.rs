use std::path::{Component, Path};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Format {
    Properties,
    Yaml,
}

pub(super) fn application_format(path: &Path) -> Option<Format> {
    let format = match path.extension()?.to_str()? {
        "properties" => Format::Properties,
        "yaml" | "yml" => Format::Yaml,
        _ => return None,
    };
    let stem = path.file_stem()?.to_str()?;
    if stem != "application" && stem.strip_prefix("application-").is_none_or(str::is_empty) {
        return None;
    }
    let mut parent = path.components().rev().skip(1).peekable();
    if parent.peek() == Some(&Component::Normal("config".as_ref())) {
        parent.next();
    }
    ["resources", "main", "src"]
        .iter()
        .all(|part| parent.next() == Some(Component::Normal(part.as_ref())))
        .then_some(format)
}

pub(super) fn property(line: &str) -> (&str, &str) {
    let split = line
        .find(|ch| matches!(ch, '=' | ':') || property_space(ch))
        .unwrap_or(line.len());
    let (key, value) = line.split_at(split);
    let value = value.trim_start_matches(property_space);
    let value = value.strip_prefix(['=', ':']).unwrap_or(value);
    (key, value.trim_matches(property_space))
}

pub(super) fn property_space(ch: char) -> bool {
    matches!(ch, ' ' | '\t' | '\u{c}')
}
