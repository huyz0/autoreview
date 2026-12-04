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
    application_module(path).map(|_| format)
}

pub(super) fn application_module(path: &Path) -> Option<&Path> {
    let mut directory = path.parent()?;
    for component in ["config", "resources", "main", "src"] {
        if component == "config"
            && directory.components().next_back() != Some(Component::Normal(component.as_ref()))
        {
            continue;
        }
        if directory.components().next_back() != Some(Component::Normal(component.as_ref())) {
            return None;
        }
        directory = directory.parent()?;
    }
    Some(directory)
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
