use std::path::Path;

use toml_edit::Document;
use tree_sitter::Parser;

use super::{children, text, Declaration, NPM, PYTHON};

#[derive(Clone, Copy)]
pub(super) enum Manifest {
    Npm,
    Python,
}

impl Manifest {
    pub(super) fn from_path(path: &Path) -> Option<Self> {
        match path.file_name()?.to_str()? {
            "package.json" => Some(Self::Npm),
            "pyproject.toml" => Some(Self::Python),
            _ => None,
        }
    }

    pub(super) fn inspect(self, path: &str, source: &str) -> Option<Vec<Declaration>> {
        match self {
            Self::Npm => npm(path, source),
            Self::Python => python(path, source),
        }
    }
}

fn npm(path: &str, source: &str) -> Option<Vec<Declaration>> {
    let _: serde_json::Value = serde_json::from_str(source).ok()?;
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_json::LANGUAGE.into())
        .ok()?;
    let tree = parser.parse(source, None)?;
    let root = tree.root_node();
    if root.has_error() {
        return None;
    }
    let object = children(root).find(|node| node.kind() == "object")?;
    let mut result = Vec::new();
    for group in [
        "dependencies",
        "devDependencies",
        "optionalDependencies",
        "peerDependencies",
    ] {
        let mut sections = children(object)
            .filter(|node| node.kind() == "pair")
            .filter(|pair| {
                pair.child_by_field_name("key")
                    .and_then(|key| json_string(key, source))
                    .as_deref()
                    == Some(group)
            });
        let Some(section) = sections.next() else {
            continue;
        };
        if sections.next().is_some() {
            return None;
        }
        let values = section.child_by_field_name("value")?;
        if values.kind() != "object" {
            return None;
        }
        let mut seen = std::collections::HashSet::new();
        for pair in children(values).filter(|node| node.kind() == "pair") {
            let key = pair.child_by_field_name("key")?;
            let package = json_string(key, source)?;
            if !seen.insert(package.clone()) {
                return None;
            }
            let Some((package, family)) = NPM.iter().copied().find(|(name, _)| *name == package)
            else {
                continue;
            };
            let Some(version) = pair
                .child_by_field_name("value")
                .and_then(|value| json_string(value, source))
            else {
                continue;
            };
            if registry_version(&version) {
                result.push(Declaration::new(
                    path,
                    "npm",
                    family,
                    package.to_owned(),
                    group.to_owned(),
                    key.start_position().row + 1,
                ));
            }
        }
    }
    Some(result)
}

fn json_string(node: tree_sitter::Node<'_>, source: &str) -> Option<String> {
    (node.kind() == "string")
        .then(|| serde_json::from_str::<String>(text(node, source)).ok())
        .flatten()
}

fn registry_version(value: &str) -> bool {
    !value.trim().is_empty()
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'.' | b'-' | b'+' | b'*' | b'<' | b'>' | b'=' | b'^' | b'~' | b'|' | b' '
                )
        })
}

fn python(path: &str, source: &str) -> Option<Vec<Declaration>> {
    let project = Document::parse(source).ok()?;
    let Some(project) = project.get("project") else {
        return Some(Vec::new());
    };
    let project = project.as_table_like()?;
    let mut result = Vec::new();
    if let Some(dependencies) = project.get("dependencies") {
        add_python(
            path,
            source,
            "dependencies",
            dependencies.as_array()?,
            &mut result,
        );
    }
    if let Some(optional) = project.get("optional-dependencies") {
        for (group, dependencies) in optional.as_table_like()?.iter() {
            add_python(
                path,
                source,
                &format!("optional-dependencies.{group}"),
                dependencies.as_array()?,
                &mut result,
            );
        }
    }
    Some(result)
}

fn add_python(
    path: &str,
    source: &str,
    group: &str,
    dependencies: &toml_edit::Array,
    result: &mut Vec<Declaration>,
) {
    for dependency in dependencies.iter() {
        let Some((name, span)) = dependency
            .as_str()
            .and_then(distribution)
            .zip(dependency.span())
        else {
            continue;
        };
        let Some((package, family)) = PYTHON
            .iter()
            .find(|(package, _)| normalize_distribution(package) == name)
        else {
            continue;
        };
        let line = source.as_bytes()[..span.start]
            .iter()
            .filter(|byte| **byte == b'\n')
            .count()
            + 1;
        result.push(Declaration::new(
            path,
            "python",
            family,
            normalize_distribution(package),
            group.to_owned(),
            line,
        ));
    }
}

fn distribution(requirement: &str) -> Option<String> {
    let requirement = requirement.split(';').next()?.trim();
    let name_end = requirement
        .bytes()
        .position(|byte| !(byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')))
        .unwrap_or(requirement.len());
    let (name, rest) = requirement.split_at(name_end);
    if !name.as_bytes().first()?.is_ascii_alphanumeric()
        || !name.as_bytes().last()?.is_ascii_alphanumeric()
    {
        return None;
    }
    let rest = rest.trim_start();
    let rest = if let Some(extras) = rest.strip_prefix('[') {
        let (extras, remaining) = extras.split_once(']')?;
        if !extras.split(',').all(|value| {
            let name = value.trim();
            !name.is_empty()
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        }) {
            return None;
        }
        remaining.trim()
    } else {
        rest
    };
    let versions = rest
        .strip_prefix('(')
        .and_then(|value| value.strip_suffix(')'))
        .map_or(rest, str::trim);
    let known_versions = versions.is_empty()
        || versions.split(',').all(|value| {
            let value = value.trim();
            let version = ["===", "==", "<=", ">=", "!=", "~=", "<", ">"]
                .iter()
                .find_map(|operator| value.strip_prefix(operator))
                .map_or("", str::trim);
            !version.is_empty()
                && version.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric()
                        || matches!(byte, b'.' | b'!' | b'*' | b'_' | b'+' | b'-')
                })
        });
    known_versions.then(|| normalize_distribution(name))
}

fn normalize_distribution(name: &str) -> String {
    name.split(['.', '_', '-'])
        .filter(|part| !part.is_empty())
        .map(str::to_ascii_lowercase)
        .collect::<Vec<_>>()
        .join("-")
}
