use serde::Serialize;
use tree_sitter::Node;

use super::{children, descendants, text};

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FrameworkUse {
    pub path: String,
    pub line: usize,
    pub detector_id: &'static str,
    pub family: &'static str,
    pub module: &'static str,
    pub symbol: &'static str,
}

pub(super) fn dart_imports<'tree>(root: Node<'tree>, source: &str) -> Vec<(Node<'tree>, String)> {
    descendants(root)
        .filter(|node| node.kind() == "import_specification")
        .filter_map(|node| {
            let mut uri = node.child_by_field_name("uri")?;
            if uri.kind() == "configurable_uri" {
                let mut choices = children(uri).filter(|child| !child.is_extra());
                uri = choices.next()?;
                // A conditional import can select a different package at runtime.
                if choices.next().is_some() {
                    return None;
                }
            }
            let literal = children(uri).find(|child| child.kind() == "string_literal")?;
            let raw = text(literal, source);
            let quote = raw.chars().next()?;
            if !matches!(quote, '\'' | '"') {
                return None;
            }
            let value = raw.strip_prefix(quote)?.strip_suffix(quote)?;
            (!value.contains(['\\', '$', '\n', '\r'])).then(|| (node, value.to_owned()))
        })
        .collect()
}

pub(super) fn swift_imports<'tree>(root: Node<'tree>, source: &str) -> Vec<(Node<'tree>, String)> {
    children(root)
        .filter(|node| node.kind() == "import_declaration")
        .filter_map(|node| {
            let module = children(node).find(|child| child.kind() == "identifier")?;
            let path = children(module)
                .filter(|part| part.kind() == "simple_identifier")
                .map(|part| text(part, source).trim_matches('`'))
                .collect::<Vec<_>>()
                .join(".");
            Some((node, path))
        })
        .collect()
}

pub(super) fn framework_uses(path: &str, root: Node<'_>, source: &str) -> Vec<FrameworkUse> {
    let imports = swift_imports(root, source);
    if imports.is_empty() {
        return Vec::new();
    }
    [
        ("Vision", "VNCoreMLModel", "apple-core-ml"),
        ("CoreML", "MLModelConfiguration", "apple-core-ml"),
        ("GoogleGenerativeAI", "GenerativeModel", "gemini"),
    ]
    .into_iter()
    .filter(|(module, symbol, _)| {
        imports
            .iter()
            .any(|(_, target)| target == module || target.split_once('.') == Some((module, symbol)))
            && !descendants(root).any(|node| swift_declares(node, symbol, source))
    })
    .flat_map(|(module, symbol, family)| {
        descendants(root).filter_map(move |node| {
            if node.kind() != "call_expression" {
                return None;
            }
            let target = children(node).find(|child| !child.is_extra())?;
            (target.kind() == "simple_identifier" && text(target, source) == symbol).then(|| {
                FrameworkUse {
                    path: path.to_owned(),
                    line: node.start_position().row + 1,
                    detector_id: "ai-sdk-swift-framework-inventory",
                    family,
                    module,
                    symbol,
                }
            })
        })
    })
    .collect()
}

fn swift_declares(node: Node<'_>, symbol: &str, source: &str) -> bool {
    match node.kind() {
        "class_declaration"
        | "function_declaration"
        | "typealias_declaration"
        | "protocol_declaration"
        | "parameter" => node
            .child_by_field_name("name")
            .is_some_and(|name| text(name, source).trim_matches('`') == symbol),
        "pattern" => children(node).any(|name| {
            name.kind() == "simple_identifier" && text(name, source).trim_matches('`') == symbol
        }),
        _ => false,
    }
}
