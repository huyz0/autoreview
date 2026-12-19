use crate::lower::site::{children, identifier};
use std::collections::BTreeSet;
use tree_sitter::Node;

pub(super) struct Export {
    pub(super) name: String,
    pub(super) owner: Option<String>,
    pub(super) visible: bool,
    pub(super) default: bool,
}

pub(super) fn export(node: Node<'_>, source: &[u8], name: String) -> Export {
    let parent = node.parent();
    let owner = rust_associated_owner(node, source).or_else(|| {
        parent
            .filter(|parent| matches!(parent.kind(), "class_body" | "interface_body" | "enum_body"))
            .and_then(|parent| parent.parent())
            .and_then(|parent| parent.child_by_field_name("name"))
            .and_then(|name| name.utf8_text(source).ok())
            .map(str::to_owned)
    });
    let visible = is_visible(node, source, &name, owner.is_some());
    let default = parent.is_some_and(|parent| {
        parent.kind() == "export_statement"
            && parent
                .children(&mut parent.walk())
                .any(|node| node.kind() == "default")
    });
    Export {
        name,
        owner,
        visible,
        default,
    }
}

fn is_visible(node: Node<'_>, source: &[u8], name: &str, associated: bool) -> bool {
    if node.kind() == "function_item" {
        return rust_function_visible(node, source, associated);
    }
    let parent = node.parent();
    let signature = node
        .child_by_field_name("name")
        .and_then(|name| source.get(node.start_byte()..name.start_byte()))
        .unwrap_or_default();
    let has = |expected: &[u8]| {
        signature
            .split(|byte| !byte.is_ascii_alphanumeric())
            .any(|word| word == expected)
    };
    match node.kind() {
        "method_declaration" => has(b"static") && !has(b"private"),
        "arrow_function" | "function_expression" => web_value_visible(parent),
        _ if parent.is_some_and(|parent| parent.kind() == "export_statement") => true,
        _ if node
            .child_by_field_name("parameters")
            .is_some_and(|params| params.kind() == "parameter_list") =>
        {
            name.chars().next().is_some_and(char::is_uppercase)
        }
        _ => parent.is_some_and(|parent| parent.kind() != "program") && !has(b"private"),
    }
}

fn rust_function_visible(node: Node<'_>, source: &[u8], associated: bool) -> bool {
    let visibility = children(node)
        .find(|child| child.kind() == "visibility_modifier")
        .and_then(|visibility| visibility.utf8_text(source).ok());
    // Rust checks privacy at compile time: a call that compiles can only
    // name an associated function it may see, so any visibility will do.
    associated || visibility.is_some()
}

fn web_value_visible(parent: Option<Node<'_>>) -> bool {
    parent.is_some_and(|parent| {
        parent.kind() == "export_statement"
            || (parent.kind() == "variable_declarator"
                && parent
                    .parent()
                    .and_then(|node| node.parent())
                    .is_some_and(|node| node.kind() == "export_statement"))
    })
}

pub(super) fn candidate(node: Node<'_>, source: &[u8]) -> Option<String> {
    if matches!(node.kind(), "arrow_function" | "function_expression") {
        return web_binding_name(node, source);
    }
    let owner = node.parent()?;
    let local_owner = match node.kind() {
        "method_declaration" => {
            matches!(owner.kind(), "class_body" | "interface_body" | "enum_body")
        }
        "function_declaration" => matches!(
            owner.kind(),
            "source_file" | "program" | "export_statement" | "class_body"
        ),
        "function_item" => {
            owner.kind() == "source_file" || rust_associated_owner(node, source).is_some()
        }
        _ => false,
    };
    if !local_owner
        || node.has_error()
        || children(node).any(|child| child.kind() == "receiver_type")
    {
        return None;
    }
    let name = node.child_by_field_name("name")?;
    let signature = source.get(node.start_byte()..name.start_byte())?;
    if signature
        .split(|byte| !byte.is_ascii_alphanumeric())
        .any(|word| word == b"async" || word == b"suspend")
    {
        return None;
    }
    Some(name.utf8_text(source).ok()?.to_owned())
}

// Only unconditional inherent methods of a simple local type are candidates.
// Trait dispatch, generic implementations and conditional declarations need
// additional type and configuration evidence before they can be resolved.
fn rust_associated_owner(node: Node<'_>, source: &[u8]) -> Option<String> {
    if node.kind() != "function_item"
        || has_conditional_attributes(node, source)
        || node.child_by_field_name("type_parameters").is_some()
    {
        return None;
    }
    let body = node
        .parent()
        .filter(|parent| parent.kind() == "declaration_list")?;
    let implementation = body
        .parent()
        .filter(|parent| parent.kind() == "impl_item")?;
    if implementation.parent()?.kind() != "source_file"
        || implementation.child_by_field_name("trait").is_some()
        || implementation
            .child_by_field_name("type_parameters")
            .is_some()
        || has_conditional_attributes(implementation, source)
        || children(implementation).any(|child| child.kind() == "where_clause")
    {
        return None;
    }
    let ty = implementation
        .child_by_field_name("type")
        .filter(|ty| ty.kind() == "type_identifier")?;
    Some(ty.utf8_text(source).ok()?.to_owned())
}

pub(super) fn local_rust_associated_owner(node: Node<'_>, source: &[u8]) -> Option<String> {
    let owner = rust_associated_owner(node, source)?;
    let root = node.parent()?.parent()?.parent()?;
    let matching: Vec<_> = children(root)
        .filter(|item| {
            item.child_by_field_name("name")
                .and_then(|name| name.utf8_text(source).ok())
                == Some(owner.as_str())
        })
        .collect();
    matches!(matching.as_slice(), [item] if matches!(item.kind(), "struct_item" | "enum_item")
        && !has_conditional_attributes(*item, source) && item.child_by_field_name("type_parameters").is_none())
    .then_some(owner)
}

pub(super) fn record_local_types(
    root: Node<'_>,
    source: &[u8],
    unit: usize,
    types: &mut BTreeSet<(usize, String)>,
) {
    for item in children(root).filter(|item| {
        matches!(
            item.kind(),
            "struct_item" | "enum_item" | "trait_item" | "type_item"
        )
    }) {
        if let Some(name) = item
            .child_by_field_name("name")
            .and_then(|name| name.utf8_text(source).ok())
        {
            types.insert((unit, name.to_owned()));
        }
    }
}

/// Attributes that never remove an item or add inherent functions to it:
/// derives (they add trait impls only), lints, docs and layout hints.
const BENIGN_RUST_ATTRIBUTES: &[&str] = &[
    "derive",
    "doc",
    "allow",
    "warn",
    "deny",
    "expect",
    "must_use",
    "non_exhaustive",
    "repr",
    "inline",
    "cold",
    "track_caller",
    "deprecated",
    "serde",
];

pub(super) fn outer_attributes(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    std::iter::successors(node.prev_named_sibling(), |node| node.prev_named_sibling())
        .take_while(|node| {
            matches!(
                node.kind(),
                "attribute_item" | "line_comment" | "block_comment"
            )
        })
        .filter(|node| node.kind() == "attribute_item")
}

pub(super) fn attribute_name<'a>(item: Node<'_>, source: &'a [u8]) -> Option<&'a str> {
    let text = item
        .utf8_text(source)
        .ok()?
        .strip_prefix("#[")?
        .trim_start();
    let end = text
        .find(|ch: char| !(ch.is_alphanumeric() || ch == '_'))
        .unwrap_or(text.len());
    Some(&text[..end])
}

/// Whether an item carries an outer attribute that could make it
/// conditional (`cfg`, `cfg_attr`, `test`) or rewrite it (attribute macros).
/// Derives, lints, docs and layout hints do not count.
pub fn has_conditional_attributes(node: Node<'_>, source: &[u8]) -> bool {
    outer_attributes(node).any(|item| {
        attribute_name(item, source).is_none_or(|name| !BENIGN_RUST_ATTRIBUTES.contains(&name))
    })
}


/// Whether outer Rust attributes immediately precede an item.
pub fn has_attributes(node: Node<'_>) -> bool {
    std::iter::successors(node.prev_named_sibling(), |node| node.prev_named_sibling())
        .take_while(|node| {
            matches!(
                node.kind(),
                "attribute_item" | "line_comment" | "block_comment"
            )
        })
        .any(|node| node.kind() == "attribute_item")
}

fn web_binding_name(node: Node<'_>, source: &[u8]) -> Option<String> {
    if node.has_error()
        || node
            .children(&mut node.walk())
            .any(|child| child.kind() == "async")
    {
        return None;
    }
    if let Some(export) = node
        .parent()
        .filter(|parent| parent.kind() == "export_statement")
    {
        return export
            .children(&mut export.walk())
            .any(|child| child.kind() == "default")
            .then(|| "default".to_owned());
    }
    let binding = node
        .parent()
        .filter(|parent| parent.kind() == "variable_declarator")?;
    let declaration = binding
        .parent()
        .filter(|parent| parent.kind() == "lexical_declaration")?;
    if binding.child_by_field_name("value") != Some(node)
        || !declaration
            .children(&mut declaration.walk())
            .any(|child| child.kind() == "const")
        || !declaration
            .parent()
            .is_some_and(|parent| matches!(parent.kind(), "program" | "export_statement"))
    {
        return None;
    }
    let name = binding
        .child_by_field_name("name")
        .filter(|name| identifier(*name))?;
    Some(name.utf8_text(source).ok()?.to_owned())
}

pub(super) fn parameters(node: Node<'_>, source: &[u8]) -> Option<Vec<String>> {
    if node.kind() == "arrow_function" {
        if let Some(parameter) = node.child_by_field_name("parameter") {
            return identifier(parameter)
                .then(|| {
                    parameter
                        .utf8_text(source)
                        .ok()
                        .map(|name| vec![name.to_owned()])
                })
                .flatten();
        }
    }
    let list = node
        .child_by_field_name("parameters")
        .or_else(|| children(node).find(|child| child.kind() == "function_value_parameters"))?;
    let mut params = Vec::new();
    for parameter in children(list).filter(|param| param.kind() != "comment") {
        if matches!(
            parameter.kind(),
            "variadic_parameter_declaration" | "spread_parameter" | "rest_pattern"
        ) {
            return None;
        }
        let mut names = parameter
            .children_by_field_name("name", &mut parameter.walk())
            .collect::<Vec<_>>();
        if names.is_empty() {
            names.push(parameter_name(parameter)?);
        }
        for name in names {
            if !identifier(name) {
                return None;
            }
            params.push(name.utf8_text(source).ok()?.to_owned());
        }
    }
    Some(params)
}

fn parameter_name(parameter: Node<'_>) -> Option<Node<'_>> {
    if identifier(parameter) {
        return Some(parameter);
    }
    if !matches!(
        parameter.kind(),
        "parameter"
            | "formal_parameter"
            | "required_parameter"
            | "optional_parameter"
            | "parameter_declaration"
    ) {
        return None;
    }
    parameter
        .child_by_field_name("pattern")
        .or_else(|| children(parameter).find(|child| identifier(*child)))
}
