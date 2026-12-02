use tree_sitter::Node;

use super::{children, descendants, rails_config::defines_constant, text};

pub(super) fn imports_library(node: Node<'_>, source: &str, library: &str) -> bool {
    if node.kind() != "call"
        || node.child_by_field_name("receiver").is_some()
        || node.child_by_field_name("block").is_some()
        || !node
            .child_by_field_name("method")
            .is_some_and(|method| text(method, source) == "require")
    {
        return false;
    }
    let Some(container) = node.parent() else {
        return false;
    };
    if container.kind() != "program"
        && !(container.kind() == "body_statement"
            && container.parent().is_some_and(|body| {
                matches!(
                    body.kind(),
                    "module" | "class" | "method" | "singleton_method"
                )
            }))
    {
        return false;
    }
    let Some(arguments) = node.child_by_field_name("arguments") else {
        return false;
    };
    let mut args = children(arguments).filter(|arg| !arg.is_extra());
    args.next().and_then(|name| literal_string(name, source)) == Some(library)
        && args.next().is_none()
}

pub(super) fn import_applies(import: Node<'_>, site: Node<'_>) -> bool {
    import.end_byte() <= site.start_byte()
        && import
            .parent()
            .is_some_and(|body| body.byte_range().contains(&site.start_byte()))
}

pub(super) fn modifies_namespace(root: Node<'_>, source: &str, namespace: &str) -> bool {
    defines_constant(root, source, namespace)
        || descendants(root).any(|node| {
            let target = match node.kind() {
                "class" | "module" => node.child_by_field_name("name"),
                "assignment" | "operator_assignment" => node.child_by_field_name("left"),
                "singleton_method" => node.child_by_field_name("object"),
                "method" => {
                    return node
                        .child_by_field_name("name")
                        .is_some_and(|name| text(name, source) == "require")
                }
                _ => None,
            };
            target.is_some_and(|target| {
                let spelling = text(target, source).trim_start_matches("::");
                spelling
                    .strip_prefix(namespace)
                    .is_some_and(|tail| tail.trim_start().starts_with("::"))
            })
        })
}

pub(super) fn constant_path(node: Node<'_>, expected: &[&str], source: &str) -> bool {
    let Some((name, owner)) = expected.split_last() else {
        return false;
    };
    match node.kind() {
        "constant" => owner.is_empty() && text(node, source) == *name,
        "scope_resolution" => {
            node.child_by_field_name("name")
                .is_some_and(|leaf| text(leaf, source) == *name)
                && match node.child_by_field_name("scope") {
                    Some(scope) => constant_path(scope, owner, source),
                    None => owner.is_empty(),
                }
        }
        _ => false,
    }
}

pub(super) fn literal_string<'source>(
    node: Node<'_>,
    source: &'source str,
) -> Option<&'source str> {
    if node.kind() != "string"
        || children(node).any(|child| !matches!(child.kind(), "string_content" | "escape_sequence"))
    {
        return None;
    }
    let value = text(node, source);
    let delimiter = value.chars().next()?;
    if !matches!(delimiter, '"' | '\'') {
        return None;
    }
    value
        .strip_prefix(delimiter)?
        .strip_suffix(delimiter)
        .filter(|value| !value.is_empty())
}
