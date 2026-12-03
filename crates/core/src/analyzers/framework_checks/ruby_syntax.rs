use std::net::IpAddr;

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
                "singleton_class" => node.child_by_field_name("value"),
                "call" => return changes_constant(node, source, namespace),
                "method" => {
                    return node
                        .child_by_field_name("name")
                        .is_some_and(|name| text(name, source) == "require")
                }
                _ => None,
            };
            target.is_some_and(|target| in_namespace(text(target, source), namespace))
        })
}

fn in_namespace(spelling: &str, namespace: &str) -> bool {
    let spelling = spelling.trim_start_matches("::");
    spelling == namespace
        || spelling
            .strip_prefix(namespace)
            .is_some_and(|tail| tail.trim_start().starts_with("::"))
}

fn changes_constant(call: Node<'_>, source: &str, namespace: &str) -> bool {
    let Some(receiver) = call.child_by_field_name("receiver") else {
        return false;
    };
    let method = call
        .child_by_field_name("method")
        .map(|name| text(name, source));
    if in_namespace(text(receiver, source), namespace)
        && matches!(
            method,
            Some(
                "const_set"
                    | "remove_const"
                    | "class_eval"
                    | "module_eval"
                    | "define_method"
                    | "define_singleton_method"
                    | "prepend"
                    | "extend"
                    | "include"
                    | "send"
                    | "public_send"
                    | "__send__"
            )
        )
    {
        return true;
    }
    if matches!(method, Some("const_set" | "remove_const"))
        && constant_path(receiver, &["Object"], source)
    {
        return call
            .child_by_field_name("arguments")
            .and_then(|args| children(args).find(|argument| !argument.is_extra()))
            .is_some_and(|name| {
                literal_string(name, source) == Some(namespace)
                    || name.kind() == "simple_symbol"
                        && text(name, source).strip_prefix(':') == Some(namespace)
            });
    }
    false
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
pub(super) fn stable_value<'tree>(
    value: Node<'tree>,
    site: Node<'tree>,
    source: &str,
) -> Node<'tree> {
    if value.kind() != "identifier" {
        return value;
    }
    let name = text(value, source);
    let Some((body, statement)) = local_statement(site) else {
        return value;
    };
    let is_reference = |node: Node<'_>| node.kind() == "identifier" && text(node, source) == name;
    if descendants(statement).any(|node| node != value && is_reference(node)) {
        return value;
    }
    let mut binding = None;
    for previous in children(body).take_while(|child| *child != statement) {
        let assigns = previous.kind() == "assignment"
            && previous.child_by_field_name("left").is_some_and(|target| {
                target.kind() == "identifier" && text(target, source) == name
            });
        if assigns && binding.is_none() {
            binding = previous.child_by_field_name("right");
        } else if descendants(previous).any(is_reference) {
            return value;
        }
    }
    binding.unwrap_or(value)
}

pub(super) fn stable_scalar<'tree>(
    value: Node<'tree>,
    site: Node<'tree>,
    source: &str,
) -> Option<Node<'tree>> {
    if value.kind() != "identifier" {
        return None;
    }
    let name = text(value, source);
    let (body, statement) = local_statement(site)?;
    let writes_name = |node: Node<'_>| {
        matches!(node.kind(), "assignment" | "operator_assignment")
            && node.child_by_field_name("left").is_some_and(|target| {
                descendants(target)
                    .any(|part| part.kind() == "identifier" && text(part, source) == name)
            })
    };
    if descendants(statement).any(writes_name) {
        return None;
    }
    let mut binding = None;
    for previous in children(body).take_while(|child| *child != statement) {
        if previous.kind() == "assignment"
            && previous
                .child_by_field_name("left")
                .is_some_and(|target| target.kind() == "identifier" && text(target, source) == name)
        {
            if binding.is_some() {
                return None;
            }
            binding = previous.child_by_field_name("right");
        } else if descendants(previous).any(writes_name) {
            return None;
        }
    }
    binding
}

pub(super) fn local_statement(site: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    for statement in std::iter::successors(Some(site), Node::parent) {
        let body = statement.parent()?;
        if matches!(body.kind(), "program" | "body_statement") {
            return Some((body, statement));
        }
        if matches!(
            body.kind(),
            "block" | "do_block" | "block_body" | "lambda" | "then" | "else" | "rescue"
        ) {
            return None;
        }
    }
    None
}

pub(super) fn remote_host(host: &str) -> bool {
    if let Ok(address) = host.parse::<IpAddr>() {
        let address = match address {
            IpAddr::V6(ipv6) => ipv6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(address),
            IpAddr::V4(_) => address,
        };
        return !address.is_loopback() && !address.is_unspecified();
    }
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    host.contains('.')
        && !host.ends_with(".localhost")
        && host != "localhost.localdomain"
        && host
            .rsplit_once('.')
            .is_some_and(|(_, suffix)| suffix.bytes().any(|byte| byte.is_ascii_alphabetic()))
        && host.split('.').all(|label| {
            !label.is_empty()
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}
