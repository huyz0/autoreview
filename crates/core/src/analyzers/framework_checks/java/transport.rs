use tree_sitter::Node;

use super::{bindings, children, descendants, jdk, Hierarchy, Java};

pub(super) fn constructor_of<'t>(
    java: &Java<'t>,
    types: &Hierarchy,
    node: Node<'t>,
    expected: &str,
) -> bool {
    let mut cursor = node.walk();
    if node.kind() != "object_creation_expression"
        || node
            .children(&mut cursor)
            .find(|child| !child.is_extra())
            .is_none_or(|child| child.kind() != "new")
        || children(node).any(|child| child.kind() == "class_body")
    {
        return false;
    }
    node.child_by_field_name("type")
        .is_some_and(|typ| jdk::type_name_is(java, types, typ, expected))
}

pub(super) fn local_origin<'t>(
    java: &Java<'t>,
    value: Node<'t>,
    forbid_prior_use: bool,
) -> Option<(Node<'t>, Option<Node<'t>>)> {
    if value.kind() != "identifier" {
        return Some((value, None));
    }
    let name = java.text(value);
    let (declarator, block) = resource_binding(java, value, name).or_else(|| {
        let (declarator, _) = bindings::visible_declaration(java, value, name)?;
        let declaration = declarator
            .parent()
            .filter(|node| node.kind() == "local_variable_declaration")?;
        Some((
            declarator,
            declaration.parent().filter(|node| node.kind() == "block")?,
        ))
    })?;
    let initializer = declarator.child_by_field_name("value")?;
    let enclosing_statement = std::iter::successors(value.parent(), Node::parent)
        .take_while(|part| part.kind() != "block")
        .find(|part| part.parent() == Some(block))?;
    if declarator.end_byte() > enclosing_statement.start_byte()
        || descendants(block).any(|part| {
            if part.kind() != "identifier"
                || part.start_byte() <= declarator.end_byte()
                || part.start_byte() >= value.start_byte()
                || java.text(part) != name
            {
                return false;
            }
            forbid_prior_use
                || part.parent().is_some_and(|parent| {
                    parent.kind() == "assignment_expression"
                        && parent.child_by_field_name("left") == Some(part)
                })
        })
    {
        return None;
    }
    Some((initializer, Some(declarator)))
}

pub(super) fn endpoint_text<'tree>(
    java: &Java<'tree>,
    types: &Hierarchy,
    mut value: Node<'tree>,
) -> Option<(Node<'tree>, Option<Node<'tree>>)> {
    let mut declaration = None;
    for _ in 0..12 {
        while value.kind() == "parenthesized_expression" {
            value = children(value).find(|child| !child.is_extra())?;
        }
        if jdk::literal(java, value).is_some() {
            return Some((value, declaration));
        }
        let (initializer, binding) = local_origin(java, value, false)?;
        let binding = binding?;
        let typ = binding.parent()?.child_by_field_name("type")?;
        if java.text(typ) != "var" && !jdk::type_name_is(java, types, typ, "java.lang.String") {
            return None;
        }
        declaration.get_or_insert(binding);
        value = initializer;
    }
    None
}

pub(super) fn local_receiver_updates<'tree>(
    java: &Java<'tree>,
    reference: Node<'tree>,
) -> Option<(Node<'tree>, Node<'tree>, Vec<Node<'tree>>)> {
    if reference.kind() != "identifier" {
        return None;
    }
    let name = java.text(reference);
    let (binding, _) = bindings::visible_declaration(java, reference, name)?;
    let declaration = binding
        .parent()
        .filter(|node| node.kind() == "local_variable_declaration")?;
    let block = declaration.parent().filter(|node| node.kind() == "block")?;
    let enclosing = std::iter::successors(reference.parent(), Node::parent)
        .take_while(|node| node.kind() != "block")
        .find(|node| node.parent() == Some(block))?;
    if declaration.end_byte() > enclosing.start_byte() {
        return None;
    }
    let uses_receiver = |node: Node<'_>| node.kind() == "identifier" && java.text(node) == name;
    if descendants(enclosing).any(|node| node != reference && uses_receiver(node)) {
        return None;
    }
    let mut updates = Vec::new();
    for stmt in children(block)
        .skip_while(|node| *node != declaration)
        .skip(1)
        .take_while(|node| *node != enclosing)
    {
        if !descendants(stmt).any(uses_receiver) {
            continue;
        }
        let call = children(stmt).find(|node| !node.is_extra())?;
        if stmt.kind() != "expression_statement" || call.kind() != "method_invocation" {
            return None;
        }
        let receiver = call.child_by_field_name("object")?;
        if !uses_receiver(receiver)
            || descendants(call).any(|node| node != receiver && uses_receiver(node))
            || updates.len() == 12
        {
            return None;
        }
        updates.push(call);
    }
    Some((binding.child_by_field_name("value")?, binding, updates))
}

pub(super) fn adjacent_local_origin<'tree>(
    java: &Java<'tree>,
    receiver: Node<'tree>,
    call: Node<'tree>,
) -> Option<Node<'tree>> {
    if receiver.kind() != "identifier" {
        return None;
    }
    let statement = call
        .parent()
        .filter(|node| node.kind() == "expression_statement")?;
    if statement.parent()?.kind() != "block" {
        return None;
    }
    let (initializer, binding) = local_origin(java, receiver, true)?;
    let declaration = binding?.parent()?;
    let previous = std::iter::successors(statement.prev_named_sibling(), Node::prev_named_sibling)
        .find(|part| !part.is_extra())?;
    (declaration == previous
        && children(declaration)
            .filter(|part| part.kind() == "variable_declarator")
            .count()
            == 1)
        .then_some(initializer)
}

fn resource_binding<'t>(
    java: &Java<'t>,
    reference: Node<'t>,
    name: &str,
) -> Option<(Node<'t>, Node<'t>)> {
    let block = super::containing(reference, "block")?;
    let scope = block
        .parent()
        .filter(|scope| scope.kind() == "try_with_resources_statement")?;
    if scope.child_by_field_name("body") != Some(block) {
        return None;
    }
    let resource = children(scope)
        .filter(|node| node.kind() == "resource_specification")
        .flat_map(children)
        .find(|node| node.kind() == "resource" && java.field(*node, "name") == Some(name))?;
    Some((resource, block))
}

pub(super) fn arguments(node: Node<'_>) -> Option<impl Iterator<Item = Node<'_>>> {
    Some(children(node.child_by_field_name("arguments")?).filter(|part| !part.is_extra()))
}

pub(super) fn one_argument(node: Node<'_>) -> Option<Node<'_>> {
    let mut args = arguments(node)?;
    let first = args.next()?;
    args.next().is_none().then_some(first)
}

pub(super) fn http_destination(value: &str) -> bool {
    let Some((scheme, rest)) = value.split_once("://") else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("http")
        || value
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control() || "<>\"{}|^`\\".contains(ch))
    {
        return false;
    }
    let bytes = value.as_bytes();
    if bytes.iter().enumerate().any(|(index, byte)| {
        *byte == b'%'
            && !bytes
                .get(index + 1..index + 3)
                .is_some_and(|hex| hex.iter().all(u8::is_ascii_hexdigit))
    }) {
        return false;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = if let Some((_, host)) = authority.split_once('@') {
        host
    } else {
        authority
    };
    if let Some(bracketed) = host_port.strip_prefix('[') {
        let Some((address, suffix)) = bracketed.split_once(']') else {
            return false;
        };
        return address.parse::<std::net::Ipv6Addr>().is_ok()
            && (suffix.is_empty() || suffix.strip_prefix(':').is_some_and(valid_port));
    }
    let host = match host_port.split_once(':') {
        Some((host, port)) if valid_port(port) => host,
        Some(_) => return false,
        None => host_port,
    };
    host.strip_suffix('.')
        .unwrap_or(host)
        .split('.')
        .all(|label| {
            label
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
                && label
                    .as_bytes()
                    .last()
                    .is_some_and(u8::is_ascii_alphanumeric)
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

fn valid_port(port: &str) -> bool {
    port.bytes().all(|byte| byte.is_ascii_digit()) && port.parse::<u16>().is_ok()
}
