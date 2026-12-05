use std::collections::HashSet;

use tree_sitter::Node;

use super::{children, descendants, text};

pub(in crate::analyzers) fn statements(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    children(node).filter(|child| !child.is_extra())
}

pub(in crate::analyzers) fn block<'tree>(
    node: Node<'tree>,
    name: &str,
    source: &str,
) -> Option<Node<'tree>> {
    if node.kind() != "call_expression" {
        return None;
    }
    let mut call = statements(node);
    let callee = call.next()?;
    let body = call.next()?;
    if call.next().is_some()
        || callee.kind() != "identifier"
        || &source[callee.byte_range()] != name
        || body.kind() != "annotated_lambda"
    {
        return None;
    }
    let mut lambda = statements(body);
    let body = lambda.next()?;
    let has_parameters = body
        .children(&mut body.walk())
        .any(|child| child.kind() == "->");
    (lambda.next().is_none() && body.kind() == "lambda_literal" && !has_parameters).then_some(body)
}

pub(in crate::analyzers) fn assignment<'source, 'tree>(
    node: Node<'tree>,
    source: &'source str,
) -> Option<(&'source str, Node<'tree>)> {
    if node.kind() != "assignment" || node.child_by_field_name("operator")?.kind() != "=" {
        return None;
    }
    let setting = node.child_by_field_name("left")?;
    (setting.kind() == "identifier").then_some(())?;
    Some((
        &source[setting.byte_range()],
        node.child_by_field_name("right")?,
    ))
}

pub(in crate::analyzers) fn declared_name(node: Node<'_>) -> Option<Node<'_>> {
    match node.kind() {
        "class_declaration"
        | "object_declaration"
        | "companion_object"
        | "function_declaration" => node.child_by_field_name("name"),
        "variable_declaration"
        | "parameter"
        | "class_parameter"
        | "type_parameter"
        | "type_alias"
        | "catch_block" => children(node).find(|child| child.kind() == "identifier"),
        _ => None,
    }
}

pub(in crate::analyzers) fn local_call_binding(
    node: Node<'_>,
) -> Option<(Node<'_>, Option<Node<'_>>, Node<'_>)> {
    let (name, ty, initializer) = local_val(node)?;
    (initializer.kind() == "call_expression").then_some((name, ty, initializer))
}

pub(in crate::analyzers) fn local_val(
    node: Node<'_>,
) -> Option<(Node<'_>, Option<Node<'_>>, Node<'_>)> {
    if node.kind() != "property_declaration" || node.child(0)?.kind() != "val" {
        return None;
    }
    let mut parts = statements(node);
    let variable = parts
        .next()
        .filter(|node| node.kind() == "variable_declaration")?;
    let mut declaration = statements(variable);
    let name = declaration
        .next()
        .filter(|node| node.kind() == "identifier")?;
    let ty = declaration.next();
    let initializer = parts.next()?;
    (declaration.next().is_none() && parts.next().is_none()).then_some((name, ty, initializer))
}

pub(in crate::analyzers) fn explicit_imports<'s>(
    root: Node<'_>,
    source: &'s str,
) -> Vec<(&'s str, &'s str)> {
    statements(root)
        .filter(|node| node.kind() == "import")
        .filter(|node| {
            !node
                .children(&mut node.walk())
                .any(|part| part.kind() == "*")
        })
        .filter_map(|node| {
            let mut parts = statements(node);
            let name = text(parts.next()?, source);
            let alias = parts.next().map_or_else(
                || name.rsplit('.').next().unwrap_or(name),
                |part| text(part, source),
            );
            Some((alias.trim_matches('`'), name))
        })
        .collect()
}

pub(in crate::analyzers) fn imported_name<'s>(
    name: &'s str,
    imports: &[(&str, &'s str)],
    shadowing: &HashSet<&str>,
) -> Option<&'s str> {
    if let Some((prefix, _)) = name.split_once('.') {
        return (!shadowing.contains(prefix) && !imports.iter().any(|(alias, _)| *alias == prefix))
            .then_some(name);
    }
    let short = name.trim_matches('`');
    if shadowing.contains(short) {
        return None;
    }
    let mut matches = imports.iter().filter(|(alias, _)| *alias == short);
    let (_, actual) = matches.next()?;
    matches.next().is_none().then_some(*actual)
}

pub(in crate::analyzers) fn named_declarations<'s>(
    root: Node<'_>,
    source: &'s str,
) -> HashSet<&'s str> {
    descendants(root)
        .filter_map(declared_name)
        .map(|node| text(node, source).trim_matches('`'))
        .collect()
}

pub(in crate::analyzers) fn call_arguments(call: Node<'_>) -> Option<(Node<'_>, Vec<Node<'_>>)> {
    let (callee, values) = call_parts(call)?;
    if values.kind() != "value_arguments" {
        return None;
    }
    let arguments = statements(values)
        .map(|arg| {
            let value = super::only_statement(arg)?;
            (arg.kind() == "value_argument").then_some(value)
        })
        .collect::<Option<Vec<_>>>()?;
    Some((callee, arguments))
}

pub(in crate::analyzers) fn call_parts(call: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    if call.kind() != "call_expression" {
        return None;
    }
    let mut parts = statements(call);
    let callee = parts.next()?;
    let tail = parts.next()?;
    parts.next().is_none().then_some((callee, tail))
}

pub(in crate::analyzers) fn same_identifier(source: &str, left: Node<'_>, right: Node<'_>) -> bool {
    left.kind() == "identifier"
        && right.kind() == "identifier"
        && text(left, source).trim_matches('`') == text(right, source).trim_matches('`')
}
