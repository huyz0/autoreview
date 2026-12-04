use std::collections::HashSet;

use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::super::{children, descendants, location, text, Rule};
use super::direct_callee;

const MAX_PRECEDING_STATEMENTS: usize = 32;

pub(super) const UNCHECKED_READ: Rule = Rule {
    id: "c-unchecked-random-device-read",
    category: "security",
    subcategories: &["error.handling"],
    title: "Random-device read discards the byte count",
    message:
        "Check the return value of read and handle errors and short reads before using the buffer.",
    reference: "https://pubs.opengroup.org/onlinepubs/9799919799/functions/read.html",
};

pub(super) fn inspect(
    path: &str,
    source: &str,
    root: Node<'_>,
    macros: &HashSet<&str>,
    findings: &mut Vec<AgentFinding>,
) {
    for function in
        parts(root).filter(|node| node.kind() == "function_definition" && !node.has_error())
    {
        let Some(body) = function.child_by_field_name("body") else {
            continue;
        };
        let statements: Vec<_> = parts(body).collect();
        for (index, &statement) in statements.iter().enumerate() {
            let Some((read, descriptor)) = discarded_read(statement, source) else {
                continue;
            };
            if macros.contains(descriptor) {
                continue;
            }
            let start = index.saturating_sub(MAX_PRECEDING_STATEMENTS);
            if let Some(open) = acquisition(&statements[start..index], descriptor, source, macros) {
                findings.push(UNCHECKED_READ.finding(
                    location(path, read, source),
                    vec![location(path, open, source)],
                ));
            }
        }
    }
}

fn acquisition<'tree>(
    statements: &[Node<'tree>],
    descriptor: &str,
    source: &str,
    macros: &HashSet<&str>,
) -> Option<Node<'tree>> {
    for (index, &statement) in statements.iter().enumerate().rev() {
        if let Some((binding, initializer)) = local_int(statement, source) {
            if text(binding, source) == descriptor {
                return random_open(initializer?, source);
            }
        }
        if let Some(value) = assignment_to(statement, descriptor, source) {
            let open = random_open(value, source)?;
            return statements[..index]
                .iter()
                .rev()
                .copied()
                .find(|&prior| !unrelated_statement(prior, descriptor, source, macros))
                .and_then(|prior| local_int(prior, source))
                .filter(|(binding, value)| text(*binding, source) == descriptor && value.is_none())
                .map(|_| open);
        }
        if !unrelated_statement(statement, descriptor, source, macros)
            && !open_failure_guard(statement, descriptor, source)
        {
            return None;
        }
    }
    None
}

fn discarded_read<'tree, 'source>(
    statement: Node<'tree>,
    source: &'source str,
) -> Option<(Node<'tree>, &'source str)> {
    let mut call = expression_statement(statement)?;
    if call.kind() == "cast_expression" && text(call.child_by_field_name("type")?, source) == "void"
    {
        call = unparenthesized(call.child_by_field_name("value")?)?;
    }
    let arguments = direct_arguments(call, "read", source)?;
    let mut arguments = parts(arguments);
    let descriptor = unparenthesized(arguments.next()?)?;
    if descriptor.kind() != "identifier" {
        return None;
    }
    let descriptor = text(descriptor, source);
    let buffer = arguments.next()?;
    let size = arguments.next()?;
    (arguments.next().is_none()
        && !mentions_identifier(buffer, descriptor, source)
        && !mentions_identifier(size, descriptor, source))
    .then_some((call, descriptor))
}

fn random_open<'tree>(node: Node<'tree>, source: &str) -> Option<Node<'tree>> {
    let call = unparenthesized(node)?;
    let mut arguments = parts(direct_arguments(call, "open", source)?);
    let path = unparenthesized(arguments.next()?)?;
    (path.kind() == "string_literal"
        && matches!(text(path, source), "\"/dev/random\"" | "\"/dev/urandom\"")
        && matches!(arguments.count(), 1 | 2))
    .then_some(call)
}

fn direct_arguments<'tree>(call: Node<'tree>, name: &str, source: &str) -> Option<Node<'tree>> {
    if text(direct_callee(call)?, source) != name {
        return None;
    }
    call.child_by_field_name("arguments")
}

fn local_int<'tree>(
    statement: Node<'tree>,
    source: &str,
) -> Option<(Node<'tree>, Option<Node<'tree>>)> {
    if statement.kind() != "declaration"
        || text(statement.child_by_field_name("type")?, source) != "int"
        || parts(statement)
            .any(|part| matches!(part.kind(), "storage_class_specifier" | "type_qualifier"))
    {
        return None;
    }
    let mut cursor = statement.walk();
    let mut declarators = statement.children_by_field_name("declarator", &mut cursor);
    let declaration = declarators.next()?;
    if declarators.next().is_some() {
        return None;
    }
    let (binding, value) = if declaration.kind() == "init_declarator" {
        (
            declaration.child_by_field_name("declarator")?,
            declaration.child_by_field_name("value"),
        )
    } else {
        (declaration, None)
    };
    (binding.kind() == "identifier").then_some((binding, value))
}

fn assignment_to<'tree>(statement: Node<'tree>, name: &str, source: &str) -> Option<Node<'tree>> {
    let expression = expression_statement(statement)?;
    if expression.kind() != "assignment_expression"
        || expression.child_by_field_name("operator")?.kind() != "="
    {
        return None;
    }
    let left = unparenthesized(expression.child_by_field_name("left")?)?;
    if left.kind() == "identifier" && text(left, source) == name {
        expression.child_by_field_name("right")
    } else {
        None
    }
}

fn unrelated_statement(node: Node<'_>, name: &str, source: &str, macros: &HashSet<&str>) -> bool {
    matches!(node.kind(), "declaration" | "expression_statement")
        && !descendants(node)
            .filter(|part| part.kind() == "identifier")
            .map(|part| text(part, source))
            .any(|identifier| name == identifier || macros.contains(identifier))
}

fn mentions_identifier(node: Node<'_>, name: &str, source: &str) -> bool {
    descendants(node).any(|part| part.kind() == "identifier" && text(part, source) == name)
}

fn open_failure_guard(node: Node<'_>, name: &str, source: &str) -> bool {
    let failure_return = || {
        if node.kind() != "if_statement" || node.child_by_field_name("alternative").is_some() {
            return None;
        }
        let condition = unparenthesized(node.child_by_field_name("condition")?)?;
        if condition.kind() != "binary_expression" {
            return None;
        }
        let left = unparenthesized(condition.child_by_field_name("left")?)?;
        let right = unparenthesized(condition.child_by_field_name("right")?)?;
        let operator = condition.child_by_field_name("operator")?.kind();
        if left.kind() != "identifier"
            || text(left, source) != name
            || !matches!((operator, text(right, source)), ("<", "0") | ("==", "-1"))
        {
            return None;
        }
        let consequence = node.child_by_field_name("consequence")?;
        if consequence.kind() == "compound_statement" {
            sole_part(consequence)
        } else {
            Some(consequence)
        }
    };
    failure_return().is_some_and(|statement| statement.kind() == "return_statement")
}

fn expression_statement(node: Node<'_>) -> Option<Node<'_>> {
    (node.kind() == "expression_statement").then_some(())?;
    unparenthesized(sole_part(node)?)
}

fn unparenthesized(mut node: Node<'_>) -> Option<Node<'_>> {
    while node.kind() == "parenthesized_expression" {
        node = sole_part(node)?;
    }
    Some(node)
}

fn sole_part(node: Node<'_>) -> Option<Node<'_>> {
    let mut parts = parts(node);
    let first = parts.next()?;
    parts.next().is_none().then_some(first)
}

fn parts(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    children(node).filter(|part| !part.is_extra())
}
