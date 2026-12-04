use tree_sitter::Node;

use super::bindings::Bindings;
use super::{descendants, files::may_access_locals_indirectly, text};

pub(super) fn discarded_result_statement<'tree>(
    value: Node<'tree>,
    source: &str,
    bindings: &Bindings<'_, 'tree>,
) -> Option<Node<'tree>> {
    let value = outer_parentheses(value);
    let parent = value.parent()?;
    if parent.kind() == "expression_statement" {
        return Some(parent);
    }
    if parent.kind() != "assignment" || parent.child_by_field_name("right") != Some(value) {
        return None;
    }
    let target = parent
        .child_by_field_name("left")
        .filter(|node| node.kind() == "identifier")?;
    let statement = parent
        .parent()
        .filter(|node| node.kind() == "expression_statement")?;
    let body = enclosing_function_body(statement)?;
    if may_access_locals_indirectly(body, bindings) {
        return None;
    }
    let name = text(target, source);
    (!descendants(body)
        .any(|node| node.kind() == "identifier" && node != target && text(node, source) == name))
    .then_some(statement)
}

fn enclosing_function_body(statement: Node<'_>) -> Option<Node<'_>> {
    let mut body = statement.parent()?;
    while body.kind() == "block" {
        let owner = body.parent()?;
        if owner.child_by_field_name("body") != Some(body) {
            return None;
        }
        match owner.kind() {
            "function_definition" => return Some(body),
            "with_statement" => body = owner.parent()?,
            _ => return None,
        }
    }
    None
}

pub(super) fn outer_parentheses(node: Node<'_>) -> Node<'_> {
    std::iter::successors(Some(node), |expression| {
        expression
            .parent()
            .filter(|parent| parent.kind() == "parenthesized_expression")
    })
    .last()
    .unwrap_or(node)
}
