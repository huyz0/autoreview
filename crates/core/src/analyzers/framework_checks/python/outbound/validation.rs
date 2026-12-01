use tree_sitter::Node;

use super::super::arguments::{plain_string, static_value};
use super::super::{children, scopes, text, unparenthesized, PythonBindings};

pub(in crate::analyzers::framework_checks::python) fn has_fixed_allowlist<'tree>(
    file: &PythonBindings<'_, 'tree>,
    value: Node<'tree>,
    call: Node<'tree>,
) -> bool {
    let value = unparenthesized(value);
    if value.kind() != "identifier" || scopes(value).next() != scopes(call).next() {
        return false;
    }
    let mut part = call;
    while let Some(parent) = part.parent() {
        match parent.kind() {
            "block" => {
                if std::iter::successors(part.prev_named_sibling(), Node::prev_named_sibling)
                    .filter(|statement| statement.kind() == "if_statement")
                    .any(|guard| {
                        guard
                            .child_by_field_name("condition")
                            .is_some_and(|condition| membership(file, condition, value, "not in"))
                            && guard
                                .child_by_field_name("consequence")
                                .is_some_and(terminates)
                    })
                {
                    return true;
                }
            }
            "if_statement" | "elif_clause"
                if parent.child_by_field_name("consequence") == Some(part) =>
            {
                if parent
                    .child_by_field_name("condition")
                    .is_some_and(|condition| membership(file, condition, value, "in"))
                {
                    return true;
                }
            }
            "function_definition" | "lambda" => break,
            _ => {}
        }
        part = parent;
    }
    false
}

fn membership<'tree>(
    file: &PythonBindings<'_, 'tree>,
    condition: Node<'tree>,
    value: Node<'tree>,
    operator: &str,
) -> bool {
    let condition = unparenthesized(condition);
    if condition.kind() != "comparison_operator"
        || condition
            .child(1)
            .is_none_or(|node| node.kind() != operator)
    {
        return false;
    }
    let mut operands = children(condition).filter(|node| !node.is_extra());
    let Some((key, choices)) = operands.next().zip(operands.next()) else {
        return false;
    };
    if operands.next().is_some() {
        return false;
    }
    if !same_value(file, key, value) {
        return false;
    }
    let bindings = &file.bindings;
    let Some(choices) = bindings.private_expression(choices, condition.end_byte()) else {
        return false;
    };
    let mut members = children(choices).filter(|node| !node.is_extra()).peekable();
    matches!(choices.kind(), "list" | "tuple" | "set")
        && members.peek().is_some()
        && members.all(|node| {
            plain_string(static_value(bindings, node).0, file.source)
                .is_some_and(|allowed| !allowed.is_empty())
        })
}

pub(in crate::analyzers::framework_checks::python) fn same_value<'tree>(
    file: &PythonBindings<'_, 'tree>,
    left: Node<'tree>,
    right: Node<'tree>,
) -> bool {
    let origin = |mut node| {
        node = unparenthesized(node);
        while let Some((value, _)) = file.bindings.value_with_module_scope(node) {
            node = unparenthesized(value);
        }
        node
    };
    let (left, right) = (origin(left), origin(right));
    left == right
        || (left.kind() == "identifier"
            && right.kind() == "identifier"
            && text(left, file.source) == text(right, file.source)
            && scopes(left).next() == scopes(right).next()
            && file.bindings.is_unchanged_parameter(left)
            && file.bindings.is_unchanged_parameter(right))
}

fn terminates(block: Node<'_>) -> bool {
    children(block)
        .rfind(|node| !node.is_extra())
        .is_some_and(|statement| matches!(statement.kind(), "return_statement" | "raise_statement"))
}
