use tree_sitter::Node;

use super::super::arguments::{argument_at, plain_string, static_value, Argument};
use super::super::{children, flask, outbound, unparenthesized, PythonBindings};

pub(super) fn validated<'tree>(
    file: &PythonBindings<'_, 'tree>,
    value: Node<'tree>,
    action: Node<'tree>,
) -> bool {
    let mut part = action;
    while let Some(parent) = part.parent() {
        match parent.kind() {
            "block" => {
                if std::iter::successors(part.prev_named_sibling(), Node::prev_named_sibling)
                    .filter(|statement| statement.kind() == "if_statement")
                    .any(|guard| {
                        proves(file, guard, value, false)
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
                if proves(file, parent, value, true) {
                    return true;
                }
            }
            "else_clause" => {
                if let Some(guard) = parent.parent().filter(|node| node.kind() == "if_statement") {
                    if proves(file, guard, value, false) {
                        return true;
                    }
                }
            }
            "function_definition" | "lambda" => break,
            _ => {}
        }
        part = parent;
    }
    false
}

fn proves<'tree>(
    file: &PythonBindings<'_, 'tree>,
    guard: Node<'tree>,
    value: Node<'tree>,
    success: bool,
) -> bool {
    let Some(condition) = guard.child_by_field_name("condition") else {
        return false;
    };
    let mut call = unparenthesized(condition);
    if !success {
        if call.kind() != "not_operator" {
            return false;
        }
        let Some(inner) = call.child_by_field_name("argument") else {
            return false;
        };
        call = unparenthesized(inner);
    }
    while let Some((assigned, _)) = file.bindings.value_with_module_scope(call) {
        call = unparenthesized(assigned);
    }
    let checked = || {
        if call.kind() != "call" {
            return None;
        }
        let callee = flask::imported(file, unparenthesized(call.child_by_field_name("function")?))?;
        if !matches!(
            callee.name.as_str(),
            "django.utils.http.url_has_allowed_host_and_scheme" | "django.utils.http.is_safe_url"
        ) {
            return None;
        }
        let Argument::Value(checked) = argument_at(call, 0, "url", file.source)? else {
            return None;
        };
        let Argument::Value(hosts) = argument_at(call, 1, "allowed_hosts", file.source)? else {
            return None;
        };
        fixed_hosts(file, hosts, call.end_byte()).then_some(checked)
    };
    checked().is_some_and(|checked| outbound::same_value(file, checked, value))
}

fn fixed_hosts<'tree>(file: &PythonBindings<'_, 'tree>, hosts: Node<'tree>, until: usize) -> bool {
    let original = static_value(&file.bindings, hosts).0;
    if original.kind() == "none" || plain_string(original, file.source).is_some() {
        return true;
    }
    let Some(list) = file.bindings.private_expression(hosts, until) else {
        return false;
    };
    matches!(list.kind(), "set" | "tuple" | "list")
        && children(list)
            .filter(|part| !part.is_extra())
            .all(|host| plain_string(static_value(&file.bindings, host).0, file.source).is_some())
}

fn terminates(block: Node<'_>) -> bool {
    children(block)
        .find(|node| !node.is_extra())
        .is_some_and(|statement| matches!(statement.kind(), "return_statement" | "raise_statement"))
}
