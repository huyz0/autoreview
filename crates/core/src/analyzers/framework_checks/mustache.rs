use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::web::{
    node_calls::{inside_named_expression, string_literal, BindingWrites, NodeCalls},
    BindingScopes,
};
use super::{children, descendants, location, text, Rule};

const MODULES: &[&str] = &["mustache"];

pub(super) const RULE: Rule = Rule {
    id: "mustache-identity-escape-override",
    category: "security",
    subcategories: &["xss"],
    title: "Mustache's shared HTML escape function returns input unchanged",
    message: "Keep the shared escape function enabled. For a text-only render, scope any custom escape function to that render.",
    reference: "https://github.com/janl/mustache.js#variables",
};

pub(super) fn inspect(path: &str, source: &str, root: Node<'_>) -> Vec<AgentFinding> {
    if !source.contains("escape") || !(source.contains("mustache") || source.contains("Mustache")) {
        return Vec::new();
    }
    let calls = NodeCalls::new(root, source);
    let writes = BindingWrites::new(root, &calls, MODULES);
    let scopes = BindingScopes::new(root, source);
    let browser_render = descendants(root).any(|node| {
        node.kind() == "call_expression"
            && node.child_by_field_name("function").is_some_and(|method| {
                calls.member(method).is_some_and(|(receiver, name)| {
                    name == "render" && browser_mustache(receiver, source, &scopes)
                })
            })
    });
    descendants(root)
        .filter(|node| node.kind() == "assignment_expression")
        .filter_map(|assignment| {
            let left = assignment.child_by_field_name("left")?;
            let receiver = match left.kind() {
                "subscript_expression"
                    if string_literal(left.child_by_field_name("index")?, source)
                        == Some("escape") =>
                {
                    left.child_by_field_name("object")?
                }
                _ => {
                    let (receiver, "escape") = calls.member(left)? else {
                        return None;
                    };
                    receiver
                }
            };
            let module = calls.stable_api_reference(receiver, MODULES, &writes);
            if module != Some(("mustache", "default"))
                && !(browser_render && browser_mustache(receiver, source, &scopes))
            {
                return None;
            }
            let callback =
                calls.stable_function(assignment.child_by_field_name("right")?, &writes)?;
            let (parameter, value) = returned_input(callback)?;
            if calls.unique_binding(value)? != parameter {
                return None;
            }
            Some(RULE.finding(location(path, assignment, source), Vec::new()))
        })
        .collect()
}

fn browser_mustache(receiver: Node<'_>, source: &str, scopes: &BindingScopes<'_, '_>) -> bool {
    receiver.kind() == "identifier"
        && text(receiver, source) == "Mustache"
        && scopes.visible("Mustache", receiver).is_none()
        && !inside_named_expression(receiver, "Mustache", source)
}

fn returned_input(callback: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    if callback.child(0)?.kind() == "async" {
        return None;
    }
    let parameter = if let Some(first) = callback.child_by_field_name("parameter") {
        first
    } else {
        children(callback.child_by_field_name("parameters")?).find(|node| !node.is_extra())?
    };
    let parameter = if parameter.kind() == "required_parameter" {
        parameter.child_by_field_name("pattern")?
    } else {
        parameter
    };
    if parameter.kind() != "identifier" {
        return None;
    }

    let mut value = callback.child_by_field_name("body")?;
    if value.kind() == "statement_block" {
        let mut statements = children(value).filter(|node| !node.is_extra());
        let returned = statements.next()?;
        if returned.kind() != "return_statement" || statements.next().is_some() {
            return None;
        }
        value = children(returned).find(|node| !node.is_extra())?;
    }
    while value.kind() == "parenthesized_expression" {
        value = children(value).find(|node| !node.is_extra())?;
    }
    (value.kind() == "identifier").then_some((parameter, value))
}
