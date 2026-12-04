use tree_sitter::Node;

use super::{parts, simple_value, strip_parentheses, text, Hit, Rule, BOOLEAN};

pub(super) const ALIASED_RAISE: Rule = Rule {
    id: "ocaml-aliased-exception-raise-loses-backtrace",
    subcategory: "correctness.error-handling",
    title: "Raising an alias of the caught exception can lose its backtrace",
    reference: "https://ocaml.org/manual/5.4/api/Printexc.html#VALraise_with_backtrace",
    ..BOOLEAN
};

pub(super) fn aliased_raise(node: Node<'_>, source: &str) -> Option<Hit> {
    let callee = simple_value(strip_parentheses(node.child_by_field_name("function")?))?;
    if text(callee, source) != "raise" {
        return None;
    }
    let mut cursor = node.walk();
    let mut arguments = node.children_by_field_name("argument", &mut cursor);
    let value = simple_value(strip_parentheses(arguments.next()?))?;
    if arguments.next().is_some() {
        return None;
    }

    let mut name = text(value, source);
    let mut child = node;
    let mut alias_seen = false;
    loop {
        let parent = child.parent()?;
        if parent.kind() == "parenthesized_expression" {
            child = parent;
            continue;
        }
        if parent.child_by_field_name("body") != Some(child) {
            return None;
        }
        if parent.kind() == "match_case" {
            if parent.parent()?.kind() != "try_expression" {
                return None;
            }
            let pattern = parent.child_by_field_name("pattern")?;
            let caught = caught_name(pattern)?;
            return (alias_seen && text(caught, source) == name).then_some((
                &ALIASED_RAISE,
                "Raise the directly caught identifier, or capture its raw backtrace before other work and use Printexc.raise_with_backtrace.",
            ));
        }
        if parent.kind() != "let_expression" {
            return None;
        }
        let (binding, original) = simple_alias(parent)?;
        if text(binding, source) == name {
            name = text(original, source);
            alias_seen = true;
        }
        child = parent;
    }
}

fn caught_name(pattern: Node<'_>) -> Option<Node<'_>> {
    let mut pattern = pattern;
    while pattern.kind() == "parenthesized_pattern" {
        pattern = parts(pattern).next()?;
    }
    matches!(pattern.kind(), "value_pattern" | "value_name").then_some(pattern)
}

fn simple_alias(expression: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    let body = expression.child_by_field_name("body")?;
    let mut declarations = parts(expression).filter(|child| *child != body);
    let definition = declarations.next()?;
    if definition.kind() != "value_definition"
        || declarations.next().is_some()
        || definition
            .children(&mut definition.walk())
            .any(|child| matches!(child.kind(), "rec" | "mutable"))
    {
        return None;
    }
    // Keep only a single, syntactically plain let binding. let-operators
    // and recursive or simultaneous definitions have different evaluation.
    let mut bindings = parts(definition);
    let binding = bindings.next()?;
    if binding.kind() != "let_binding" || bindings.next().is_some() {
        return None;
    }
    let pattern = binding.child_by_field_name("pattern")?;
    let value = binding.child_by_field_name("body")?;
    if !matches!(pattern.kind(), "value_pattern" | "value_name")
        || !parts(binding).all(|part| part == pattern || part == value)
    {
        return None;
    }
    Some((pattern, simple_value(strip_parentheses(value))?))
}
