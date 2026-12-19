use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{
    descendants, location, text,
    web::{
        ambient::{Ambient, Environment},
        browser_url::exact_http_origin,
        is_function,
        node_calls::{string_literal, unparenthesized, BindingWrites, NodeCalls},
        string_flow::meaningful_children,
    },
    Rule,
};

pub(super) const RULE: Rule = Rule {
    id: "web-window-message-data-before-origin-check",
    category: "security",
    subcategories: &["message.origin"],
    title: "Window message data is read before an exact origin check",
    message: "Reject messages from unexpected origins before reading event.data. Compare against the full allowed origin and validate the data shape.",
    reference: "https://html.spec.whatwg.org/multipage/web-messaging.html#security",
};

pub(super) fn inspect(path: &str, source: &str, root: Node<'_>) -> Vec<AgentFinding> {
    if !["window", "addEventListener", "message", "data"]
        .into_iter()
        .all(|hint| source.contains(hint))
    {
        return Vec::new();
    }
    let calls = NodeCalls::new(root, source);
    let writes = BindingWrites::new(root, &calls, &[]);
    let ambient = Ambient::new(root, &calls, source, &writes, Environment::Browser);
    descendants(root)
        .filter(|node| node.kind() == "call_expression")
        .filter_map(|registration| {
            let callee = unparenthesized(registration.child_by_field_name("function")?)?;
            let (mut window, "addEventListener") = calls.member(callee)? else {
                return None;
            };
            if ambient.name(callee) != Some("addEventListener") {
                return None;
            }
            for _ in 0..12 {
                if ambient.name(window) == Some("window") {
                    break;
                }
                window = calls.stable_initializer(window, &writes)?;
            }
            if ambient.name(window) != Some("window") {
                return None;
            }
            let mut args = meaningful_children(registration.child_by_field_name("arguments")?);
            if string_literal(args.next()?, source) != Some("message") {
                return None;
            }
            let callback = calls.stable_function(args.next()?, &writes)?;
            let mut event = callback.child_by_field_name("parameter").or_else(|| {
                meaningful_children(callback.child_by_field_name("parameters")?).next()
            })?;
            if event.kind() == "required_parameter" {
                event = event.child_by_field_name("pattern")?;
            }
            if event.kind() != "identifier"
                || calls.unique_binding(event) != Some(event)
                || writes.reassigned(event)
            {
                return None;
            }
            let body = callback.child_by_field_name("body")?;
            let intact_origin =
                !writes.member_changed(event, |name| matches!(name, "origin" | "__proto__"));
            let data = descendants(body).find(|node| {
                event_property(*node, event, "data", source, &calls)
                    && std::iter::successors(node.parent(), Node::parent).find(|owner| {
                        is_function(*owner)
                            || matches!(
                                owner.kind(),
                                "generator_function" | "generator_function_declaration"
                            )
                    }) == Some(callback)
                    && !node.parent().is_some_and(|parent| {
                        parent.kind() == "assignment_expression"
                            && parent.child_by_field_name("left") == Some(*node)
                    })
                    && !(intact_origin && guarded(*node, callback, event, source, &calls, &writes))
            })?;
            Some(RULE.finding(
                location(path, data, source),
                vec![location(path, registration, source)],
            ))
        })
        .collect()
}

fn event_property<'t>(
    value: Node<'t>,
    event: Node<'t>,
    expected: &str,
    source: &str,
    calls: &NodeCalls<'t, '_>,
) -> bool {
    let Some(value) = unparenthesized(value) else {
        return false;
    };
    let member = match value.kind() {
        "member_expression" => value
            .child_by_field_name("property")
            .map(|name| text(name, source)),
        "subscript_expression" => value
            .child_by_field_name("index")
            .and_then(|key| string_literal(key, source)),
        _ => None,
    };
    member == Some(expected)
        && value
            .child_by_field_name("object")
            .and_then(|object| calls.unique_binding(object))
            == Some(event)
}

fn guarded<'t>(
    read: Node<'t>,
    callback: Node<'t>,
    event: Node<'t>,
    source: &str,
    calls: &NodeCalls<'t, '_>,
    writes: &BindingWrites<'_>,
) -> bool {
    let comparison = |condition| origin_test(condition, event, source, calls, writes);
    let mut child = read;
    while let Some(parent) = child.parent().filter(|parent| *parent != callback) {
        if parent.kind() == "if_statement" {
            let accepted = parent.child_by_field_name("condition").and_then(comparison);
            if accepted == Some(true) && parent.child_by_field_name("consequence") == Some(child)
                || accepted == Some(false)
                    && parent.child_by_field_name("alternative") == Some(child)
            {
                return true;
            }
        }
        if parent.kind() == "statement_block"
            && std::iter::successors(child.prev_named_sibling(), Node::prev_named_sibling).any(
                |prior| {
                    prior.kind() == "if_statement"
                        && prior.child_by_field_name("condition").and_then(comparison)
                            == Some(false)
                        && prior
                            .child_by_field_name("consequence")
                            .is_some_and(abrupt_exit)
                },
            )
        {
            return true;
        }
        child = parent;
    }
    false
}

fn abrupt_exit(mut node: Node<'_>) -> bool {
    if node.kind() == "statement_block" {
        let Some(last) = meaningful_children(node).last() else {
            return false;
        };
        node = last;
    }
    matches!(node.kind(), "return_statement" | "throw_statement")
}

fn origin_test<'t>(
    condition: Node<'t>,
    event: Node<'t>,
    source: &str,
    calls: &NodeCalls<'t, '_>,
    writes: &BindingWrites<'_>,
) -> Option<bool> {
    let condition = unparenthesized(condition)?;
    if condition.kind() != "binary_expression" {
        return None;
    }
    let left = condition.child_by_field_name("left")?;
    let right = condition.child_by_field_name("right")?;
    let accepts = match condition.child_by_field_name("operator")?.kind() {
        "===" => true,
        "!==" => false,
        // `if (event.origin !== allowed || other) return;` only falls through
        // when every operand is false, so the origin matched. Likewise
        // `event.origin === allowed && other` only holds when it matched.
        operator @ ("||" | "&&") => {
            let wanted = operator == "&&";
            return [left, right]
                .into_iter()
                .any(|side| origin_test(side, event, source, calls, writes) == Some(wanted))
                .then_some(wanted);
        }
        _ => return None,
    };
    let expected = if event_property(left, event, "origin", source, calls) {
        right
    } else if event_property(right, event, "origin", source, calls) {
        left
    } else {
        return None;
    };
    let expected = unparenthesized(expected)?;
    let expected = calls
        .stable_initializer(expected, writes)
        .unwrap_or(expected);
    (string_literal(expected, source).is_some_and(exact_http_origin)
        || computed_origin(expected, event, source, calls))
    .then_some(accepts)
}

/// An origin read from a URL or location, such as `new URL(frame.src).origin`
/// or `location.origin`: a full scheme, host and port, so comparing against
/// it is as exact as comparing against an origin literal.
fn computed_origin<'t>(
    value: Node<'t>,
    event: Node<'t>,
    source: &str,
    calls: &NodeCalls<'t, '_>,
) -> bool {
    value.kind() == "member_expression"
        && value
            .child_by_field_name("property")
            .is_some_and(|name| text(name, source) == "origin")
        && !event_property(value, event, "origin", source, calls)
}
