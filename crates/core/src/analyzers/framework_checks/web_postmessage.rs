use std::collections::HashSet;

use autoreview_schema::{AgentFinding, Severity};
use tree_sitter::Node;

use super::web::ambient::{write_target, Ambient, Environment};
use super::web::first_argument;
use super::web::node_calls::{property, string_literal, BindingWrites, NodeCalls};
use super::{children, descendants, location, Rule};

pub(super) const RULE: Rule = Rule {
    id: "web-postmessage-wildcard-target-origin",
    category: "security",
    subcategories: &["data-protection.disclosure"],
    title: "Cross-window postMessage accepts any target origin",
    message: "Specify the receiver's exact origin when the message carries nonpublic data.",
    reference: "https://html.spec.whatwg.org/multipage/web-messaging.html#crossDocumentMessages",
};

pub(super) fn inspect(path: &str, source: &str, root: Node<'_>) -> Vec<AgentFinding> {
    if !source.contains("postMessage") || !source.contains('*') {
        return Vec::new();
    }
    let calls = NodeCalls::new(root, source);
    let writes = BindingWrites::new(root, &calls, &[]);
    let ambient = Ambient::new(root, &calls, source, &writes, Environment::Browser);
    let modified_windows: HashSet<_> = descendants(root)
        .filter_map(write_target)
        .filter_map(|target| message_receiver(target, &calls, source))
        .filter_map(|receiver| {
            std::iter::successors(Some(receiver), |node| {
                calls.stable_initializer(*node, &writes)
            })
            .take(8)
            .find_map(|node| window_role(node, &ambient))
        })
        .collect();
    descendants(root)
        .filter(|node| node.kind() == "call_expression" && !node.has_error())
        .filter_map(|call| {
            let receiver = message_receiver(call.child_by_field_name("function")?, &calls, source)?;
            let mut arguments = children(call.child_by_field_name("arguments")?)
                .filter(|argument| argument.kind() != "comment");
            let payload = arguments.next()?;
            let second = arguments.next()?;
            if payload.kind() == "spread_element" || second.kind() == "spread_element" {
                return None;
            }
            let target_origin = if string_literal(second, source) == Some("*") {
                if arguments.any(|argument| argument.kind() == "spread_element") {
                    return None;
                }
                second
            } else {
                if arguments.next().is_some() {
                    return None;
                }
                let options = calls.options_object(second, call)?;
                let (_, value) = property(options, "targetOrigin", source)?;
                if string_literal(value, source) != Some("*") {
                    return None;
                }
                value
            };
            if !other_window(
                receiver,
                &calls,
                &writes,
                &ambient,
                &modified_windows,
                source,
            ) {
                return None;
            }
            let mut finding = RULE.finding(
                location(path, call, source),
                vec![location(path, target_origin, source)],
            );
            finding.severity = Severity::Low;
            Some(finding)
        })
        .collect()
}

fn message_receiver<'tree>(
    target: Node<'tree>,
    calls: &NodeCalls<'tree, '_>,
    source: &str,
) -> Option<Node<'tree>> {
    if let Some((receiver, "postMessage")) = calls.member(target) {
        return Some(receiver);
    }
    if target.kind() == "subscript_expression"
        && string_literal(target.child_by_field_name("index")?, source) == Some("postMessage")
    {
        return target.child_by_field_name("object");
    }
    None
}

fn window_role<'source>(
    node: Node<'_>,
    ambient: &Ambient<'_, '_, 'source>,
) -> Option<&'source str> {
    ambient
        .name(node)
        .filter(|name| matches!(*name, "top" | "parent" | "opener"))
}

fn other_window<'tree>(
    mut receiver: Node<'tree>,
    calls: &NodeCalls<'tree, '_>,
    writes: &BindingWrites<'_>,
    ambient: &Ambient<'_, 'tree, '_>,
    modified_windows: &HashSet<&str>,
    source: &str,
) -> bool {
    for _ in 0..8 {
        if let Some(role) = window_role(receiver, ambient) {
            return !modified_windows.contains(role);
        }
        if receiver.kind() == "call_expression"
            && receiver
                .child_by_field_name("function")
                .and_then(|callee| ambient.name(callee))
                == Some("open")
        {
            let opaque_origin = first_argument(receiver)
                .and_then(|argument| string_literal(argument, source))
                .and_then(|address| address.trim().split_once(':'))
                .is_some_and(|(scheme, _)| {
                    scheme.eq_ignore_ascii_case("data") || scheme.eq_ignore_ascii_case("file")
                });
            return !opaque_origin;
        }
        if calls
            .unique_binding(receiver)
            .is_some_and(|binding| writes.member_changed(binding, |member| member == "postMessage"))
        {
            return false;
        }
        let Some(initializer) = calls.stable_initializer(receiver, writes) else {
            return false;
        };
        receiver = initializer;
    }
    false
}
