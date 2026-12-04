mod interval;
mod listener;
pub(super) mod migration;
mod prop_snapshot;
mod state_noop;

use std::collections::HashSet;

pub(super) use prop_snapshot::RULE as PROP_SNAPSHOT_RULE;

use super::web::node_calls::NodeCalls;
use super::web::{binding_nodes, first_argument, named_imports};
use super::{children, descendants, location, text, AgentFinding, Node, Rule};

fn class_base(class: Node<'_>) -> Option<Node<'_>> {
    let heritage = children(class).find(|node| node.kind() == "class_heritage")?;
    let parent =
        children(heritage).find(|node| !matches!(node.kind(), "comment" | "implements_clause"))?;
    if parent.kind() == "extends_clause" {
        parent.child_by_field_name("value")
    } else {
        Some(parent)
    }
}

pub(super) const INTERVAL_RULE: Rule = Rule {
    id: "react-use-effect-interval-not-cleared",
    category: "correctness",
    subcategories: &["frontend.effect-cleanup"],
    title: "React effect leaves an interval running",
    message: "This effect starts an interval that remains active on a cleanup path. Clear the same interval in the returned cleanup function.",
    reference: "https://react.dev/reference/react/useEffect",
};

pub(super) const LISTENER_RULE: Rule = Rule {
    id: "react-use-effect-listener-not-removed",
    category: "correctness",
    subcategories: &["frontend.effect-cleanup"],
    title: "React effect leaves an event listener registered",
    message: "A cleanup path leaves this listener registered. Remove it from the same target using the same event, handler, and capture setting.",
    reference: "https://dom.spec.whatwg.org/#dom-eventtarget-removeeventlistener",
};

pub(super) const STATE_NOOP_RULE: Rule = Rule {
    id: "react-redundant-state-setter",
    category: "correctness",
    subcategories: &["frontend.react-state"],
    title: "React state setter receives its current snapshot",
    message: "This React state setter receives the same primitive value captured by the current render. React skips an update when the next state is Object.is-equal; check whether this update is needed.",
    reference: "https://react.dev/reference/react/useState",
};

pub(super) fn inspect(path: &str, source: &str, root: Node<'_>) -> Vec<AgentFinding> {
    let mut findings = migration::inspect(path, source, root);
    findings.extend(state_noop::inspect(path, source, root));
    findings.extend(prop_snapshot::inspect(path, source, root));
    if !source.contains("react") {
        return findings;
    }
    let hooks = imported_hooks(root, source);
    let check_timers = !hooks.is_empty() && !timer_bindings_shadowed(root, source);
    let listener = source.contains("addEventListener").then(|| {
        (
            NodeCalls::new(root, source),
            listener::Bindings::new(root, source),
        )
    });
    if !check_timers && listener.is_none() {
        return findings;
    }
    for call in descendants(root).filter(|node| node.kind() == "call_expression") {
        let Some(function) = call.child_by_field_name("function") else {
            continue;
        };
        let Some(body) = first_argument(call).and_then(callback_body) else {
            continue;
        };
        if check_timers && hooks.contains(&text(function, source)) {
            for (acquire, exit) in interval::findings(body, source) {
                findings.push(INTERVAL_RULE.finding(
                    location(path, exit, source),
                    vec![location(path, acquire, source)],
                ));
            }
        }
        if let Some((calls, bindings)) = &listener {
            if calls.resolve(call, &["react"]) == Some(("react", "useEffect")) {
                for (register, mismatch) in listener::findings(body, bindings) {
                    let related = mismatch
                        .map(|_| location(path, register, source))
                        .into_iter()
                        .collect();
                    findings.push(LISTENER_RULE.finding(
                        location(path, mismatch.unwrap_or(register), source),
                        related,
                    ));
                }
            }
        }
    }
    findings
}

fn imported_hooks<'s>(root: Node<'_>, source: &'s str) -> HashSet<&'s str> {
    named_imports(root, source, "react")
        .filter_map(|(original, local)| (original == "useEffect").then_some(local))
        .filter(|hook| !shadowed(root, source, hook))
        .collect()
}

fn timer_bindings_shadowed(root: Node<'_>, source: &str) -> bool {
    ["setInterval", "clearInterval"].into_iter().any(|name| {
        shadowed(root, source, name)
            || children(root)
                .filter(|part| part.kind() == "import_statement")
                .flat_map(descendants)
                .any(|node| node.kind() == "identifier" && text(node, source) == name)
    })
}

fn shadowed(root: Node<'_>, source: &str, name: &str) -> bool {
    descendants(root)
        .flat_map(binding_nodes)
        .any(|node| text(node, source) == name)
}

fn callback_body(node: Node<'_>) -> Option<Node<'_>> {
    if !matches!(node.kind(), "arrow_function" | "function_expression")
        || node.child(0).is_some_and(|part| part.kind() == "async")
    {
        return None;
    }
    node.child_by_field_name("body")
}
