use tree_sitter::Node;

use super::web::ambient::{Ambient, Environment};
use super::web::node_calls::{string_literal, BindingWrites, NodeCalls};
use super::web::string_flow::meaningful_children;
use super::{descendants, location, AgentFinding, Rule};

pub(super) const OBJECT_URL: Rule = Rule {
    id: "javascript-object-url-overwritten-before-revocation",
    category: "correctness",
    subcategories: &["resource.lifecycle"],
    title: "Replacing the object URL loses the original URL",
    message: "The original object URL is overwritten before cleanup, so this revocation only releases the replacement. Revoke each object URL after its last use.",
    reference: "https://developer.mozilla.org/en-US/docs/Web/API/URL/revokeObjectURL_static",
};

pub(super) const ABORT_LISTENER: Rule = Rule {
    id: "javascript-abort-listener-cleanup-uses-new-callback",
    category: "correctness",
    subcategories: &["resource.lifecycle"],
    title: "Abort listener cleanup uses a different callback object",
    message: "Each inline function creates a different callback. Pass the same callback object to addEventListener and removeEventListener.",
    reference: "https://developer.mozilla.org/en-US/docs/Web/API/EventTarget/removeEventListener#matching_event_listeners_for_removal",
};

pub(super) fn inspect(path: &str, source: &str, root: Node<'_>) -> Vec<AgentFinding> {
    let urls = source.contains("createObjectURL") && source.contains("revokeObjectURL");
    let signals = source.contains("AbortController") && source.contains("removeEventListener");
    if root.has_error() || !(urls || signals) {
        return Vec::new();
    }
    let calls = NodeCalls::new(root, source);
    let writes = BindingWrites::new(root, &calls, &[]);
    let ambient = Ambient::new(root, &calls, source, &writes, Environment::Browser);
    let mut findings = Vec::new();
    for statement in descendants(root).filter(|node| node.kind() == "expression_statement") {
        let Some(call) = statement_call(statement) else {
            continue;
        };
        let Some((receiver, method)) = calls.direct_member_call(call) else {
            continue;
        };
        match method {
            "revokeObjectURL" if urls && ambient.name(receiver) == Some("URL") => {
                if let Some(evidence) = overwritten_url(statement, call, &calls, &ambient) {
                    findings.push(
                        OBJECT_URL.finding(
                            location(path, call, source),
                            evidence
                                .into_iter()
                                .map(|node| location(path, node, source))
                                .collect(),
                        ),
                    );
                }
            }
            "removeEventListener" if signals => {
                if let Some(evidence) =
                    mismatched_abort_listener(statement, call, receiver, source, &calls, &ambient)
                {
                    findings.push(
                        ABORT_LISTENER.finding(
                            location(path, call, source),
                            evidence
                                .into_iter()
                                .map(|node| location(path, node, source))
                                .collect(),
                        ),
                    );
                }
            }
            _ => {}
        }
    }
    findings
}

fn overwritten_url<'t>(
    cleanup: Node<'t>,
    revoke: Node<'t>,
    calls: &NodeCalls<'t, '_>,
    ambient: &Ambient<'_, 't, '_>,
) -> Option<[Node<'t>; 2]> {
    let binding = calls.unique_binding(only_child(revoke.child_by_field_name("arguments")?)?)?;
    let update = previous(cleanup)?;
    let assignment = only_child(update)?;
    if update.kind() != "expression_statement"
        || assignment.kind() != "assignment_expression"
        || calls.unique_binding(assignment.child_by_field_name("left")?)? != binding
    {
        return None;
    }
    let replacement = assignment.child_by_field_name("right")?;
    if !creates_url(replacement, calls, ambient) {
        return None;
    }
    let (original_name, original) = declaration(previous(update)?, "let")?;
    (original_name == binding && creates_url(original, calls, ambient))
        .then_some([original, replacement])
}

fn creates_url<'t>(
    value: Node<'t>,
    calls: &NodeCalls<'t, '_>,
    ambient: &Ambient<'_, 't, '_>,
) -> bool {
    (|| {
        let (receiver, method) = calls.direct_member_call(value)?;
        let blob = only_child(value.child_by_field_name("arguments")?)?;
        Some(
            method == "createObjectURL"
                && ambient.name(receiver) == Some("URL")
                && blob.kind() == "identifier",
        )
    })()
    .unwrap_or(false)
}

fn mismatched_abort_listener<'t>(
    cleanup: Node<'t>,
    remove: Node<'t>,
    receiver: Node<'t>,
    source: &str,
    calls: &NodeCalls<'t, '_>,
    ambient: &Ambient<'_, 't, '_>,
) -> Option<[Node<'t>; 2]> {
    inline_abort_listener(remove, source)?;
    let setup = previous(cleanup)?;
    let add = statement_call(setup)?;
    let (target, "addEventListener") = calls.direct_member_call(add)? else {
        return None;
    };
    inline_abort_listener(add, source)?;
    let signal_declaration = previous(setup)?;
    let (signal, value) = declaration(signal_declaration, "const")?;
    if calls.unique_binding(receiver)? != signal || calls.unique_binding(target)? != signal {
        return None;
    }
    let (controller_ref, "signal") = calls.member(value)? else {
        return None;
    };
    let (controller, constructor) = declaration(previous(signal_declaration)?, "const")?;
    (calls.unique_binding(controller_ref)? == controller
        && constructor.kind() == "new_expression"
        && ambient.name(constructor.child_by_field_name("constructor")?) == Some("AbortController"))
    .then_some([constructor, add])
}

fn inline_abort_listener(call: Node<'_>, source: &str) -> Option<()> {
    let mut args = meaningful_children(call.child_by_field_name("arguments")?);
    if string_literal(args.next()?, source)? != "abort" {
        return None;
    }
    let listener = args.next()?;
    (matches!(listener.kind(), "arrow_function" | "function_expression") && args.next().is_none())
        .then_some(())
}

fn declaration<'t>(statement: Node<'t>, kind: &str) -> Option<(Node<'t>, Node<'t>)> {
    if statement.kind() != "lexical_declaration"
        || statement.child_by_field_name("kind")?.kind() != kind
    {
        return None;
    }
    let declarator = only_child(statement)?;
    let name = declarator.child_by_field_name("name")?;
    (name.kind() == "identifier").then_some((name, declarator.child_by_field_name("value")?))
}

fn only_child(node: Node<'_>) -> Option<Node<'_>> {
    let mut parts = meaningful_children(node);
    let part = parts.next()?;
    parts.next().is_none().then_some(part)
}

fn previous(node: Node<'_>) -> Option<Node<'_>> {
    std::iter::successors(node.prev_named_sibling(), Node::prev_named_sibling)
        .find(|node| !node.is_extra())
}

fn statement_call(statement: Node<'_>) -> Option<Node<'_>> {
    let call = only_child(statement)?;
    (statement.kind() == "expression_statement" && call.kind() == "call_expression").then_some(call)
}
