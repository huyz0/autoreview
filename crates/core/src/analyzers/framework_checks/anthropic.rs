use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::web::node_calls::{string_literal, unparenthesized, BindingWrites, NodeCalls};
use super::{children, descendants, location, text, Rule};

const MODULES: &[&str] = &["@anthropic-ai/sdk"];

pub(super) const MISSING_MAX_TOKENS: Rule = Rule {
    id: "anthropic-messages-missing-max-tokens",
    category: "correctness",
    subcategories: &["api.required-arguments"],
    title: "Anthropic Messages request omits max_tokens",
    message: "Pass max_tokens with the output budget for this Anthropic Messages request.",
    reference: "https://platform.claude.com/docs/en/api/messages/create",
};

pub(super) fn inspect_node(path: &str, source: &str, root: Node<'_>) -> Vec<AgentFinding> {
    if !source.contains(MODULES[0]) || !source.contains("messages") || root.has_error() {
        return Vec::new();
    }
    let calls = NodeCalls::new(root, source);
    let writes = BindingWrites::new(root, &calls, MODULES);
    descendants(root)
        .filter(|node| node.kind() == "call_expression")
        .filter_map(|call| missing_tokens(path, source, &calls, &writes, call))
        .collect()
}

fn missing_tokens<'tree>(
    path: &str,
    source: &str,
    calls: &NodeCalls<'tree, '_>,
    writes: &BindingWrites<'_>,
    call: Node<'tree>,
) -> Option<AgentFinding> {
    let (messages, "create") = calls.member(call.child_by_field_name("function")?)? else {
        return None;
    };
    let (client, "messages") = calls.member(messages)? else {
        return None;
    };
    let client = unparenthesized(client)?;
    let initializer = if client.kind() == "identifier" {
        let binding = calls.unique_reference_binding(client)?;
        if writes.member_changed(binding, |name| matches!(name, "messages" | "create")) {
            return None;
        }
        calls.stable_initializer(client, writes)?
    } else {
        client
    };
    if initializer.kind() != "new_expression"
        || !matches!(
            calls.stable_api_method(initializer, MODULES, writes),
            Some((_, "default" | "Anthropic"))
        )
    {
        return None;
    }
    let options = calls.options_object(super::web::first_argument(call)?, call)?;
    let named = children(options)
        .filter(|node| !node.is_extra())
        .map(|entry| match entry.kind() {
            "pair" => {
                let key = entry.child_by_field_name("key")?;
                match key.kind() {
                    "property_identifier" | "number" => Some(text(key, source)),
                    "string" => string_literal(key, source),
                    _ => None,
                }
            }
            "shorthand_property_identifier" => Some(text(entry, source)),
            _ => None,
        })
        .collect::<Option<Vec<_>>>()?;
    if named.contains(&"max_tokens") {
        return None;
    }
    Some(finding(path, source, call))
}

pub(super) fn finding(path: &str, source: &str, call: Node<'_>) -> AgentFinding {
    let mut anchor = location(path, call, source);
    anchor.snippet = "Anthropic Messages call without max_tokens".into();
    MISSING_MAX_TOKENS.finding(anchor, Vec::new())
}
