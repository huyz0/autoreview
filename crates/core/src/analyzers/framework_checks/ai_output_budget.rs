use std::collections::BTreeMap;

use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::web::node_calls::{string_literal, unparenthesized, BindingWrites, NodeCalls};
use super::{children, descendants, location, text, Rule};

pub(super) const OPENAI_POLICY_SETTING: &str = "artifactChecks.openAiChatCompletionBudget";

pub(super) const ANTHROPIC_REQUIRED: Rule = Rule {
    id: "anthropic-messages-missing-max-tokens",
    category: "correctness",
    subcategories: &["api.required-arguments"],
    title: "Anthropic Messages request omits max_tokens",
    message: "Pass max_tokens with the output budget for this Anthropic Messages request.",
    reference: "https://platform.claude.com/docs/en/api/messages/create",
};

pub(super) const OPENAI_BUDGET: Rule = Rule {
    id: "openai-chat-completion-output-budget-required",
    category: "correctness",
    subcategories: &["api.request-budgets"],
    title: "OpenAI Chat Completions request omits the required output budget",
    message: "Set max_completion_tokens, or max_tokens where required by the selected legacy model.",
    reference: "https://developers.openai.com/api/reference/resources/chat/subresources/completions/methods/create",
};

pub(super) struct SdkRequest {
    pub(super) module: &'static [&'static str],
    pub(super) constructors: &'static [&'static str],
    pub(super) python_constructors: &'static [&'static str],
    pub(super) members: &'static [&'static str],
    pub(super) budget_keys: &'static [&'static str],
    rule: &'static Rule,
    snippet: &'static str,
}

pub(super) const ANTHROPIC: SdkRequest = SdkRequest {
    module: &["@anthropic-ai/sdk"],
    constructors: &["default", "Anthropic"],
    python_constructors: &["anthropic.Anthropic", "anthropic.AsyncAnthropic"],
    members: &["messages", "create"],
    budget_keys: &["max_tokens"],
    rule: &ANTHROPIC_REQUIRED,
    snippet: "Anthropic Messages call without max_tokens",
};

pub(super) const OPENAI: SdkRequest = SdkRequest {
    module: &["openai"],
    constructors: &["default", "OpenAI"],
    python_constructors: &["openai.OpenAI", "openai.AsyncOpenAI"],
    members: &["chat", "completions", "create"],
    budget_keys: &["max_tokens", "max_completion_tokens"],
    rule: &OPENAI_BUDGET,
    snippet: "OpenAI Chat Completions call without an output budget",
};

pub(super) const OPENAI_RESPONSES: SdkRequest = SdkRequest {
    members: &["responses", "create"],
    ..OPENAI
};

pub(super) fn inspect_node(
    path: &str,
    source: &str,
    root: Node<'_>,
    require_openai_budget: bool,
) -> Vec<AgentFinding> {
    if root.has_error() {
        return Vec::new();
    }
    [&ANTHROPIC, &OPENAI]
        .into_iter()
        .take(if require_openai_budget { 2 } else { 1 })
        .filter(|sdk| source.contains(sdk.module[0]) && source.contains(sdk.members[0]))
        .flat_map(|sdk| {
            let calls = NodeCalls::new(root, source);
            let writes = BindingWrites::new(root, &calls, sdk.module);
            descendants(root)
                .filter(|node| node.kind() == "call_expression")
                .filter_map(|call| missing_tokens(sdk, path, source, &calls, &writes, call))
                .collect::<Vec<_>>()
        })
        .collect()
}

fn missing_tokens<'tree>(
    sdk: &SdkRequest,
    path: &str,
    source: &str,
    calls: &NodeCalls<'tree, '_>,
    writes: &BindingWrites<'_>,
    call: Node<'tree>,
) -> Option<AgentFinding> {
    let (_, options) = node_request(sdk, calls, writes, call, |_| false)?;
    let named = object_fields(options, source)?;
    if sdk.budget_keys.iter().any(|key| named.contains_key(key)) {
        return None;
    }
    Some(sdk.finding(path, source, call))
}

pub(super) fn node_request<'tree>(
    sdk: &SdkRequest,
    calls: &NodeCalls<'tree, '_>,
    writes: &BindingWrites<'_>,
    call: Node<'tree>,
    relevant_mutation: impl Fn(&str) -> bool,
) -> Option<(Node<'tree>, Node<'tree>)> {
    let initializer = node_client_initializer(
        sdk.module,
        sdk.constructors,
        sdk.members,
        calls,
        writes,
        call,
        relevant_mutation,
    )?;
    let options = calls.options_object(super::web::first_argument(call)?, call)?;
    Some((initializer, options))
}

pub(super) fn node_client_initializer<'tree>(
    modules: &[&str],
    constructors: &[&str],
    members: &[&str],
    calls: &NodeCalls<'tree, '_>,
    writes: &BindingWrites<'_>,
    call: Node<'tree>,
    relevant_mutation: impl Fn(&str) -> bool,
) -> Option<Node<'tree>> {
    let initializer = node_receiver_origin(members, calls, writes, call, relevant_mutation)?;
    (initializer.kind() == "new_expression"
        && calls
            .stable_api_method(initializer, modules, writes)
            .is_some_and(|(_, name)| constructors.contains(&name)))
    .then_some(initializer)
}

pub(super) fn node_receiver_origin<'tree>(
    members: &[&str],
    calls: &NodeCalls<'tree, '_>,
    writes: &BindingWrites<'_>,
    call: Node<'tree>,
    relevant_mutation: impl Fn(&str) -> bool,
) -> Option<Node<'tree>> {
    let mut client = call.child_by_field_name("function")?;
    for expected in members.iter().rev() {
        let (receiver, member) = calls.member(client)?;
        if member != *expected {
            return None;
        }
        client = receiver;
    }
    let client = unparenthesized(client)?;
    if client.kind() == "identifier" {
        let binding = calls.unique_reference_binding(client)?;
        if writes.member_changed(binding, |name| members.contains(&name) || relevant_mutation(name)) {
            return None;
        }
        calls.stable_initializer(client, writes)
    } else {
        Some(client)
    }
}

pub(super) fn object_fields<'source, 'tree>(
    options: Node<'tree>,
    source: &'source str,
) -> Option<BTreeMap<&'source str, Node<'tree>>> {
    children(options)
        .filter(|node| !node.is_extra())
        .map(|entry| match entry.kind() {
            "pair" => {
                let key = entry.child_by_field_name("key")?;
                let key = match key.kind() {
                    "property_identifier" | "number" => Some(text(key, source)),
                    "string" => string_literal(key, source),
                    _ => None,
                }?;
                Some((key, entry.child_by_field_name("value")?))
            }
            "shorthand_property_identifier" => Some((text(entry, source), entry)),
            _ => None,
        })
        .collect()
}

impl SdkRequest {
    pub(super) fn finding(&self, path: &str, source: &str, call: Node<'_>) -> AgentFinding {
        let mut anchor = location(path, call, source);
        anchor.snippet = self.snippet.into();
        self.rule.finding(anchor, Vec::new())
    }
}
