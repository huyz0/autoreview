use std::collections::HashMap;

use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::super::ai_output_budget::{node_client_initializer, OPENAI};
use super::super::web::node_calls::{
    blank_string_literal, literal_property, string_literal, unparenthesized, BindingWrites,
    NodeCalls,
};
use super::super::{children, descendants, location, Rule};

pub(in crate::analyzers::framework_checks) const RULE: Rule = Rule {
    id: "openai-chat-system-instruction-required",
    category: "correctness",
    subcategories: &["api.required-arguments"],
    title: "Selected OpenAI chat request lacks an instructional message",
    message: "Include a nonempty system or developer message supported by the selected model in this Chat Completions request.",
    reference: "https://developers.openai.com/api/reference/resources/chat/subresources/completions/methods/create",
};

pub(super) fn inspect<'tree>(
    path: &str,
    source: &str,
    calls: &NodeCalls<'tree, '_>,
    writes: &BindingWrites<'_>,
    call: Node<'tree>,
) -> Option<AgentFinding> {
    stock_client(source, calls, writes, call)?;
    let mut facts = Evidence {
        calls,
        writes,
        source,
        local: HashMap::new(),
        visits_left: 128,
    };
    let options = facts.container(super::super::web::first_argument(call)?, "object")?;
    literal_property(options, "model", source)??;
    let list = literal_property(options, "messages", source)??;
    let list = facts.container(list, "array")?;
    let mut user = false;
    for entry in array_entries(list)? {
        let message = facts.container(entry, "object")?;
        let role = literal_property(message, "role", source)??;
        let role = calls.string_value(role, writes)?;
        match string_literal(role, source)? {
            "user" => {
                literal_property(message, "content", source)??;
                user = true;
            }
            "system" | "developer" => {
                if let Some(content) = literal_property(message, "content", source)? {
                    if !facts.blank_content(content)? {
                        return None;
                    }
                }
            }
            "assistant" | "tool" | "function" => {}
            _ => return None,
        }
    }
    if !user {
        return None;
    }
    let mut anchor = location(path, call, source);
    anchor.snippet = "Selected OpenAI Chat Completions request".into();
    let mut messages = location(path, list, source);
    messages.snippet = "Message list without a nonempty instructional role".into();
    Some(RULE.finding(anchor, vec![messages]))
}

fn stock_client<'tree>(
    source: &str,
    calls: &NodeCalls<'tree, '_>,
    writes: &BindingWrites<'_>,
    call: Node<'tree>,
) -> Option<Node<'tree>> {
    let arguments = call.child_by_field_name("arguments")?;
    if children(arguments).filter(|node| !node.is_extra()).count() != 1 {
        return None;
    }
    let client = node_client_initializer(
        OPENAI.module,
        OPENAI.constructors,
        OPENAI.members,
        calls,
        writes,
        call,
        |name| matches!(name, "baseURL" | "fetch" | "httpAgent"),
    )?;
    if let Some(options) = super::super::web::first_argument(client) {
        let options = calls.options_object(options, client)?;
        if literal_property(options, "fetch", source)?.is_some()
            || literal_property(options, "httpAgent", source)?.is_some()
        {
            return None;
        }
        if let Some(url) = literal_property(options, "baseURL", source)? {
            let url = calls.string_value(url, writes)?;
            if string_literal(url, source)?.trim_end_matches('/') != "https://api.openai.com/v1" {
                return None;
            }
        }
    }
    Some(client)
}

struct Evidence<'a, 'tree, 'source> {
    calls: &'a NodeCalls<'tree, 'source>,
    writes: &'a BindingWrites<'source>,
    source: &'source str,
    local: HashMap<usize, bool>,
    visits_left: usize,
}

impl<'tree> Evidence<'_, 'tree, '_> {
    fn container(&mut self, value: Node<'tree>, want: &str) -> Option<Node<'tree>> {
        let value = message_expression(value)?;
        if value.kind() == want {
            return Some(value);
        }
        if !matches!(value.kind(), "identifier" | "shorthand_property_identifier") {
            return None;
        }
        let binding = self.calls.unique_reference_binding(value)?;
        if !self.private_binding(binding) {
            return None;
        }
        let initializer = message_expression(self.calls.stable_initializer(value, self.writes)?)?;
        (initializer.kind() == want).then_some(initializer)
    }

    fn private_binding(&mut self, binding: Node<'tree>) -> bool {
        if let Some(&known) = self.local.get(&binding.id()) {
            return known;
        }
        self.local.insert(binding.id(), false);
        if self.visits_left == 0 || self.writes.member_changed(binding, |_| true) {
            return false;
        }
        self.visits_left -= 1;
        let Some(declaration) = binding.parent().and_then(|declarator| declarator.parent()) else {
            return false;
        };
        if declaration.kind() != "lexical_declaration"
            || !declaration
                .child(0)
                .is_some_and(|token| token.kind() == "const")
            || declaration
                .parent()
                .is_some_and(|parent| parent.kind() == "export_statement")
        {
            return false;
        }
        let Some(scope) = self.calls.binding_scope(binding) else {
            return false;
        };
        let name = super::super::text(binding, self.source);
        for reference in descendants(scope) {
            if reference == binding
                || !matches!(
                    reference.kind(),
                    "identifier" | "shorthand_property_identifier"
                )
                || super::super::text(reference, self.source) != name
                || self.calls.unique_reference_binding(reference) != Some(binding)
            {
                continue;
            }
            if !self.used_in_request_data(reference) {
                return false;
            }
        }
        self.local.insert(binding.id(), true);
        true
    }

    fn used_in_request_data(&mut self, mut value: Node<'tree>) -> bool {
        while let Some(parent) = value.parent() {
            match parent.kind() {
                "array"
                | "object"
                | "spread_element"
                | "parenthesized_expression"
                | "as_expression"
                | "satisfies_expression" => {}
                "pair" if parent.child_by_field_name("value") == Some(value) => {}
                "variable_declarator" if parent.child_by_field_name("value") == Some(value) => {
                    return parent
                        .child_by_field_name("name")
                        .filter(|binding| binding.kind() == "identifier")
                        .is_some_and(|binding| self.private_binding(binding));
                }
                "arguments" => {
                    let Some(call) = parent.parent() else {
                        return false;
                    };
                    if children(parent).find(|node| !node.is_extra()) != Some(value) {
                        return false;
                    }
                    return stock_client(self.source, self.calls, self.writes, call).is_some();
                }
                _ => return false,
            }
            value = parent;
        }
        false
    }

    fn blank_content(&mut self, value: Node<'tree>) -> Option<bool> {
        if let Some(string) = self.calls.string_value(value, self.writes) {
            return known_blank_string(string, self.source);
        }
        let value = unparenthesized(value)?;
        if value.kind() == "null" {
            return Some(true);
        }
        let parts = self.container(value, "array")?;
        for entry in array_entries(parts)? {
            let part = self.container(entry, "object")?;
            let kind = literal_property(part, "type", self.source)??;
            if string_literal(self.calls.string_value(kind, self.writes)?, self.source)? != "text" {
                return None;
            }
            let text = literal_property(part, "text", self.source)??;
            let text = self.calls.string_value(text, self.writes)?;
            if !known_blank_string(text, self.source)? {
                return Some(false);
            }
        }
        Some(true)
    }
}

fn message_expression(mut value: Node<'_>) -> Option<Node<'_>> {
    loop {
        value = unparenthesized(value)?;
        if !matches!(value.kind(), "as_expression" | "satisfies_expression") {
            return Some(value);
        }
        value = children(value).find(|child| !child.is_extra())?;
    }
}

fn known_blank_string(node: Node<'_>, source: &str) -> Option<bool> {
    if blank_string_literal(node, source) {
        return Some(true);
    }
    string_literal(node, source).map(|_| false)
}

fn array_entries(array: Node<'_>) -> Option<Vec<Node<'_>>> {
    let mut out = Vec::new();
    let mut cursor = array.walk();
    let mut expects_entry = true;
    for child in array.children(&mut cursor).filter(|node| !node.is_extra()) {
        match child.kind() {
            "[" | "]" => {}
            "," if !expects_entry => expects_entry = true,
            "spread_element" => return None,
            _ if child.is_named() && expects_entry => {
                out.push(child);
                expects_entry = false;
            }
            _ => return None,
        }
    }
    Some(out)
}
