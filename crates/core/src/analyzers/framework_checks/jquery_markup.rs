use std::collections::HashSet;

use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{
    descendants, location,
    web::{
        ambient::{write_target, Ambient, Environment},
        browser_url::BrowserUrl,
        node_calls::{string_literal, unparenthesized, BindingWrites, NodeCalls},
        string_flow::meaningful_children,
    },
    web_evaluation, Rule,
};

const JQUERY: &[&str] = &["jquery"];

pub(super) const RULE: Rule = Rule {
    id: "web-jquery-url-input-to-markup",
    category: "security",
    subcategories: &["output.html"],
    title: "Browser URL data flows into a jQuery markup operation",
    message: "Insert URL-derived values with a text API. Sanitize untrusted markup before a jQuery method parses or inserts it.",
    reference: "https://api.jquery.com/html/",
};

pub(super) fn inspect(path: &str, source: &str, root: Node<'_>) -> Vec<AgentFinding> {
    if !source.contains("location") || !(source.contains("jquery") || source.contains("jQuery")) {
        return Vec::new();
    }
    let calls = NodeCalls::new(root, source);
    let writes = BindingWrites::new(root, &calls, JQUERY);
    let ambient = Ambient::new(root, &calls, source, &writes, Environment::Browser);
    let browser = BrowserUrl::new(root, &calls, source, &writes, &ambient);
    let replaced_static_methods: HashSet<_> = descendants(root)
        .filter_map(write_target)
        .filter_map(|target| member(unparenthesized(target)?, &calls, source))
        .filter(|(receiver, method)| {
            matches!(*method, "parseHTML" | "globalEval")
                && factory(*receiver, &calls, &writes, &ambient)
        })
        .map(|(_, method)| method)
        .collect();
    descendants(root)
        .filter(|node| node.kind() == "call_expression")
        .filter_map(|call| {
            let callee = unparenthesized(call.child_by_field_name("function")?)?;
            let mut args = meaningful_children(call.child_by_field_name("arguments")?);
            let origin = if let Some((receiver, method)) = member(callee, &calls, source) {
                match method {
                    "html" => {
                        collection(receiver, method, &calls, &writes, &ambient)?;
                        let [value] = args.collect::<Vec<_>>().try_into().ok()?;
                        browser.origin(value, 20)?
                    }
                    "wrap" | "wrapAll" | "wrapInner" => {
                        collection(receiver, method, &calls, &writes, &ambient)?;
                        let [value] = args.collect::<Vec<_>>().try_into().ok()?;
                        markup_constructor(std::iter::once(value), &browser)?
                    }
                    "append" | "prepend" | "before" | "after" | "replaceWith" => {
                        collection(receiver, method, &calls, &writes, &ambient)?;
                        args.find_map(|value| browser.origin(value, 20))?
                    }
                    "parseHTML"
                        if factory(receiver, &calls, &writes, &ambient)
                            && !replaced_static_methods.contains(method)
                            && !writes.namespace_member_changed(JQUERY, |key| key == method) =>
                    {
                        browser.origin(args.next()?, 20)?
                    }
                    "globalEval"
                        if factory(receiver, &calls, &writes, &ambient)
                            && !replaced_static_methods.contains(method)
                            && !writes.namespace_member_changed(JQUERY, |key| key == method) =>
                    {
                        let value = args.next()?;
                        if args.count() > 2
                            || browser
                                .fixed_text_prefix(value)
                                .trim_start()
                                .starts_with('<')
                        {
                            return None;
                        }
                        let origin = browser.origin(value, 20)?;
                        return Some(web_evaluation::finding(path, source, call, value, origin));
                    }
                    _ if factory(callee, &calls, &writes, &ambient) => {
                        markup_constructor(args, &browser)?
                    }
                    _ => return None,
                }
            } else if factory(callee, &calls, &writes, &ambient) {
                markup_constructor(args, &browser)?
            } else {
                return None;
            };
            let mut finding = RULE.finding(
                location(path, call, source),
                vec![location(path, origin, source)],
            );
            if let Some(meta) = finding.meta.as_mut() {
                meta.insert("cwe".into(), serde_json::json!(["CWE-79"]));
            }
            Some(finding)
        })
        .collect()
}

fn markup_constructor<'tree>(
    mut args: impl Iterator<Item = Node<'tree>>,
    browser: &BrowserUrl<'_, 'tree, '_>,
) -> Option<Node<'tree>> {
    let value = args.next()?;
    if value.kind() == "spread_element" || args.count() > 1 {
        return None;
    }
    let prefix = browser.fixed_text_prefix(value);
    if prefix.trim_start().starts_with('<') {
        return browser.origin(value, 20);
    }
    browser.query_value(value, |prefix| {
        prefix
            .trim_start()
            .chars()
            .next()
            .is_some_and(|first| first != '<')
    })
}

fn member<'tree, 'source>(
    value: Node<'tree>,
    calls: &NodeCalls<'tree, 'source>,
    source: &'source str,
) -> Option<(Node<'tree>, &'source str)> {
    if value.kind() == "subscript_expression" {
        return Some((
            value.child_by_field_name("object")?,
            string_literal(value.child_by_field_name("index")?, source)?,
        ));
    }
    calls.member(value)
}

fn collection<'tree>(
    mut value: Node<'tree>,
    method: &str,
    calls: &NodeCalls<'tree, '_>,
    writes: &BindingWrites<'_>,
    ambient: &Ambient<'_, 'tree, '_>,
) -> Option<Node<'tree>> {
    if writes.namespace_member_changed(JQUERY, |key| matches!(key, "fn" | "prototype")) {
        return None;
    }
    for _ in 0..12 {
        value = unparenthesized(value)?;
        if value.kind() == "call_expression" {
            return factory(
                value.child_by_field_name("function")?,
                calls,
                writes,
                ambient,
            )
            .then_some(value);
        }
        let binding = calls.unique_reference_binding(value)?;
        if writes.member_changed(binding, |key| key == method) {
            return None;
        }
        value = calls.stable_initializer(value, writes)?;
    }
    None
}

fn factory<'tree>(
    mut value: Node<'tree>,
    calls: &NodeCalls<'tree, '_>,
    writes: &BindingWrites<'_>,
    ambient: &Ambient<'_, 'tree, '_>,
) -> bool {
    for _ in 0..12 {
        let Some(reference) = unparenthesized(value) else {
            return false;
        };
        let binding = calls.unique_reference_binding(reference);
        if binding.is_some_and(|binding| writes.reassigned(binding)) {
            return false;
        }
        if ambient.name(reference) == Some("jQuery")
            || calls.esm_default_import(reference, "jquery").is_some()
            || (calls.namespace_module(reference, JQUERY).is_some()
                && binding.is_none_or(|binding| {
                    binding
                        .parent()
                        .is_none_or(|parent| parent.kind() != "namespace_import")
                }))
        {
            return true;
        }
        let Some(initializer) = calls
            .stable_initializer(reference, writes)
            .or_else(|| iife_argument(binding?))
        else {
            return false;
        };
        value = initializer;
    }
    false
}

fn iife_argument(binding: Node<'_>) -> Option<Node<'_>> {
    let params = binding.parent()?;
    if params.kind() != "formal_parameters" || binding.kind() != "identifier" {
        return None;
    }
    let position = meaningful_children(params).position(|param| param == binding)?;
    let mut function = params.parent()?;
    if !matches!(function.kind(), "function_expression" | "arrow_function") {
        return None;
    }
    while let Some(parent) = function
        .parent()
        .filter(|node| node.kind() == "parenthesized_expression")
    {
        function = parent;
    }
    let call = function.parent()?;
    if call.kind() != "call_expression" || call.child_by_field_name("function") != Some(function) {
        return None;
    }
    meaningful_children(call.child_by_field_name("arguments")?)
        .take_while(|argument| argument.kind() != "spread_element")
        .nth(position)
}
