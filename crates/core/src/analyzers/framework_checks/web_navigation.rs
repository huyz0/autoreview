use std::collections::HashMap;

use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{
    descendants, location,
    web::{
        ambient::{Ambient, Environment},
        browser_url::{exact_http_origin, BrowserUrl},
        is_function,
        node_calls::{unparenthesized, BindingWrites, NodeCalls},
        string_flow::meaningful_children,
    },
    Rule,
};

pub(super) const RULE: Rule = Rule {
    id: "web-browser-query-to-navigation",
    category: "security",
    subcategories: &["output.url"],
    title: "A browser query parameter can select the navigation destination",
    message: "Resolve the destination against a trusted base and allow only expected origins or routes before navigating.",
    reference: "https://html.spec.whatwg.org/multipage/nav-history-apis.html#the-location-interface",
};

struct QueryArgument<'tree> {
    function: Node<'tree>,
    call: Node<'tree>,
    query: Node<'tree>,
}

pub(super) fn inspect(path: &str, source: &str, root: Node<'_>) -> Vec<AgentFinding> {
    if !source.contains("location") || !source.contains("get") {
        return Vec::new();
    }
    let calls = NodeCalls::new(root, source);
    let writes = BindingWrites::new(root, &calls, &[]);
    let ambient = Ambient::new(root, &calls, source, &writes, Environment::Browser);
    let browser =
        BrowserUrl::new(root, &calls, source, &writes, &ambient).with_file_initializers(root);
    let parameters = parameter_origins(root, &calls, &writes, &browser);
    descendants(root)
        .filter_map(|node| {
            let destination = match node.kind() {
                "assignment_expression"
                    if browser.location_member(node.child_by_field_name("left")?)
                        == Some("href") =>
                {
                    node.child_by_field_name("right")?
                }
                "call_expression"
                    if matches!(
                        browser.location_member(node.child_by_field_name("function")?),
                        Some("assign" | "replace")
                    ) =>
                {
                    let mut args = meaningful_children(node.child_by_field_name("arguments")?);
                    let value = args.next()?;
                    if value.kind() == "spread_element" || args.next().is_some() {
                        return None;
                    }
                    value
                }
                _ => return None,
            };
            let parameter = |value| {
                calls
                    .unique_binding(value)
                    .and_then(|binding| parameters.get(&binding.id()))
                    .filter(|source| enclosing_function(node) == Some(source.function))
            };
            let origin =
                browser.query_value_from(destination, fixed_destination_prefix, |value| {
                    parameter(value).is_some()
                })?;
            let related = if let Some(argument) = parameter(origin) {
                vec![
                    location(path, argument.query, source),
                    location(path, argument.call, source),
                ]
            } else {
                vec![location(path, origin, source)]
            };
            Some(RULE.finding(location(path, node, source), related))
        })
        .collect()
}

fn parameter_origins<'tree>(
    root: Node<'tree>,
    calls: &NodeCalls<'tree, '_>,
    writes: &BindingWrites<'_>,
    browser: &BrowserUrl<'_, 'tree, '_>,
) -> HashMap<usize, QueryArgument<'tree>> {
    let mut origins = HashMap::new();
    for call in descendants(root).filter(|node| node.kind() == "call_expression") {
        let Some(function) = call
            .child_by_field_name("function")
            .and_then(|callee| calls.stable_function(callee, writes))
        else {
            continue;
        };
        let Some(arguments) = call.child_by_field_name("arguments") else {
            continue;
        };
        let args = meaningful_children(arguments);
        let parameters = function.child_by_field_name("parameter").into_iter().chain(
            function
                .child_by_field_name("parameters")
                .into_iter()
                .flat_map(meaningful_children),
        );
        for (parameter, argument) in
            parameters.zip(args.take_while(|arg| arg.kind() != "spread_element"))
        {
            let binding = if parameter.kind() == "required_parameter" {
                parameter.child_by_field_name("pattern")
            } else {
                Some(parameter)
            };
            let Some(binding) = binding.filter(|binding| {
                binding.kind() == "identifier"
                    && calls.unique_binding(*binding) == Some(*binding)
                    && !writes.reassigned(*binding)
            }) else {
                continue;
            };
            if let Some(query) = browser
                .query_value(argument, fixed_destination_prefix)
                .filter(|_| reachable_branch(call))
            {
                origins.entry(binding.id()).or_insert(QueryArgument {
                    function,
                    call,
                    query,
                });
            }
        }
    }
    origins
}

fn enclosing_function(node: Node<'_>) -> Option<Node<'_>> {
    std::iter::successors(node.parent(), Node::parent).find(|parent| is_function(*parent))
}

fn reachable_branch(mut node: Node<'_>) -> bool {
    while let Some(parent) = node.parent() {
        if is_function(parent) {
            break;
        }
        if matches!(parent.kind(), "if_statement" | "ternary_expression") {
            if let Some(condition) = parent
                .child_by_field_name("condition")
                .and_then(unparenthesized)
            {
                if condition.kind() == "false"
                    && parent.child_by_field_name("consequence") == Some(node)
                    || condition.kind() == "true"
                        && parent.child_by_field_name("alternative") == Some(node)
                {
                    return false;
                }
            }
        }
        node = parent;
    }
    true
}

fn fixed_destination_prefix(prefix: &str) -> bool {
    let prefix = prefix.trim_start_matches(|ch: char| ch <= ' ');
    if prefix.starts_with(['?', '#']) || prefix.starts_with("./") || prefix.starts_with("../") {
        return true;
    }
    if let Some(path) = prefix.strip_prefix('/') {
        // A lone slash can still become the start of an authority.
        return path.as_bytes().first().is_some_and(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b'?' | b'#')
        });
    }
    let Some((scheme, remainder)) = prefix.split_once("://") else {
        return false;
    };
    let Some(end) = remainder.find(['/', '?', '#']) else {
        return false;
    };
    exact_http_origin(&prefix[..scheme.len() + 3 + end])
}
