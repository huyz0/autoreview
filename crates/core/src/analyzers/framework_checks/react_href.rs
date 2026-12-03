use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{
    descendants, location, text,
    web::{
        ambient::{Ambient, Environment},
        browser_url::BrowserUrl,
        node_calls::{literal_property, string_literal, unparenthesized, BindingWrites, NodeCalls},
        string_flow::meaningful_children,
    },
    Rule,
};

const REACT: &[&str] = &["react"];

pub(super) const RULE: Rule = Rule {
    id: "react-url-input-to-link-href",
    category: "security",
    subcategories: &["output.url"],
    title: "A React link derives its URL scheme from a browser query parameter",
    message: "Build the link from a fixed scheme or validate the parsed URL against your allowed schemes before rendering it.",
    reference: "https://react.dev/reference/react-dom/components/common",
};

pub(super) fn inspect(path: &str, source: &str, root: Node<'_>) -> Vec<AgentFinding> {
    if !source.contains("href") || !source.contains("location") {
        return Vec::new();
    }
    let calls = NodeCalls::new(root, source);
    let writes = BindingWrites::new(root, &calls, REACT);
    let ambient = Ambient::new(root, &calls, source, &writes, Environment::Browser);
    let browser = BrowserUrl::new(root, &calls, source, &writes, &ambient);
    descendants(root)
        .filter_map(|node| {
            let value = match node.kind() {
                "jsx_opening_element" | "jsx_self_closing_element" => jsx_href(node, source)?,
                "call_expression" => {
                    if calls.stable_api_method(node, REACT, &writes)
                        != Some(("react", "createElement"))
                        && calls.stable_api_export_method(node, REACT, &writes)
                            != Some(("react", "default", "createElement"))
                    {
                        return None;
                    }
                    let mut args = meaningful_children(node.child_by_field_name("arguments")?);
                    if !matches!(string_literal(args.next()?, source), Some("a" | "area")) {
                        return None;
                    }
                    let props = calls.options_object(args.next()?, node)?;
                    literal_property(props, "href", source)??
                }
                _ => return None,
            };
            let initialize = |value| calls.stable_initializer(value, &writes);
            let origin = query_scheme(value, source, &browser, &initialize, 16)?;
            Some(RULE.finding(
                location(path, node, source),
                vec![location(path, origin, source)],
            ))
        })
        .collect()
}

fn jsx_href<'t>(tag: Node<'t>, source: &str) -> Option<Node<'t>> {
    if !matches!(text(tag.child_by_field_name("name")?, source), "a" | "area") {
        return None;
    }
    for attribute in meaningful_children(tag).rev() {
        if attribute.kind() == "jsx_expression" {
            return None;
        }
        if attribute.kind() == "jsx_attribute" {
            let mut parts = meaningful_children(attribute);
            if text(parts.next()?, source) == "href" {
                let value = parts.next()?;
                return (value.kind() == "jsx_expression")
                    .then(|| meaningful_children(value).next())?;
            }
        }
    }
    None
}

fn query_scheme<'t>(
    value: Node<'t>,
    source: &str,
    browser: &BrowserUrl<'_, 't, '_>,
    initialize: &impl Fn(Node<'t>) -> Option<Node<'t>>,
    fuel: usize,
) -> Option<Node<'t>> {
    let fuel = fuel.checked_sub(1)?;
    let value = unparenthesized(value)?;
    let trace = |part| query_scheme(part, source, browser, initialize, fuel);
    match value.kind() {
        "identifier" => trace(initialize(value)?),
        "call_expression" => browser.query_lookup(value, fuel),
        "template_substitution" => trace(meaningful_children(value).next()?),
        "template_string" | "binary_expression" => {
            let mut prefix = String::new();
            append_prefix(value, source, initialize, &mut prefix, &mut 24);
            if fixed_prefix(&prefix) {
                return None;
            }
            if value.kind() == "template_string" {
                meaningful_children(value)
                    .filter(|part| part.kind() == "template_substitution")
                    .find_map(trace)
            } else if value.child_by_field_name("operator")?.kind() == "+" {
                trace(value.child_by_field_name("left")?)
                    .or_else(|| trace(value.child_by_field_name("right")?))
            } else {
                None
            }
        }
        "ternary_expression" => {
            let condition = unparenthesized(value.child_by_field_name("condition")?)?;
            let branches: &[&str] = match condition.kind() {
                "true" => &["consequence"],
                "false" => &["alternative"],
                _ => &["consequence", "alternative"],
            };
            branches
                .iter()
                .filter_map(|field| value.child_by_field_name(*field))
                .find_map(trace)
        }
        _ => None,
    }
}

// Collect the contiguous fixed text at the start of the expression.
// Returning false tells the caller that later text cannot extend that prefix.
fn append_prefix<'t>(
    value: Node<'t>,
    source: &str,
    initialize: &impl Fn(Node<'t>) -> Option<Node<'t>>,
    prefix: &mut String,
    remaining: &mut usize,
) -> bool {
    if *remaining == 0 || prefix.len() >= 16 {
        return false;
    }
    *remaining -= 1;
    let Some(value) = unparenthesized(value) else {
        return false;
    };
    let mut append = |part| append_prefix(part, source, initialize, prefix, remaining);
    match value.kind() {
        "identifier" => initialize(value).is_some_and(append),
        "binary_expression"
            if value
                .child_by_field_name("operator")
                .is_some_and(|op| op.kind() == "+") =>
        {
            value.child_by_field_name("left").is_some_and(&mut append)
                && value.child_by_field_name("right").is_some_and(append)
        }
        "template_string" => {
            for part in meaningful_children(value) {
                if part.kind() != "string_fragment" || prefix.len() >= 16 {
                    return false;
                }
                prefix.push_str(text(part, source));
            }
            true
        }
        _ => {
            let Some(literal) = string_literal(value, source) else {
                return false;
            };
            prefix.push_str(literal);
            true
        }
    }
}

fn fixed_prefix(prefix: &str) -> bool {
    let prefix = prefix.trim_start();
    prefix.starts_with(['#', '?', '/'])
        || prefix.starts_with("./")
        || prefix.starts_with("../")
        || ["https:", "http:"].iter().any(|scheme| {
            prefix
                .get(..scheme.len())
                .is_some_and(|head| head.eq_ignore_ascii_case(scheme))
        })
}
