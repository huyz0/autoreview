use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{
    descendants, location, text,
    web::{
        ambient::{Ambient, Environment},
        browser_url::BrowserUrl,
        node_calls::{literal_property, string_literal, BindingWrites, NodeCalls},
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
            let origin = browser.query_value(value, fixed_prefix)?;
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
