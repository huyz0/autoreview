use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{
    descendants, location,
    web::{
        ambient::{Ambient, Environment},
        browser_url::{exact_http_origin, BrowserUrl},
        node_calls::{BindingWrites, NodeCalls},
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

pub(super) fn inspect(path: &str, source: &str, root: Node<'_>) -> Vec<AgentFinding> {
    if !source.contains("location") || !source.contains("get") {
        return Vec::new();
    }
    let calls = NodeCalls::new(root, source);
    let writes = BindingWrites::new(root, &calls, &[]);
    let ambient = Ambient::new(root, &calls, source, &writes, Environment::Browser);
    let browser =
        BrowserUrl::new(root, &calls, source, &writes, &ambient).with_file_initializers(root);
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
            let origin = browser.query_value(destination, fixed_destination_prefix)?;
            Some(RULE.finding(
                location(path, node, source),
                vec![location(path, origin, source)],
            ))
        })
        .collect()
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
