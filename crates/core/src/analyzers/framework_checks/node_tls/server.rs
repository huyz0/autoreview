use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::super::web::first_argument;
use super::super::web::node_calls::{literal_property, string_literal, BindingWrites, NodeCalls};
use super::super::{descendants, location, Rule};

const MODULES: &[&str] = &["https", "node:https", "tls", "node:tls"];

pub(in crate::analyzers::framework_checks) const RULE: Rule = Rule {
    id: "node-tls-server-allows-legacy-minimum-version",
    category: "security",
    subcategories: &["transport.tls"],
    title: "Node.js TLS server specifies a legacy minimum protocol version",
    message: "Use TLS 1.2 or later as the minimum version for this server.",
    reference: "https://nodejs.org/api/tls.html#tlscreatesecurecontextoptions",
};

pub(super) fn inspect(path: &str, source: &str, root: Node<'_>) -> Vec<AgentFinding> {
    if !source.contains("minVersion") || !source.contains("TLSv1") {
        return Vec::new();
    }
    let calls = NodeCalls::new(root, source);
    let writes = BindingWrites::new(root, &calls, MODULES);
    descendants(root)
        .filter(|node| node.kind() == "call_expression" && !node.has_error())
        .filter_map(|call| {
            let (_, "createServer") = calls.stable_api_method(call, MODULES, &writes)? else {
                return None;
            };
            let object = calls.options_object(first_argument(call)?, call)?;
            for other in ["secureOptions", "secureProtocol", "secureContext"] {
                if literal_property(object, other, source)?.is_some() {
                    return None;
                }
            }

            let minimum = literal_property(object, "minVersion", source)??;
            if !matches!(string_literal(minimum, source), Some("TLSv1" | "TLSv1.1")) {
                return None;
            }
            let mut site = location(path, call, source);
            site.snippet = "createServer with legacy minVersion".into();
            Some(RULE.finding(site, vec![location(path, minimum, source)]))
        })
        .collect()
}
