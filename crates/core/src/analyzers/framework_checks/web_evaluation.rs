use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::web::ambient::Ambient;
use super::web::browser_url::BrowserUrl;
use super::web::evaluation::{self, Environment, Evaluation};
use super::web::node_calls::{BindingWrites, NodeCalls};
use super::{descendants, location, Rule};

pub(super) const RULE: Rule = Rule {
    id: "javascript-browser-url-to-dynamic-code",
    category: "security",
    subcategories: &["injection.code"],
    title: "Browser URL data reaches dynamically compiled JavaScript",
    message: "Keep JavaScript source fixed and use URL values as data. Pass a function to browser timers.",
    reference: "https://html.spec.whatwg.org/multipage/timers-and-user-prompts.html#timers",
};

pub(super) fn inspect(path: &str, source: &str, root: Node<'_>) -> Vec<AgentFinding> {
    if !source.contains("location") || !evaluation::has_hint(source, Environment::Browser) {
        return Vec::new();
    }
    let calls = NodeCalls::new(root, source);
    let writes = BindingWrites::new(root, &calls, &[]);
    let ambient = Ambient::new(root, &calls, source, &writes, Environment::Browser);
    let evaluation = Evaluation {
        calls: &calls,
        ambient: &ambient,
        writes: &writes,
        environment: Environment::Browser,
    };
    let browser = BrowserUrl::new(root, &calls, source, &writes, &ambient);
    descendants(root)
        .filter_map(|node| {
            let (origin, argument) = evaluation
                .code_arguments(node)?
                .into_iter()
                .find_map(|argument| Some((browser.origin(argument, 24)?, argument)))?;
            Some(finding(path, source, node, argument, origin))
        })
        .collect()
}

pub(super) fn finding(
    path: &str,
    source: &str,
    node: Node<'_>,
    argument: Node<'_>,
    origin: Node<'_>,
) -> AgentFinding {
    let evidence = std::iter::once(origin)
        .chain((origin != argument).then_some(argument))
        .map(|node| location(path, node, source))
        .collect();
    let mut finding = RULE.finding(location(path, node, source), evidence);
    finding
        .meta
        .get_or_insert_with(Default::default)
        .insert("cwe".into(), serde_json::json!(["CWE-95"]));
    finding
}
