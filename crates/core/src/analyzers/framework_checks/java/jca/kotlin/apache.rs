use tree_sitter::Node;

use super::{children, descendants, location, text, AgentFinding, Rule};

pub(super) const DEFAULT_CLIENT: &str = "org.apache.http.impl.client.DefaultHttpClient";

pub(in crate::analyzers::framework_checks) const RULE: Rule = Rule {
    id: "kotlin-apache-default-httpclient-deprecated",
    ..super::super::super::apache::DEPRECATED
};

pub(super) fn inspect<'source>(
    path: &str,
    source: &'source str,
    root: Node<'_>,
    resolve: &impl Fn(&'source str) -> Option<&'source str>,
) -> Vec<AgentFinding> {
    descendants(root)
        .filter(|call| call.kind() == "call_expression" && !call.has_error())
        .filter_map(|call| {
            let mut parts = children(call).filter(|child| !child.is_extra());
            let callee = parts.next()?;
            if !matches!(callee.kind(), "identifier" | "navigation_expression")
                || resolve(text(callee, source)) != Some(DEFAULT_CLIENT)
                || !parts
                    .next()
                    .is_some_and(|args| args.kind() == "value_arguments")
                || parts.next().is_some()
            {
                return None;
            }
            let mut anchor = location(path, call, source);
            anchor.snippet = "Apache DefaultHttpClient constructor".into();
            let name = text(callee, source).trim_matches('`');
            let import = || {
                children(root).find(|node| {
                    if node.kind() != "import" {
                        return false;
                    }
                    let mut parts = children(*node).filter(|child| !child.is_extra());
                    parts
                        .next()
                        .is_some_and(|qualified| text(qualified, source) == DEFAULT_CLIENT)
                        && parts.next().map_or("DefaultHttpClient", |alias| {
                            text(alias, source).trim_matches('`')
                        }) == name
                })
            };
            let related = (callee.kind() == "identifier")
                .then(import)
                .flatten()
                .map(|node| location(path, node, source))
                .into_iter()
                .collect();
            Some(RULE.finding(anchor, related))
        })
        .collect()
}
