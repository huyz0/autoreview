use autoreview_schema::{AgentFinding, Severity};
use tree_sitter::Node;

use super::node_http::{optional_call, standard_authority};
use super::node_transfer::{adjacent_constructor, transport_unmodified};
use super::{constant_url, string_literal, BindingWrites, NodeCalls};
use crate::analyzers::framework_checks::{children, descendants, location, text, Rule};

const MODULES: &[&str] = &["node-rest-client"];

pub(in crate::analyzers::framework_checks) const RULE: Rule = Rule {
    id: "node-rest-client-cleartext-request",
    category: "security",
    subcategories: &["transport.tls"],
    title: "node-rest-client sends a request to a remote cleartext HTTP destination",
    message: "Use HTTPS for remote requests that require confidentiality or integrity.",
    reference: "https://github.com/aacerox/node-rest-client",
};

pub(in crate::analyzers::framework_checks) fn inspect(
    path: &str,
    source: &str,
    root: Node<'_>,
) -> Vec<AgentFinding> {
    if root.has_error() || !source.contains(MODULES[0]) || !source.contains("://") {
        return Vec::new();
    }
    let calls = NodeCalls::new(root, source);
    let writes = BindingWrites::new(root, &calls, MODULES);
    if !transport_unmodified(root, &calls, &writes, source, MODULES, "Client") {
        return Vec::new();
    }
    descendants(root)
        .filter(|call| call.kind() == "call_expression")
        .filter_map(|call| request(path, source, call, &calls, &writes))
        .collect()
}

fn request<'tree>(
    path: &str,
    source: &str,
    call: Node<'tree>,
    calls: &NodeCalls<'tree, '_>,
    writes: &BindingWrites<'_>,
) -> Option<AgentFinding> {
    if optional_call(call) {
        return None;
    }
    let (receiver, method) = calls.member(call.child_by_field_name("function")?)?;
    if !matches!(method, "get" | "post" | "put" | "delete" | "patch") {
        return None;
    }
    let mut args = children(call.child_by_field_name("arguments")?).filter(|arg| !arg.is_extra());
    let url = constant_url(args.next()?, calls, writes, source, "http")?;
    let destination = string_literal(url, source)?;
    let authority = destination.trim().split_once("://")?.1;
    if authority.starts_with('[')
        || destination.contains(['{', '}', '$'])
        || !standard_authority(destination)
    {
        return None;
    }
    let next = args.next()?;
    let (options, callback) = if let Some(callback) = args.next() {
        let options = calls.options_object(next, call)?;
        if !bounded_options(options, source) {
            return None;
        }
        (Some(options), callback)
    } else {
        (None, next)
    };
    if args.next().is_some() || !matches!(callback.kind(), "function_expression" | "arrow_function")
    {
        return None;
    }
    let constructor = if receiver.kind() == "new_expression" {
        if children(receiver.child_by_field_name("arguments")?).any(|arg| !arg.is_extra()) {
            return None;
        }
        receiver
    } else {
        let binding = calls.unique_reference_binding(receiver)?;
        if writes.member_changed(binding, |name| name == method) {
            return None;
        }
        let parent = call.parent()?;
        let statement = match parent.kind() {
            "expression_statement" | "return_statement" => parent,
            "variable_declarator" if parent.child_by_field_name("value") == Some(call) => {
                let declaration = parent.parent()?;
                if children(declaration)
                    .filter(|node| node.kind() == "variable_declarator")
                    .count()
                    != 1
                {
                    return None;
                }
                declaration
            }
            _ => return None,
        };
        adjacent_constructor(statement, receiver, options, calls, writes)?
    };
    if calls.stable_api_method(constructor, MODULES, writes) != Some((MODULES[0], "Client")) {
        return None;
    }
    let mut site = location(path, call, source);
    site.snippet = "Client uses a remote HTTP destination".into();
    let related = [
        (Some(constructor), "Stock client is constructed here"),
        (Some(url), "Remote HTTP destination [redacted]"),
        (options, "Bounded request options [redacted]"),
    ]
    .into_iter()
    .filter_map(|(node, label)| {
        let mut evidence = location(path, node?, source);
        evidence.snippet = label.into();
        Some(evidence)
    })
    .collect();
    let mut hit = RULE.finding(site, related);
    hit.severity = Severity::Low;
    Some(hit)
}

fn bounded_options(options: Node<'_>, source: &str) -> bool {
    children(options)
        .filter(|node| !node.is_extra())
        .all(|pair| {
            let Some((name, value)) = property(pair, source) else {
                return false;
            };
            match name {
                "data" => literal_data(value, source, 4),
                "headers" if value.kind() == "object" => {
                    let mut fields = children(value).filter(|child| !child.is_extra());
                    fields
                        .next()
                        .and_then(|pair| property(pair, source))
                        .is_some_and(|(name, value)| {
                            name.eq_ignore_ascii_case("content-type")
                                && string_literal(value, source) == Some("application/json")
                        })
                        && fields.next().is_none()
                }
                _ => false,
            }
        })
}

fn literal_data(value: Node<'_>, source: &str, depth: usize) -> bool {
    match value.kind() {
        "string" | "number" | "true" | "false" | "null" => true,
        "array" if depth > 0 => children(value)
            .filter(|node| !node.is_extra())
            .all(|value| literal_data(value, source, depth - 1)),
        "object" if depth > 0 => children(value).filter(|node| !node.is_extra()).all(|pair| {
            property(pair, source).is_some_and(|(name, value)| {
                name != "__proto__" && literal_data(value, source, depth - 1)
            })
        }),
        _ => false,
    }
}

fn property<'t, 's>(pair: Node<'t>, source: &'s str) -> Option<(&'s str, Node<'t>)> {
    if pair.kind() != "pair" {
        return None;
    }
    let key = pair.child_by_field_name("key")?;
    let name = if key.kind() == "property_identifier" {
        text(key, source)
    } else {
        string_literal(key, source)?
    };
    Some((name, pair.child_by_field_name("value")?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use autoreview_langsupport::{parser_for, Language};

    #[test]
    fn checks_the_same_fresh_client_and_resolved_url_argument() {
        let source = r#"const {Client} = require('node-rest-client');
const first = new Client();
const request = first.get('http://catalog.example.invalid', () => {});
const second = new Client();
const options = {data: {status: 'sample'}, headers: {'Content-Type': 'application/json'}};
second.post('http://catalog.example.invalid', options, () => {});
const custom = new Client({proxy});
custom.get('http://catalog.example.invalid', () => {});
const directed = new Client();
directed.get('http://catalog.example.invalid', {path: {id: 1}}, () => {});
"#;
        let tree = parser_for(Language::JavaScript)
            .unwrap()
            .parse(source, None)
            .unwrap();
        let hits = inspect("rest.js", source, tree.root_node());
        assert_eq!(
            hits.iter()
                .map(|hit| hit.location.range.start_line)
                .collect::<Vec<_>>(),
            [3, 6],
        );
    }
}
