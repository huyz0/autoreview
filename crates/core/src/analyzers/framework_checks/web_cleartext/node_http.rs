use std::{collections::HashSet, net::IpAddr};

use autoreview_schema::{AgentFinding, Severity};
use tree_sitter::Node;

use super::{constant_url, remote_url, string_literal, BindingWrites, NodeCalls, Rule};
use crate::analyzers::framework_checks::{children, descendants, location, text};

const MODULES: &[&str] = &["http", "node:http"];

pub(in crate::analyzers::framework_checks) const RULE: Rule = Rule {
    id: "node-http-cleartext-request",
    category: "security",
    subcategories: &["transport.tls"],
    title: "Node HTTP sends a request to a remote cleartext destination",
    message: "Use node:https and an HTTPS destination for remote requests that need confidentiality or integrity.",
    reference: "https://nodejs.org/api/http.html#httprequestoptions-callback",
};

pub(in crate::analyzers::framework_checks) fn inspect(
    path: &str,
    source: &str,
    root: Node<'_>,
) -> Vec<AgentFinding> {
    if root.has_error()
        || !source.contains("http")
        || !(source.contains("get") || source.contains("request"))
    {
        return Vec::new();
    }
    let calls = NodeCalls::new(root, source);
    let writes = BindingWrites::new(root, &calls, MODULES);
    let transport_exports = ["Agent", "ClientRequest", "OutgoingMessage", "globalAgent"];
    if writes.namespace_member_changed(MODULES, |name| transport_exports.contains(&name))
        || transport_exports.iter().any(|export| {
            writes.export_member_changed(MODULES, export, |name| {
                matches!(name, "prototype" | "end" | "createConnection")
            })
        })
        || descendants(root).any(|node| invalidates_transport(node, &calls, &writes, source))
    {
        return Vec::new();
    }
    descendants(root)
        .filter(|call| call.kind() == "call_expression")
        .filter_map(|call| {
            let (_, method) = calls.stable_api_method(call, MODULES, &writes)?;
            if optional_call(call)
                || writes.namespace_member_changed(MODULES, |name| name == method)
            {
                return None;
            }
            let completed = match method {
                "get" => None,
                "request" => Some(completion(call, &calls, &writes)?),
                _ => return None,
            };
            let endpoint = destination(call, &calls, &writes, source)?;
            let mut anchor = location(path, call, source);
            anchor.snippet = format!("Node HTTP {method} uses a cleartext destination");
            let mut destination = location(path, endpoint, source);
            destination.snippet = "Remote HTTP destination".into();
            let mut related = vec![destination];
            if let Some(completion) = completed {
                let mut point = location(path, completion, source);
                point.snippet = "Same HTTP request is ended".into();
                related.push(point);
            }
            let mut hit = RULE.finding(anchor, related);
            hit.severity = Severity::Low;
            Some(hit)
        })
        .collect()
}

fn invalidates_transport<'tree>(
    call: Node<'tree>,
    calls: &NodeCalls<'tree, '_>,
    writes: &BindingWrites<'_>,
    source: &str,
) -> bool {
    if call.kind() != "call_expression" {
        return false;
    }
    if matches!(
        calls.stable_api_method(call, MODULES, writes),
        Some((_, "setGlobalProxyFromEnv"))
    ) {
        return true;
    }
    reflective_export_write(call, calls, writes, source, MODULES)
}

pub(super) fn reflective_export_write<'tree>(
    call: Node<'tree>,
    calls: &NodeCalls<'tree, '_>,
    writes: &BindingWrites<'_>,
    source: &str,
    modules: &[&str],
) -> bool {
    if call.kind() != "call_expression" {
        return false;
    }
    let Some((owner, method)) = call
        .child_by_field_name("function")
        .and_then(|callee| calls.member(callee))
    else {
        return false;
    };
    if !matches!(
        (text(owner, source), method),
        (
            "Object",
            "assign" | "defineProperty" | "defineProperties" | "setPrototypeOf"
        ) | (
            "Reflect",
            "set" | "defineProperty" | "deleteProperty" | "setPrototypeOf"
        )
    ) {
        return false;
    }
    let target = call
        .child_by_field_name("arguments")
        .and_then(|args| children(args).find(|arg| !arg.is_extra()));
    std::iter::successors(target, |value| value.child_by_field_name("object")).any(|value| {
        calls
            .stable_namespace(value, modules, method, writes)
            .is_some()
            || calls.stable_api_reference(value, modules, writes).is_some()
    })
}

pub(super) fn optional_call(call: Node<'_>) -> bool {
    children(call).any(|node| node.kind() == "optional_chain")
        || call
            .child_by_field_name("function")
            .is_some_and(|callee| children(callee).any(|node| node.kind() == "optional_chain"))
}

fn completion<'tree>(
    request: Node<'tree>,
    calls: &NodeCalls<'tree, '_>,
    writes: &BindingWrites<'_>,
) -> Option<Node<'tree>> {
    let parent = request.parent()?;
    if parent.kind() == "member_expression" {
        let end = parent.parent()?;
        return (end_receiver(end, calls)? == request).then_some(end);
    }
    if parent.kind() != "variable_declarator" || parent.child_by_field_name("value")? != request {
        return None;
    }
    let declaration = parent.parent()?;
    if !matches!(
        declaration.kind(),
        "lexical_declaration" | "variable_declaration"
    ) || children(declaration)
        .filter(|node| node.kind() == "variable_declarator")
        .count()
        != 1
    {
        return None;
    }
    let next = std::iter::successors(declaration.next_named_sibling(), Node::next_named_sibling)
        .find(|node| !node.is_extra())?;
    if next.kind() != "expression_statement" {
        return None;
    }
    let end = children(next).find(|node| !node.is_extra())?;
    let receiver = end_receiver(end, calls)?;
    let binding = calls.unique_reference_binding(receiver)?;
    (parent.child_by_field_name("name")? == binding
        && !writes.member_changed(binding, |name| name == "end")
        && calls.stable_initializer(receiver, writes) == Some(request))
    .then_some(end)
}

fn end_receiver<'tree>(call: Node<'tree>, calls: &NodeCalls<'tree, '_>) -> Option<Node<'tree>> {
    if call.kind() != "call_expression"
        || optional_call(call)
        || children(call.child_by_field_name("arguments")?).any(|node| !node.is_extra())
    {
        return None;
    }
    let callee = call.child_by_field_name("function")?;
    if callee.kind() != "member_expression" {
        return None;
    }
    let (receiver, "end") = calls.member(callee)? else {
        return None;
    };
    Some(receiver)
}

fn destination<'tree>(
    call: Node<'tree>,
    calls: &NodeCalls<'tree, '_>,
    writes: &BindingWrites<'_>,
    source: &str,
) -> Option<Node<'tree>> {
    let mut args = children(call.child_by_field_name("arguments")?).filter(|node| !node.is_extra());
    let endpoint = args.next()?;
    if args
        .next()
        .is_some_and(|arg| !matches!(arg.kind(), "function_expression" | "arrow_function"))
        || args.next().is_some()
    {
        return None;
    }
    if let Some(literal) = constant_url(endpoint, calls, writes, source, "http") {
        let url = string_literal(literal, source)?;
        return standard_authority(url).then_some(literal);
    }
    let options = calls.options_object(endpoint, call)?;
    let mut seen = HashSet::new();
    let mut host = None;
    let mut port = None;
    for option in children(options).filter(|node| !node.is_extra()) {
        if option.kind() != "pair" {
            return None;
        }
        let key = option.child_by_field_name("key")?;
        let name = if key.kind() == "property_identifier" {
            text(key, source)
        } else {
            string_literal(key, source)?
        };
        let value = option.child_by_field_name("value")?;
        if !seen.insert(name) {
            return None;
        }
        match name {
            "hostname" => host = Some(string_literal(value, source)?),
            "port" => {
                let spelling = if value.kind() == "number" {
                    text(value, source)
                } else {
                    string_literal(value, source)?
                };
                if !positive_port(spelling) {
                    return None;
                }
                port = Some(spelling);
            }
            "protocol" if string_literal(value, source) == Some("http:") => {}
            "path"
                if string_literal(value, source).is_some_and(|path| {
                    path.starts_with('/') && path.bytes().all(|byte| byte.is_ascii_graphic())
                }) => {}
            "method"
                if string_literal(value, source).is_some_and(|method| {
                    !method.is_empty()
                        && method.bytes().all(|byte| {
                            byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
                        })
                }) => {}
            _ => return None,
        }
    }
    remote_option_host(host?, port).then_some(options)
}

pub(super) fn standard_authority(url: &str) -> bool {
    let Some((_, rest)) = url.trim().split_once("://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let (host, port) = if let Some(ipv6) = authority.strip_prefix('[') {
        let Some((host, tail)) = ipv6.split_once(']') else {
            return false;
        };
        if !tail.is_empty() && !tail.starts_with(':') {
            return false;
        }
        (host, tail.strip_prefix(':'))
    } else {
        authority
            .split_once(':')
            .map_or((authority, None), |(host, port)| (host, Some(port)))
    };
    port.is_none_or(positive_port)
        && match host.parse::<IpAddr>() {
            Ok(IpAddr::V4(ip)) => !ip.is_multicast() && !ip.is_broadcast() && !ip.is_unspecified(),
            Ok(IpAddr::V6(ip)) => !ip.is_multicast() && !ip.is_unspecified(),
            Err(_) => {
                host.len() <= 253
                    && host
                        .trim_end_matches('.')
                        .split('.')
                        .all(|label| label.len() <= 63)
            }
        }
}

pub(super) fn remote_option_host(host: &str, port: Option<&str>) -> bool {
    if host.trim() != host || host.contains(['/', '?', '#', '@', '\\', '[', ']']) {
        return false;
    }
    let host = if host.contains(':') {
        let Ok(ip) = host.parse::<IpAddr>() else {
            return false;
        };
        format!("[{ip}]")
    } else {
        host.to_owned()
    };
    let url = format!("http://{host}:{}", port.unwrap_or("80"));
    remote_url(&url, "http").is_some() && standard_authority(&url)
}

pub(super) fn positive_port(port: &str) -> bool {
    port.bytes().all(|byte| byte.is_ascii_digit()) && port.parse::<u16>().is_ok_and(|port| port > 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use autoreview_langsupport::{parser_for, Language};

    #[test]
    fn requires_the_node_http_owner_endpoint_and_request_completion() {
        let source = r#"const http = require('node:http');
const endpoint = 'http://catalog.example.invalid/items';
http.get(endpoint);
http.request(endpoint).end();
function fresh() {
    const request = http.request({hostname: 'catalog.example.invalid', port: 443});
    request.end();
}
function incomplete() {
    http.request(endpoint);
}
function custom(connect) {
    http.get({hostname: 'catalog.example.invalid', createConnection: connect});
}
"#;
        let tree = parser_for(Language::JavaScript)
            .unwrap()
            .parse(source, None)
            .unwrap();
        assert!(!tree.root_node().has_error());
        let hits = inspect("fixture.js", source, tree.root_node());
        assert_eq!(
            hits.iter()
                .map(|hit| hit.location.range.start_line)
                .collect::<Vec<_>>(),
            [3, 4, 6]
        );
    }
}
