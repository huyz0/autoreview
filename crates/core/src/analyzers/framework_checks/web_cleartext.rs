use std::net::{Ipv4Addr, Ipv6Addr};

use autoreview_schema::{AgentFinding, Severity};
use tree_sitter::Node;

use super::web::ambient::{Ambient, Environment};
use super::web::node_calls::{
    literal_property, string_literal, unparenthesized, BindingWrites, NodeCalls,
};
use super::{children, descendants, location, Rule};

mod got;
mod node_http;
mod node_rest_client;
mod node_transfer;
pub(super) use got::{inspect as inspect_got, RULE as GOT_RULE};
pub(super) use node_http::{inspect as inspect_node_http, RULE as NODE_HTTP_RULE};
pub(super) use node_rest_client::{
    inspect as inspect_node_rest_client, RULE as NODE_REST_CLIENT_RULE,
};
pub(super) use node_transfer::{
    inspect as inspect_node_transfer, FTP_RULE as NODE_FTP_RULE, TELNET_RULE as NODE_TELNET_RULE,
};

const AXIOS: &[&str] = &["axios"];

pub(super) const RULE: Rule = Rule {
    id: "web-fetch-axios-cleartext-url",
    category: "security",
    subcategories: &["transport.tls"],
    title: "Fetch or Axios receives a remote HTTP URL",
    message: "Use HTTPS for requests to remote services when the request requires confidentiality or integrity.",
    reference: "https://developer.mozilla.org/en-US/docs/Web/Security/Mixed_content",
};

pub(super) const WEBSOCKET_RULE: Rule = Rule {
    id: "web-websocket-cleartext-url",
    category: "security",
    subcategories: &["transport.tls"],
    title: "WebSocket uses a remote cleartext URL",
    message:
        "Use a wss:// URL for remote WebSocket traffic that requires confidentiality or integrity.",
    reference: "https://websockets.spec.whatwg.org/#dom-websocket",
};

pub(super) fn inspect(path: &str, source: &str, root: Node<'_>) -> Vec<AgentFinding> {
    let has_prefix = |prefix: &[u8]| {
        source
            .as_bytes()
            .windows(prefix.len())
            .any(|part| part.eq_ignore_ascii_case(prefix))
    };
    let http = (source.contains("fetch") || source.contains("axios")) && has_prefix(b"http://");
    let socket = source.contains("WebSocket") && has_prefix(b"ws://") && !root.has_error();
    if !http && !socket {
        return Vec::new();
    }
    let calls = NodeCalls::new(root, source);
    let writes = BindingWrites::new(root, &calls, AXIOS);
    let ambient = Ambient::new(root, &calls, source, &writes, Environment::Browser);
    let socket = socket && !ambient.reflected_property_changed(root, "WebSocket");
    descendants(root)
        .filter(|call| !call.has_error())
        .filter_map(|call| {
            if socket && call.kind() == "new_expression" {
                let constructor = call.child_by_field_name("constructor")?;
                return (ambient.name(constructor) == Some("WebSocket"))
                    .then(|| websocket_finding(path, source, call, constructor, &calls, &writes))
                    .flatten();
            }
            if !http || call.kind() != "call_expression" {
                return None;
            }
            let callee = call.child_by_field_name("function")?;
            let url = if ambient.name(callee) == Some("fetch") {
                fetch_url(call)?
            } else {
                axios_url(call, &calls, &writes, source)?
            };
            let literal = constant_url(url, &calls, &writes, source, "http")?;
            let mut site = location(path, call, source);
            site.snippet = "Request uses an HTTP URL".into();
            let mut evidence = location(path, literal, source);
            evidence.snippet = "Remote HTTP destination".into();
            let mut finding = RULE.finding(site, vec![evidence]);
            finding.severity = Severity::Low;
            Some(finding)
        })
        .collect()
}

fn websocket_finding<'tree>(
    path: &str,
    source: &str,
    call: Node<'tree>,
    constructor: Node<'tree>,
    calls: &NodeCalls<'tree, '_>,
    writes: &BindingWrites<'_>,
) -> Option<AgentFinding> {
    if std::iter::successors(call.parent(), Node::parent)
        .any(|node| node.kind() == "with_statement")
    {
        return None;
    }
    let url = socket_url(call, source)?;
    let mut aliases = Vec::new();
    let literal =
        std::iter::successors(Some(url), |value| calls.stable_initializer(*value, writes))
            .take(8)
            .find(|value| {
                if string_literal(*value, source).is_some() {
                    return true;
                }
                aliases.push(*value);
                false
            })?;
    remote_url(string_literal(literal, source)?, "ws")?;
    let mut site = location(path, call, source);
    site.snippet = "WebSocket uses a cleartext URL".into();
    let mut evidence = location(path, literal, source);
    evidence.snippet = "Remote WebSocket destination".into();
    let mut related = vec![evidence];
    let owner = unparenthesized(constructor).and_then(|value| value.child_by_field_name("object"));
    let owner_aliases =
        std::iter::successors(owner, |value| calls.stable_initializer(*value, writes))
            .skip(1)
            .take(11);
    for (node, label) in aliases
        .into_iter()
        .skip(1)
        .map(|node| (node, "Stable WebSocket destination alias"))
        .chain(owner_aliases.map(|node| (node, "Standard WebSocket owner selected here")))
    {
        let mut evidence = location(path, node, source);
        evidence.snippet = label.into();
        if !related.iter().any(|prior| prior.range == evidence.range) {
            related.push(evidence);
        }
    }
    let mut finding = WEBSOCKET_RULE.finding(site, related);
    finding.severity = Severity::Low;
    Some(finding)
}

fn socket_url<'tree>(call: Node<'tree>, source: &str) -> Option<Node<'tree>> {
    let mut args = children(call.child_by_field_name("arguments")?).filter(|arg| !arg.is_extra());
    let url = args.next()?;
    if url.kind() == "spread_element"
        || args.next().is_some_and(|protocol| {
            !string_literal(protocol, source).is_some_and(|value| {
                !value.is_empty()
                    && value
                        .bytes()
                        .all(|ch| ch.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&ch))
            })
        })
        || args.next().is_some()
    {
        return None;
    }
    Some(url)
}

fn fetch_url(call: Node<'_>) -> Option<Node<'_>> {
    let mut args =
        children(call.child_by_field_name("arguments")?).filter(|arg| arg.kind() != "comment");
    let url = args.next()?;
    if args.next().is_some_and(|options| {
        matches!(
            options.kind(),
            "string" | "template_string" | "number" | "true" | "false" | "spread_element"
        )
    }) {
        return None;
    }
    Some(url)
}

fn axios_url<'tree>(
    call: Node<'tree>,
    calls: &NodeCalls<'tree, '_>,
    writes: &BindingWrites<'_>,
    source: &str,
) -> Option<Node<'tree>> {
    if writes.namespace_member_changed(AXIOS, |member| {
        matches!(member, "defaults" | "interceptors")
    }) {
        return None;
    }
    let method = if calls.stable_default_call(call, "axios", writes) {
        "default"
    } else {
        calls.stable_api_method(call, AXIOS, writes)?.1
    };
    let args: Vec<_> = children(call.child_by_field_name("arguments")?)
        .filter(|arg| arg.kind() != "comment")
        .collect();
    let url = *args.first()?;
    if args.iter().any(|arg| arg.kind() == "spread_element") {
        return None;
    }
    let config_position = match method {
        "default" | "request" => {
            if let Some(config) = calls.options_object(url, call) {
                if args.len() != 1 || !uses_absolute_url(config, source)? {
                    return None;
                }
                return literal_property(config, "url", source)?;
            }
            1
        }
        "get" | "delete" | "head" | "options" => 1,
        "post" | "put" | "patch" => 2,
        _ => return None,
    };
    if let Some(config) = args.get(config_position) {
        if !uses_absolute_url(calls.options_object(*config, call)?, source)? {
            return None;
        }
    }
    Some(url)
}

fn uses_absolute_url(config: Node<'_>, source: &str) -> Option<bool> {
    let allow_absolute = literal_property(config, "allowAbsoluteUrls", source)?;
    let custom_adapter = literal_property(config, "adapter", source)?;
    Some(allow_absolute.is_none_or(|value| value.kind() == "true") && custom_adapter.is_none())
}

fn constant_url<'tree>(
    value: Node<'tree>,
    calls: &NodeCalls<'tree, '_>,
    writes: &BindingWrites<'_>,
    source: &str,
    scheme: &str,
) -> Option<Node<'tree>> {
    for node in
        std::iter::successors(Some(value), |node| calls.stable_initializer(*node, writes)).take(8)
    {
        if let Some(url) = string_literal(node, source) {
            return remote_url(url, scheme).map(|()| node);
        }
    }
    None
}

pub(super) fn remote_url(url: &str, expected: &str) -> Option<()> {
    remote_url_host(url, expected).map(|_| ())
}

pub(super) fn remote_url_host<'url>(url: &'url str, expected: &str) -> Option<&'url str> {
    let (scheme, rest) = url.trim().split_once("://")?;
    if !scheme.eq_ignore_ascii_case(expected) || (expected == "ws" && rest.contains('#')) {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next()?;
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let (host, suffix) = rest.split_once(']')?;
        let ip: Ipv6Addr = host.parse().ok()?;
        if ip.is_loopback() || ip.is_unspecified() || ip.to_ipv4_mapped().is_some_and(local_ipv4) {
            return None;
        }
        (host, suffix)
    } else {
        let port_start = authority.find(':').unwrap_or(authority.len());
        let (host, port) = authority.split_at(port_start);
        let host = host.strip_suffix('.').unwrap_or(host);
        if let Ok(ip) = host.parse::<Ipv4Addr>() {
            if local_ipv4(ip) {
                return None;
            }
        } else {
            let last_label = host.rsplit('.').next()?;
            let last_label = last_label.to_ascii_lowercase();
            if last_label == "localhost"
                || last_label.bytes().all(|byte| byte.is_ascii_digit())
                || last_label
                    .strip_prefix("0x")
                    .is_some_and(|hex| hex.bytes().all(|byte| byte.is_ascii_hexdigit()))
                || !host.split('.').all(|label| {
                    !label.is_empty()
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                })
            {
                return None;
            }
        }
        (host, port)
    };
    if !port.is_empty() {
        let digits = port.strip_prefix(':')?;
        if !digits.bytes().all(|digit| digit.is_ascii_digit()) {
            return None;
        }
        let port = digits.parse::<u16>().ok()?;
        if expected == "ws" && port == 0 {
            return None;
        }
    }
    (!host.is_empty()).then_some(host)
}

fn local_ipv4(ip: Ipv4Addr) -> bool {
    ip.is_loopback() || ip.is_unspecified()
}

#[cfg(test)]
mod tests {
    use super::*;
    use autoreview_langsupport::{parser_for, Language};

    #[test]
    fn websocket_requires_an_ambient_constructor_and_a_stable_remote_ws_url() {
        let mut parser = parser_for(Language::JavaScript).unwrap();
        let source = r#"const endpoint = "ws://service.example.invalid/stream";
new WebSocket("ws://service.example.invalid/stream"); // expected
new window.WebSocket(endpoint, "sample"); // expected
new WebSocket("wss://service.example.invalid/stream");
new WebSocket("ws://localhost:8080/");
new WebSocket("ws://[::1]:8080/");
new WebSocket("ws://service.example.invalid/stream#hint");
new WebSocket("ws://service.example.invalid:0/");
new WebSocket("ws://service.example.invalid/stream", "invalid protocol");
WebSocket(endpoint);
new WebSocket("ws://" + window.location.host);
function local(WebSocket) { return new WebSocket(endpoint); }
let changed = "ws://service.example.invalid/stream";
changed = "wss://service.example.invalid/stream";
new WebSocket(changed);
"#;
        let tree = parser.parse(source, None).unwrap();
        assert!(!tree.root_node().has_error());
        let hits = inspect("client.js", source, tree.root_node());
        let lines: Vec<_> = hits
            .iter()
            .map(|hit| hit.location.range.start_line)
            .collect();
        assert_eq!(lines, [2, 3]);
        assert_eq!(
            hits[1].related_locations.as_ref().unwrap()[0]
                .range
                .start_line,
            1
        );
        for shadowed in [
            r#"Object.assign(window, { WebSocket: Synthetic }); new WebSocket("ws://service.example.invalid/");"#,
            r#"globalThis.WebSocket = Synthetic; new globalThis.WebSocket("ws://service.example.invalid/");"#,
            r#"Object["defineProperty"](window, "WebSocket", {value: Synthetic}); new WebSocket("ws://service.example.invalid/");"#,
            r#"const api = Reflect; api["set"](window, "WebSocket", Synthetic); new WebSocket("ws://service.example.invalid/");"#,
            r#"with (bindings) { new WebSocket("ws://service.example.invalid/"); }"#,
        ] {
            let tree = parser.parse(shadowed, None).unwrap();
            assert!(inspect("client.js", shadowed, tree.root_node()).is_empty());
        }
        let mixed = r#"Object.assign(window, { WebSocket() {} });
new WebSocket("ws://service.example.invalid/");
fetch("http://service.example.invalid/");
"#;
        let tree = parser.parse(mixed, None).unwrap();
        let hits = inspect("client.js", mixed, tree.root_node());
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].source.rule_id.as_deref(), Some(RULE.id));

        let aliases = r#"const direct = "ws://service.example.invalid/";
const selected = direct;
const appWindow = window;
new appWindow.WebSocket(selected);
"#;
        let tree = parser.parse(aliases, None).unwrap();
        let hits = inspect("client.js", aliases, tree.root_node());
        assert_eq!(hits.len(), 1);
        let lines: Vec<_> = hits[0]
            .related_locations
            .as_ref()
            .unwrap()
            .iter()
            .map(|location| location.range.start_line)
            .collect();
        assert_eq!(lines, [1, 2, 3]);
    }
}
