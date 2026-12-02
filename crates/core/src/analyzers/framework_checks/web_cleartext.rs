use std::net::{Ipv4Addr, Ipv6Addr};

use autoreview_schema::{AgentFinding, Severity};
use tree_sitter::Node;

use super::web::ambient::{Ambient, Environment};
use super::web::node_calls::{literal_property, string_literal, BindingWrites, NodeCalls};
use super::{children, descendants, location, Rule};

const AXIOS: &[&str] = &["axios"];

pub(super) const RULE: Rule = Rule {
    id: "web-fetch-axios-cleartext-url",
    category: "security",
    subcategories: &["transport.tls"],
    title: "Fetch or Axios receives a remote HTTP URL",
    message: "Use HTTPS for requests to remote services when the request requires confidentiality or integrity.",
    reference: "https://developer.mozilla.org/en-US/docs/Web/Security/Mixed_content",
};

pub(super) fn inspect(path: &str, source: &str, root: Node<'_>) -> Vec<AgentFinding> {
    if !(source.contains("fetch") || source.contains("axios"))
        || !source
            .as_bytes()
            .windows(b"http://".len())
            .any(|prefix| prefix.eq_ignore_ascii_case(b"http://"))
    {
        return Vec::new();
    }
    let calls = NodeCalls::new(root, source);
    let writes = BindingWrites::new(root, &calls, AXIOS);
    let ambient = Ambient::new(root, &calls, source, &writes, Environment::Browser);
    descendants(root)
        .filter(|call| call.kind() == "call_expression" && !call.has_error())
        .filter_map(|call| {
            let callee = call.child_by_field_name("function")?;
            let url = if ambient.name(callee) == Some("fetch") {
                fetch_url(call)?
            } else {
                axios_url(call, &calls, &writes, source)?
            };
            let literal = constant_http_url(url, &calls, &writes, source)?;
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

fn constant_http_url<'tree>(
    value: Node<'tree>,
    calls: &NodeCalls<'tree, '_>,
    writes: &BindingWrites<'_>,
    source: &str,
) -> Option<Node<'tree>> {
    for node in
        std::iter::successors(Some(value), |node| calls.stable_initializer(*node, writes)).take(8)
    {
        if let Some(url) = string_literal(node, source) {
            return remote_http_url(url).map(|()| node);
        }
    }
    None
}

fn remote_http_url(url: &str) -> Option<()> {
    let (scheme, rest) = url.trim().split_once("://")?;
    if !scheme.eq_ignore_ascii_case("http") {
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
        digits.parse::<u16>().ok()?;
    }
    (!host.is_empty()).then_some(())
}

fn local_ipv4(ip: Ipv4Addr) -> bool {
    ip.is_loopback() || ip.is_unspecified()
}
