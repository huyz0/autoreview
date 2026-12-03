use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{
    children, descendants, location,
    ruby_syntax::{
        constant_path, import_applies, imports_library, literal_string, modifies_namespace,
        remote_host, stable_value,
    },
    text, Rule,
};

mod third_party;

const NET_HTTP: Rule = Rule {
    id: "ruby-net-http-cleartext-request",
    category: "security",
    subcategories: &["web.insecure-transport"],
    title: "Ruby Net::HTTP sends a request over cleartext",
    message: "Use an HTTPS destination that supports TLS for this request.",
    reference: "https://docs.ruby-lang.org/en/master/Net/HTTP.html#method-c-get_response",
};

const OPEN_URI: Rule = Rule {
    id: "ruby-open-uri-cleartext-request",
    title: "Ruby OpenURI opens a resource over cleartext",
    message:
        "Use an HTTPS destination or an authenticated secure transfer client for FTP resources.",
    reference: "https://docs.ruby-lang.org/en/master/OpenURI.html",
    ..NET_HTTP
};

pub(super) const RULES: [&Rule; 3] = [&NET_HTTP, &OPEN_URI, &third_party::REQUEST];

pub(super) fn inspect(path: &str, source: &str, root: Node<'_>) -> Vec<AgentFinding> {
    if root.has_error() || !source.contains("://") {
        return Vec::new();
    }
    let mut findings = inspect_stdlib(path, source, root);
    findings.extend(third_party::inspect(path, source, root));
    findings
}

fn inspect_stdlib(path: &str, source: &str, root: Node<'_>) -> Vec<AgentFinding> {
    let http = source.contains("net/http");
    let open = source.contains("open-uri");
    if !(http || open)
        || modifies_namespace(root, source, "URI")
        || modifies_namespace(root, source, "Net")
        || overrides_uri(root, source)
    {
        return Vec::new();
    }
    let mut http_imports = Vec::new();
    let mut open_imports = Vec::new();
    let mut calls = Vec::new();
    for node in descendants(root).filter(|node| node.kind() == "call") {
        if imports_library(node, source, "net/http") {
            http_imports.push(node);
        } else if imports_library(node, source, "open-uri") {
            open_imports.push(node);
        } else if node.child_by_field_name("receiver").is_some() {
            calls.push(node);
        }
    }
    calls
        .into_iter()
        .filter_map(|call| {
            let receiver = call.child_by_field_name("receiver")?;
            let method = call.child_by_field_name("method")?;
            let name = text(method, source);
            let args = arguments(call);
            let (rule, uri, import) = if constant_path(receiver, &["Net", "HTTP"], source) {
                let import = http_imports
                    .iter()
                    .find(|import| import_applies(**import, call))?;
                let expression = http_uri_arg(name, &args)?;
                (NET_HTTP, literal_uri(expression, call, source)?, import)
            } else if name == "open" {
                let import = open_imports
                    .iter()
                    .find(|import| import_applies(**import, call))?;
                let uri = if constant_path(receiver, &["URI"], source) {
                    let [literal] = args.as_slice() else {
                        return None;
                    };
                    *literal
                } else {
                    if !args.is_empty() {
                        return None;
                    }
                    literal_uri(receiver, call, source)?
                };
                (OPEN_URI, uri, import)
            } else {
                return None;
            };
            let uri = literal_string(uri, source).and_then(|value| {
                remote_cleartext_uri(value, rule.id == OPEN_URI.id).then_some(uri)
            })?;
            let mut evidence = location(path, uri, source);
            evidence.snippet = "Literal cleartext URI used by this request".into();
            let mut anchor = location(path, method, source);
            anchor.snippet = format!(
                "{}.{name}",
                if rule.id == NET_HTTP.id {
                    "Net::HTTP"
                } else {
                    "OpenURI"
                }
            );
            Some(rule.finding(anchor, vec![location(path, *import, source), evidence]))
        })
        .collect()
}

fn arguments(call: Node<'_>) -> Vec<Node<'_>> {
    call.child_by_field_name("arguments")
        .into_iter()
        .flat_map(children)
        .filter(|arg| !arg.is_extra())
        .collect()
}

fn http_uri_arg<'tree>(method: &str, args: &[Node<'tree>]) -> Option<Node<'tree>> {
    let (uri, options) = args.split_first()?;
    let hash = || {
        !options.is_empty()
            && (matches!(options, [single] if single.kind() == "hash")
                || options.iter().all(|option| option.kind() == "pair"))
    };
    match method {
        "get" | "get_response" if options.is_empty() || hash() => Some(*uri),
        "post_form" if hash() => Some(*uri),
        _ => None,
    }
}

fn literal_uri<'tree>(
    expression: Node<'tree>,
    site: Node<'tree>,
    source: &str,
) -> Option<Node<'tree>> {
    let uri = stable_value(expression, site, source);
    if uri.kind() != "call" || uri.child_by_field_name("block").is_some() {
        return None;
    }
    let name = text(uri.child_by_field_name("method")?, source);
    let recognized = match uri.child_by_field_name("receiver") {
        Some(owner) => name == "parse" && constant_path(owner, &["URI"], source),
        None => name == "URI",
    };
    match arguments(uri).as_slice() {
        [argument] if recognized => Some(*argument),
        _ => None,
    }
}

fn remote_cleartext_uri(value: &str, allow_ftp: bool) -> bool {
    let Some((scheme, details)) = value.split_once("://") else {
        return false;
    };
    let ftp = scheme.eq_ignore_ascii_case("ftp");
    if !(scheme.eq_ignore_ascii_case("http") || allow_ftp && ftp)
        || value.bytes().any(|byte| {
            !byte.is_ascii_graphic()
                || matches!(byte, b'\\' | b'"' | b'<' | b'>' | b'{' | b'}' | b'|' | b'^')
        })
        || value.as_bytes().iter().enumerate().any(|(index, byte)| {
            *byte == b'%'
                && !value
                    .as_bytes()
                    .get(index + 1..index + 3)
                    .is_some_and(|escape| escape.iter().all(u8::is_ascii_hexdigit))
        })
    {
        return false;
    }
    let boundary = details.find(['/', '?', '#']).unwrap_or(details.len());
    let (authority, path) = details.split_at(boundary);
    if ftp && (!path.starts_with('/') || path.len() <= 1) {
        return false;
    }
    if let Some(bracketed) = authority.strip_prefix('[') {
        let Some((address, rest)) = bracketed.split_once(']') else {
            return false;
        };
        return address.parse::<std::net::Ipv6Addr>().is_ok()
            && remote_host(address)
            && (rest.is_empty() || rest.strip_prefix(':').is_some_and(valid_port));
    }
    let (host, port) = authority.split_once(':').unwrap_or((authority, ""));
    remote_host(host) && (!authority.contains(':') || valid_port(port))
}

fn valid_port(port: &str) -> bool {
    !port.is_empty()
        && port.bytes().all(|byte| byte.is_ascii_digit())
        && port.parse::<u16>().is_ok_and(|port| port > 0)
}

fn overrides_uri(root: Node<'_>, source: &str) -> bool {
    descendants(root).any(|node| match node.kind() {
        "method" | "singleton_method" | "alias" => {
            let field = if node.kind() == "alias" {
                "alias"
            } else {
                "name"
            };
            let name = node
                .child_by_field_name(field)
                .map(|name| text(name, source));
            matches!(name, Some("URI" | ":URI"))
                || matches!(name, Some("parse" | "open"))
                    && node
                        .child_by_field_name("object")
                        .is_some_and(|owner| constant_path(owner, &["URI"], source))
        }
        _ => false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use autoreview_langsupport::{parser_for, Language};

    #[test]
    fn checks_only_bound_cleartext_requests() {
        let source = r#"require "net/http"
require "open-uri"
Net::HTTP.get(URI("http://files.example.invalid/a"))
uri = URI.parse("http://files.example.invalid/b")
Net::HTTP.post_form(uri, {name: "fixture"})
URI.open("ftp://files.example.invalid/data") { |file| file.read }
uri2 = URI.parse("http://files.example.invalid/c")
uri2.open { |file| file.read }
Net::HTTP.get(URI("https://files.example.invalid/a"))
Net::HTTP.get(URI("http://localhost/a"))
Net::HTTP.get(URI("http://[::ffff:127.0.0.1]/a"))
Net::HTTP.get(URI("http://files.example.invalid:nonnumeric/a"))
URI.open("sftp://files.example.invalid/data")
"#;
        let tree = parser_for(Language::Ruby)
            .unwrap()
            .parse(source, None)
            .unwrap();
        assert!(!tree.root_node().has_error());
        let replaced = format!("{source}\nNet.const_set(:HTTP, Fixture)\n");
        let replaced_tree = parser_for(Language::Ruby)
            .unwrap()
            .parse(&replaced, None)
            .unwrap();
        assert!(!replaced_tree.root_node().has_error());
        assert!(inspect("fixture.rb", &replaced, replaced_tree.root_node()).is_empty());
        let hits = inspect("fixture.rb", source, tree.root_node());
        assert_eq!(
            hits.iter()
                .map(|hit| (hit.location.range.start_line, hit.source.rule_id.as_deref()))
                .collect::<Vec<_>>(),
            [
                (3, Some(NET_HTTP.id)),
                (5, Some(NET_HTTP.id)),
                (6, Some(OPEN_URI.id)),
                (8, Some(OPEN_URI.id))
            ],
        );
    }
}
