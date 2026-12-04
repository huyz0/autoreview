use std::net::IpAddr;

use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{
    descendants, jdk,
    transport::{
        arguments, constructor_of, endpoint_text, http_destination, local_origin,
        local_receiver_updates, one_argument,
    },
    Hierarchy, Java,
};
use crate::analyzers::framework_checks::Rule;

const CLIENT: &str = "java.net.http.HttpClient";
const REQUEST: &str = "java.net.http.HttpRequest";
const URL: &str = "java.net.URL";
const CONNECTION: &str = "java.net.HttpURLConnection";
type Proof<'tree> = (Node<'tree>, [Option<Node<'tree>>; 4]);

const HTTP_CLIENT: Rule = Rule {
    id: "java-jdk-httpclient-cleartext-request",
    category: "security",
    subcategories: &["transport.cleartext"],
    title: "JDK HttpClient sends a request to a cleartext HTTP destination",
    message: "Use an HTTPS destination to protect the request and response in transit.",
    reference: "https://docs.oracle.com/en/java/javase/25/docs/api/java.net.http/java/net/http/HttpClient.html",
};
const URL_CONNECTION: Rule = Rule {
    id: "java-jdk-httpurlconnection-cleartext-request",
    category: "security",
    subcategories: &["transport.cleartext"],
    title: "JDK URLConnection uses a cleartext HTTP destination",
    message: "Use an HTTPS destination to protect the request and response in transit.",
    reference:
        "https://docs.oracle.com/en/java/javase/25/docs/api/java.base/java/net/URLConnection.html",
};
pub(in crate::analyzers::framework_checks) const RULES: [&Rule; 2] =
    [&HTTP_CLIENT, &URL_CONNECTION];

pub(super) fn findings(java: &Java<'_>, types: &Hierarchy) -> Vec<AgentFinding> {
    let mut hits = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for call in descendants(java.root)
        .filter(|node| node.kind() == "method_invocation" && !node.has_error())
    {
        let found =
            match java.field(call, "name") {
                Some("send" | "sendAsync") => client_request(java, types, call)
                    .map(|(site, origin)| (&HTTP_CLIENT, site, origin)),
                Some("connect" | "getInputStream" | "getResponseCode") => {
                    url_connection(java, types, call)
                        .map(|(site, origin)| (&URL_CONNECTION, site, origin))
                }
                Some("openStream") => url_stream(java, types, call)
                    .map(|(site, origin)| (&URL_CONNECTION, site, origin)),
                _ => None,
            };
        let Some((rule, site, origin)) = found else {
            continue;
        };
        if seen.insert((rule.id, site.start_byte())) {
            hits.push(finding(java, rule, site, call, origin));
        }
    }
    hits
}

fn client_request<'tree>(
    java: &Java<'tree>,
    types: &Hierarchy,
    call: Node<'tree>,
) -> Option<Proof<'tree>> {
    let (client, client_declaration) =
        local_origin(java, call.child_by_field_name("object")?, false)?;
    if !known_http_client(java, types, client) {
        return None;
    }
    let mut args = arguments(call)?;
    let (request, request_declaration) = local_origin(java, args.next()?, false)?;
    args.next()?;
    if args.next().is_some() {
        return None;
    }
    let (site, uri) = request_uri(java, types, request)?;
    let (uri, uri_declaration) = local_origin(java, uri, false)?;
    if !is_static_call(java, types, uri, "java.net.URI", "create") {
        return None;
    }
    let (value, origin) = endpoint_text(java, types, one_argument(uri)?)?;
    let uri_evidence = uri_declaration.or_else(|| {
        (origin.is_none() && value.start_position().row != site.start_position().row)
            .then_some(value)
    });
    remote_http_literal(java, value).then_some((
        site,
        [
            origin,
            uri_evidence,
            request_declaration,
            client_declaration,
        ],
    ))
}

fn known_http_client<'tree>(java: &Java<'tree>, types: &Hierarchy, client: Node<'tree>) -> bool {
    if no_arguments(client) && is_static_call(java, types, client, CLIENT, "newHttpClient") {
        return true;
    }
    let Some(mut builder) = built_from(java, client) else {
        return false;
    };
    while let Some((owner, name)) = method(java, builder) {
        if name == "newBuilder" {
            return no_arguments(builder) && jdk::standard_receiver(java, types, owner, CLIENT);
        }
        if !matches!(
            name,
            "authenticator"
                | "connectTimeout"
                | "cookieHandler"
                | "executor"
                | "followRedirects"
                | "priority"
                | "proxy"
                | "sslContext"
                | "sslParameters"
                | "version"
        ) || one_argument(builder).is_none()
        {
            return false;
        }
        builder = owner;
    }
    false
}

fn request_uri<'tree>(
    java: &Java<'tree>,
    types: &Hierarchy,
    request: Node<'tree>,
) -> Option<(Node<'tree>, Node<'tree>)> {
    let mut builder = built_from(java, request)?;
    let mut uri = None;
    if builder.kind() == "identifier" {
        let (initial, _, updates) = local_receiver_updates(java, builder)?;
        for update in updates {
            let (_, "uri") = method(java, update)? else {
                return None;
            };
            uri = Some((update.child_by_field_name("name")?, one_argument(update)?));
        }
        builder = initial;
    }
    loop {
        let (owner, name) = method(java, builder)?;
        match name {
            "newBuilder" if jdk::standard_receiver(java, types, owner, REQUEST) => {
                let mut args = arguments(builder)?;
                let initial = args.next();
                if args.next().is_some() {
                    return None;
                }
                return uri.or_else(|| Some((builder.child_by_field_name("name")?, initial?)));
            }
            "uri" => {
                let value = one_argument(builder)?;
                uri.get_or_insert((builder.child_by_field_name("name")?, value));
            }
            "GET" | "DELETE" if no_arguments(builder) => {}
            "expectContinue" | "timeout" | "version" | "POST" | "PUT"
                if one_argument(builder).is_some() => {}
            "header" | "setHeader" | "method" if arguments(builder)?.count() == 2 => {}
            _ => return None,
        }
        builder = owner;
    }
}

fn url_connection<'tree>(
    java: &Java<'tree>,
    types: &Hierarchy,
    call: Node<'tree>,
) -> Option<Proof<'tree>> {
    if !no_arguments(call) {
        return None;
    }
    let (connection, declaration) = local_origin(java, call.child_by_field_name("object")?, false)?;
    let cast_connection = connection.kind() == "cast_expression"
        && connection
            .child_by_field_name("type")
            .is_some_and(|typ| jdk::type_name_is(java, types, typ, CONNECTION));
    let open = if cast_connection {
        connection.child_by_field_name("value")?
    } else {
        connection
    };
    let (owner, "openConnection") = method(java, open)? else {
        return None;
    };
    if !no_arguments(open)
        || (java.field(call, "name") == Some("getResponseCode") && !cast_connection)
    {
        return None;
    }
    let (constructor, _) = local_origin(java, owner, false)?;
    if !constructor_of(java, types, constructor, URL) {
        return None;
    }
    let (value, origin) = endpoint_text(java, types, one_argument(constructor)?)?;
    remote_http_literal(java, value).then_some((
        constructor,
        [origin, declaration.or(Some(open)), None, None],
    ))
}

fn url_stream<'tree>(
    java: &Java<'tree>,
    types: &Hierarchy,
    call: Node<'tree>,
) -> Option<Proof<'tree>> {
    if !no_arguments(call) {
        return None;
    }
    let (url, declaration) = local_origin(java, call.child_by_field_name("object")?, false)?;
    let address = if constructor_of(java, types, url, URL) {
        one_argument(url)?
    } else {
        let (owner, "toURL") = method(java, url)? else {
            return None;
        };
        if !no_arguments(url) {
            return None;
        }
        let (uri, _) = local_origin(java, owner, false)?;
        if !is_static_call(java, types, uri, "java.net.URI", "create") {
            return None;
        }
        one_argument(uri)?
    };
    let (literal, origin) = endpoint_text(java, types, address)?;
    remote_http_literal(java, literal).then_some((
        call.child_by_field_name("name")?,
        [origin, declaration.or(Some(url)), None, None],
    ))
}

fn method<'tree, 'source>(
    java: &Java<'source>,
    call: Node<'tree>,
) -> Option<(Node<'tree>, &'source str)> {
    if call.kind() != "method_invocation" {
        return None;
    }
    Some((
        call.child_by_field_name("object")?,
        java.field(call, "name")?,
    ))
}

fn built_from<'tree>(java: &Java<'tree>, expression: Node<'tree>) -> Option<Node<'tree>> {
    let (builder, "build") = method(java, expression)? else {
        return None;
    };
    no_arguments(expression).then_some(builder)
}

fn is_static_call<'tree>(
    java: &Java<'tree>,
    types: &Hierarchy,
    call: Node<'tree>,
    qualified: &str,
    expected: &str,
) -> bool {
    method(java, call).is_some_and(|(owner, name)| {
        expected == name && jdk::standard_receiver(java, types, owner, qualified)
    })
}

fn no_arguments(node: Node<'_>) -> bool {
    arguments(node).is_some_and(|mut args| args.next().is_none())
}

pub(super) fn remote_http_literal(java: &Java<'_>, literal: Node<'_>) -> bool {
    jdk::literal(java, literal).is_some_and(remote_http_destination)
}

pub(super) fn remote_http_destination(value: &str) -> bool {
    if !http_destination(value) {
        return false;
    }
    let Some((_, rest)) = value.split_once("://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or("");
    let host = if let Some(bracketed) = host_port.strip_prefix('[') {
        bracketed.split(']').next().unwrap_or("")
    } else {
        host_port
            .split(':')
            .next()
            .unwrap_or("")
            .trim_end_matches('.')
    };
    let address = host.parse::<IpAddr>();
    if let Some((_, final_label)) = host.rsplit_once('.') {
        if !final_label.starts_with(|c: char| c.is_ascii_alphabetic()) && address.is_err() {
            return false;
        }
    }
    let lower = host.to_ascii_lowercase();
    !lower.eq("localhost")
        && !lower.ends_with(".localhost")
        && !address.is_ok_and(|ip| {
            ip.is_loopback()
                || ip.is_unspecified()
                || matches!(ip, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some_and(|ip| ip.is_loopback() || ip.is_unspecified()))
        })
}

fn finding<'tree>(
    java: &Java<'tree>,
    rule: &Rule,
    site: Node<'tree>,
    consumer: Node<'tree>,
    origins: [Option<Node<'tree>>; 4],
) -> AgentFinding {
    let mut anchor = java.location(site);
    anchor.snippet = "Cleartext HTTP destination [redacted]".into();
    let evidence = std::iter::once((Some(consumer), "Request uses this destination"))
        .chain(
            origins
                .into_iter()
                .map(|origin| (origin, "Destination defined here [redacted]")),
        )
        .filter_map(|(node, caption)| {
            let mut location = java.location(node?);
            location.snippet = caption.into();
            Some(location)
        })
        .collect();
    let mut finding = rule.finding(anchor, evidence);
    if let Some(meta) = &mut finding.meta {
        meta.insert("cwe".into(), serde_json::json!(["CWE-319"]));
    }
    finding
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jdk_transport_requires_a_bound_executed_http_destination() {
        let root = tempfile::tempdir().unwrap();
        let source = r#"import java.net.URI;
import java.net.URL;
import java.net.URLConnection;
import java.net.HttpURLConnection;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse.BodyHandlers;
class Transport {
    void send() throws Exception {
        var client = HttpClient.newBuilder().build();
        var destination = "http://example.com";
        var request = HttpRequest.newBuilder()
            .uri(URI.create(destination))
            .build();
        client.send(request, BodyHandlers.ofString());
        var replaced = HttpRequest.newBuilder()
            .uri(URI.create(destination))
            .uri(URI.create("https://example.com"))
            .build();
        client.sendAsync(replaced, BodyHandlers.ofString());
        var local = HttpRequest.newBuilder(URI.create("http://127.0.0.2")).build();
        client.send(local, BodyHandlers.ofString());
    }
    void connect() throws Exception {
        var destination = "http://example.com";
        var url = new URL(destination);
        var connection = (HttpURLConnection) url.openConnection();
        connection.getResponseCode();
        connection.connect();
        var unused = new URL(destination).openConnection();
        var secure = new URL("https://example.com").openConnection();
        secure.getInputStream();
    }
    void nonRemote() throws Exception {
        var client = HttpClient.newHttpClient();
        var malformed = HttpRequest.newBuilder(URI.create("http://example.12")).build();
        var zeroPadded = HttpRequest.newBuilder(URI.create("http://127.0.0.002")).build();
        client.send(malformed, BodyHandlers.ofString());
        client.send(zeroPadded, BodyHandlers.ofString());
    }
}
"#;
        let path = "Transport.java";
        std::fs::write(root.path().join(path), source).unwrap();
        let hits: Vec<_> = super::super::run(root.path(), &[path.into()])
            .into_iter()
            .filter(|hit| {
                RULES
                    .iter()
                    .any(|rule| hit.source.rule_id.as_deref() == Some(rule.id))
            })
            .collect();
        assert_eq!(hits.len(), 2, "{hits:?}");
        assert_eq!(hits[0].location.range.start_line, 13);
        assert_eq!(hits[1].location.range.start_line, 26);
        for (hit, expected_evidence) in hits.into_iter().zip([4, 3]) {
            assert!(!hit.location.snippet.contains("example.com"));
            assert_eq!(hit.related_locations.unwrap().len(), expected_evidence);
        }
    }
}
