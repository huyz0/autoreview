use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{bindings, children, descendants, jdk, Hierarchy, Java};
use crate::analyzers::framework_checks::Rule;

const DEFAULT_CLIENT: &str = "org.apache.http.impl.client.DefaultHttpClient";
const SYSTEM_DEFAULT_CLIENT: &str = "org.apache.http.impl.client.SystemDefaultHttpClient";
const CLIENT_FACTORY: &str = "org.apache.http.impl.client.HttpClients";
const CONNECTION_FACTORY: &str = "org.apache.http.conn.ssl.SSLConnectionSocketFactory";
const APACHE_DOCS: &str =
    "https://hc.apache.org/httpcomponents-client-4.5.x/current/httpclient/apidocs/";
const REQUEST_TYPES: &[&str] = &[
    "org.apache.http.client.methods.HttpGet",
    "org.apache.http.client.methods.HttpPost",
    "org.apache.http.client.methods.HttpPut",
    "org.apache.http.client.methods.HttpPatch",
    "org.apache.http.client.methods.HttpDelete",
    "org.apache.http.client.methods.HttpHead",
    "org.apache.http.client.methods.HttpOptions",
];

pub(in crate::analyzers::framework_checks) const DEPRECATED: Rule = Rule {
    id: "java-apache-default-httpclient-deprecated",
    category: "maintainability",
    subcategories: &["api.deprecated"],
    title: "Apache DefaultHttpClient is deprecated",
    message: "Use the HttpClient factory or builder for your Apache HttpClient version and preserve the client configuration and close lifecycle.",
    reference: "https://hc.apache.org/httpcomponents-client-4.5.x/current/httpclient/apidocs/org/apache/http/impl/client/DefaultHttpClient.html",
};
pub(in crate::analyzers::framework_checks) const OLD_PROTOCOL: Rule = Rule {
    id: "java-apache-httpclient-obsolete-protocol",
    category: "security",
    subcategories: &["transport.tls"],
    title: "Apache socket factory explicitly requests an obsolete TLS protocol",
    message: "Use the provider's negotiated defaults with obsolete versions disabled, or configure the required modern versions explicitly.",
    reference: "https://hc.apache.org/httpcomponents-client-4.5.x/current/httpclient/apidocs/org/apache/http/conn/ssl/SSLConnectionSocketFactory.html",
};
pub(in crate::analyzers::framework_checks) const CLEARTEXT: Rule = Rule {
    id: "java-apache-httpclient-cleartext-request",
    category: "security",
    subcategories: &["transport.cleartext"],
    title: "Apache HttpClient executes a request with an HTTP destination",
    message: "Use an HTTPS destination to protect the request and response in transit.",
    reference: APACHE_DOCS,
};

pub(super) fn findings(java: &Java<'_>, types: &Hierarchy) -> Vec<AgentFinding> {
    descendants(java.root)
        .filter(|call| !call.has_error())
        .filter_map(|call| match call.kind() {
            "object_creation_expression" => inspect_constructor(java, types, call),
            "method_invocation" if java.field(call, "name") == Some("execute") => {
                inspect_execute(java, types, call)
            }
            _ => None,
        })
        .collect()
}

fn inspect_constructor<'t>(
    java: &Java<'t>,
    types: &Hierarchy,
    call: Node<'t>,
) -> Option<AgentFinding> {
    let type_node = call.child_by_field_name("type")?;
    let name = java.text(type_node);
    if name.ends_with("DefaultHttpClient") && constructor_of(java, types, call, DEFAULT_CLIENT) {
        return Some(DEPRECATED.finding(java.location(call), Vec::new()));
    }
    if !name.ends_with("SSLConnectionSocketFactory")
        || !constructor_of(java, types, call, CONNECTION_FACTORY)
    {
        return None;
    }
    let arguments: Vec<_> = arguments(call)?.collect();
    let [_, protocols, cipher_suites, verifier] = arguments.as_slice() else {
        return None;
    };
    let (initializer, declaration) = local_origin(java, *protocols, true)?;
    if declaration.is_some()
        && [*cipher_suites, *verifier]
            .into_iter()
            .flat_map(descendants)
            .any(|part| part.kind() == "identifier" && java.text(part) == java.text(*protocols))
    {
        return None;
    }
    let array = match initializer.kind() {
        "array_creation_expression"
            if matches!(
                java.field(initializer, "type"),
                Some("String" | "java.lang.String")
            ) =>
        {
            initializer.child_by_field_name("value")?
        }
        "array_initializer" => initializer,
        _ => return None,
    };
    let legacy = children(array).find(|entry| {
        jdk::literal(java, *entry).is_some_and(|value| jdk::OBSOLETE_TLS_PROTOCOLS.contains(&value))
    })?;
    Some(security_finding(
        java,
        call,
        &OLD_PROTOCOL,
        "CWE-327",
        "SSLConnectionSocketFactory with explicit obsolete protocol",
        std::iter::once(legacy).chain(declaration),
    ))
}

fn inspect_execute<'t>(java: &Java<'t>, types: &Hierarchy, call: Node<'t>) -> Option<AgentFinding> {
    let receiver = call.child_by_field_name("object")?;
    let (client, client_declaration) = local_origin(java, receiver, false)?;
    if !apache_client(java, types, client) {
        return None;
    }

    let mut execute_arguments = arguments(call)?;
    let request = execute_arguments.next()?;
    // Every argument is evaluated before execute. Calls in later arguments can change the request.
    if !execute_arguments.all(|argument| matches!(argument.kind(), "identifier" | "null_literal")) {
        return None;
    }
    let (constructor, request_declaration) = local_origin(java, request, true)?;
    if !REQUEST_TYPES
        .iter()
        .any(|name| constructor_of(java, types, constructor, name))
    {
        return None;
    }
    let mut args = arguments(constructor)?;
    let address = args.next()?;
    if args.next().is_some() {
        return None;
    }
    let (value, address_declaration) = local_origin(java, address, false)?;
    let literal = if java.field(value, "name") == Some("create")
        && value.kind() == "method_invocation"
        && jdk::standard_receiver(
            java,
            types,
            value.child_by_field_name("object")?,
            "java.net.URI",
        ) {
        let mut args = arguments(value)?;
        let literal = args.next()?;
        if args.next().is_some() {
            return None;
        }
        literal
    } else {
        value
    };
    if !jdk::literal(java, literal).is_some_and(http_destination) {
        return None;
    }

    let evidence = [
        Some(constructor),
        Some(literal),
        request_declaration,
        address_declaration,
        client_declaration,
    ];
    Some(security_finding(
        java,
        call,
        &CLEARTEXT,
        "CWE-319",
        "Apache HttpClient request with HTTP destination [redacted]",
        evidence.into_iter().flatten(),
    ))
}

fn apache_client<'t>(java: &Java<'t>, types: &Hierarchy, node: Node<'t>) -> bool {
    match node.kind() {
        "object_creation_expression" => [DEFAULT_CLIENT, SYSTEM_DEFAULT_CLIENT]
            .iter()
            .any(|name| constructor_of(java, types, node, name)),
        "method_invocation" => {
            matches!(
                java.field(node, "name"),
                Some("createDefault" | "createSystem" | "createMinimal")
            ) && arguments(node).is_some_and(|mut args| args.next().is_none())
                && node.child_by_field_name("object").is_some_and(|receiver| {
                    jdk::standard_receiver(java, types, receiver, CLIENT_FACTORY)
                })
        }
        _ => false,
    }
}

fn constructor_of<'t>(java: &Java<'t>, types: &Hierarchy, node: Node<'t>, expected: &str) -> bool {
    let mut cursor = node.walk();
    if node.kind() != "object_creation_expression"
        || node
            .children(&mut cursor)
            .find(|child| !child.is_extra())
            .is_none_or(|child| child.kind() != "new")
        || children(node).any(|child| child.kind() == "class_body")
    {
        return false;
    }
    node.child_by_field_name("type")
        .is_some_and(|typ| jdk::type_name_is(java, types, typ, expected))
}

fn local_origin<'t>(
    java: &Java<'t>,
    value: Node<'t>,
    forbid_prior_use: bool,
) -> Option<(Node<'t>, Option<Node<'t>>)> {
    if value.kind() != "identifier" {
        return Some((value, None));
    }
    let name = java.text(value);
    let (declarator, block) = resource_binding(java, value, name).or_else(|| {
        let (declarator, _) = bindings::visible_declaration(java, value, name)?;
        let declaration = declarator
            .parent()
            .filter(|node| node.kind() == "local_variable_declaration")?;
        Some((
            declarator,
            declaration.parent().filter(|node| node.kind() == "block")?,
        ))
    })?;
    let initializer = declarator.child_by_field_name("value")?;
    let enclosing_statement = std::iter::successors(value.parent(), Node::parent)
        .take_while(|part| part.kind() != "block")
        .find(|part| part.parent() == Some(block))?;
    if declarator.end_byte() > enclosing_statement.start_byte()
        || descendants(block).any(|part| {
            if part.kind() != "identifier"
                || part.start_byte() <= declarator.end_byte()
                || part.start_byte() >= value.start_byte()
                || java.text(part) != name
            {
                return false;
            }
            forbid_prior_use
                || part.parent().is_some_and(|parent| {
                    parent.kind() == "assignment_expression"
                        && parent.child_by_field_name("left") == Some(part)
                })
        })
    {
        return None;
    }
    Some((initializer, Some(declarator)))
}

fn resource_binding<'t>(
    java: &Java<'t>,
    reference: Node<'t>,
    name: &str,
) -> Option<(Node<'t>, Node<'t>)> {
    let block = super::containing(reference, "block")?;
    let scope = block
        .parent()
        .filter(|scope| scope.kind() == "try_with_resources_statement")?;
    if scope.child_by_field_name("body") != Some(block) {
        return None;
    }
    let resource = children(scope)
        .filter(|node| node.kind() == "resource_specification")
        .flat_map(children)
        .find(|node| node.kind() == "resource" && java.field(*node, "name") == Some(name))?;
    Some((resource, block))
}

fn arguments(node: Node<'_>) -> Option<impl Iterator<Item = Node<'_>>> {
    Some(children(node.child_by_field_name("arguments")?).filter(|part| !part.is_extra()))
}

fn http_destination(value: &str) -> bool {
    let Some((scheme, rest)) = value.split_once("://") else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("http")
        || value
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control() || "<>\"{}|^`\\".contains(ch))
    {
        return false;
    }
    let bytes = value.as_bytes();
    if bytes.iter().enumerate().any(|(index, byte)| {
        *byte == b'%'
            && !bytes
                .get(index + 1..index + 3)
                .is_some_and(|hex| hex.iter().all(u8::is_ascii_hexdigit))
    }) {
        return false;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = if let Some((_, host)) = authority.split_once('@') {
        host
    } else {
        authority
    };
    if let Some(bracketed) = host_port.strip_prefix('[') {
        let Some((address, suffix)) = bracketed.split_once(']') else {
            return false;
        };
        return address.parse::<std::net::Ipv6Addr>().is_ok()
            && (suffix.is_empty() || suffix.strip_prefix(':').is_some_and(valid_port));
    }
    let host = match host_port.split_once(':') {
        Some((host, port)) if valid_port(port) => host,
        Some(_) => return false,
        None => host_port,
    };
    host.strip_suffix('.')
        .unwrap_or(host)
        .split('.')
        .all(|label| {
            label
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
                && label
                    .as_bytes()
                    .last()
                    .is_some_and(u8::is_ascii_alphanumeric)
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

fn valid_port(port: &str) -> bool {
    port.bytes().all(|byte| byte.is_ascii_digit()) && port.parse::<u16>().is_ok()
}

fn security_finding<'t>(
    java: &Java<'t>,
    site: Node<'t>,
    rule: &Rule,
    cwe: &str,
    caption: &str,
    evidence: impl IntoIterator<Item = Node<'t>>,
) -> AgentFinding {
    let mut anchor = java.location(site);
    anchor.snippet = caption.into();
    let related = evidence
        .into_iter()
        .map(|node| {
            let mut evidence = java.location(node);
            evidence.snippet = "Resolved Apache transport evidence [redacted]".into();
            evidence
        })
        .collect();
    let mut finding = rule.finding(anchor, related);
    if let Some(meta) = &mut finding.meta {
        meta.insert("cwe".into(), serde_json::json!([cwe]));
    }
    finding
}
