use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{
    children, descendants, jdk,
    transport::{
        arguments, constructor_of, endpoint_text, http_destination, local_origin,
        local_receiver_updates, one_argument,
    },
    Hierarchy, Java,
};
use crate::analyzers::framework_checks::Rule;

const DEFAULT_CLIENT: &str = "org.apache.http.impl.client.DefaultHttpClient";
const SYSTEM_DEFAULT_CLIENT: &str = "org.apache.http.impl.client.SystemDefaultHttpClient";
const CLIENT_FACTORY: &str = "org.apache.http.impl.client.HttpClients";
const CLIENT_FACTORY_5: &str = "org.apache.hc.client5.http.impl.classic.HttpClients";
const CONNECTION_FACTORY: &str = "org.apache.http.conn.ssl.SSLConnectionSocketFactory";
const APACHE_DOCS: &str =
    "https://hc.apache.org/httpcomponents-client-4.5.x/current/httpclient/apidocs/";
const REQUESTS: &[&str] = &[
    "HttpGet",
    "HttpPost",
    "HttpPut",
    "HttpPatch",
    "HttpDelete",
    "HttpHead",
    "HttpOptions",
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
    let apache5 = apache_factory(java, types, client, CLIENT_FACTORY_5);
    if !apache5 && !apache_client(java, types, client) {
        return None;
    }

    let mut execute_arguments = arguments(call)?;
    let request = execute_arguments.next()?;
    // Every argument is evaluated before execute. Calls in later arguments can change the request.
    if !execute_arguments.all(|argument| {
        matches!(argument.kind(), "identifier" | "null_literal")
            || (apache5 && argument.kind() == "lambda_expression")
    }) {
        return None;
    }
    let (constructor, request_declaration, new_address) = if request.kind() == "identifier" {
        let (constructor, declaration, updates) = local_receiver_updates(java, request)?;
        let mut address = None;
        for update in updates {
            if java.field(update, "name") != Some("setURI") {
                return None;
            }
            address = Some(one_argument(update)?);
        }
        (constructor, Some(declaration), address)
    } else {
        (request, None, None)
    };
    let request_package = if apache5 {
        "org.apache.hc.client5.http.classic.methods"
    } else {
        "org.apache.http.client.methods"
    };
    if !REQUESTS.iter().any(|name| {
        constructor_of(
            java,
            types,
            constructor,
            &format!("{request_package}.{name}"),
        )
    }) {
        return None;
    }
    let address = new_address.or_else(|| one_argument(constructor))?;
    let (value, address_declaration) = local_origin(java, address, false)?;
    let string = if java.field(value, "name") == Some("create")
        && value.kind() == "method_invocation"
        && jdk::standard_receiver(
            java,
            types,
            value.child_by_field_name("object")?,
            "java.net.URI",
        ) {
        one_argument(value)?
    } else {
        address
    };
    let (literal, string_declaration) = endpoint_text(java, types, string)?;
    if !jdk::literal(java, literal).is_some_and(http_destination) {
        return None;
    }

    let evidence = [
        Some(constructor),
        Some(literal),
        request_declaration,
        address_declaration,
        string_declaration.filter(|binding| Some(*binding) != address_declaration),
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
        "method_invocation" => apache_factory(java, types, node, CLIENT_FACTORY),
        _ => false,
    }
}

fn apache_factory<'tree>(
    java: &Java<'tree>,
    types: &Hierarchy,
    call: Node<'tree>,
    factory: &str,
) -> bool {
    call.kind() == "method_invocation"
        && matches!(
            java.field(call, "name"),
            Some("createDefault" | "createSystem" | "createMinimal")
        )
        && arguments(call).is_some_and(|mut args| args.next().is_none())
        && call
            .child_by_field_name("object")
            .is_some_and(|receiver| jdk::standard_receiver(java, types, receiver, factory))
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
