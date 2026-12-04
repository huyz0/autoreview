use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{
    descendants, jdk,
    jdk_transport::remote_http_literal,
    transport::{arguments, endpoint_text, local_origin, one_argument},
    Hierarchy, Java,
};
use crate::analyzers::framework_checks::Rule;

pub(in crate::analyzers::framework_checks) const RULE: Rule = Rule {
    id: "java-unirest-cleartext-request",
    category: "security",
    subcategories: &["transport.cleartext"],
    title: "Unirest sends a request to a remote cleartext HTTP destination",
    message: "Use an HTTPS destination to protect the request and response in transit.",
    reference: "https://kong.github.io/unirest-java/requests/",
};

const UNIREST: &[&str] = &["kong.unirest.Unirest", "kong.unirest.core.Unirest"];

pub(super) fn findings(java: &Java<'_>, types: &Hierarchy) -> Vec<AgentFinding> {
    descendants(java.root)
        .filter(|call| call.kind() == "method_invocation" && !call.has_error())
        .filter_map(|call| inspect(java, types, call))
        .collect()
}

fn inspect<'tree>(
    java: &Java<'tree>,
    types: &Hierarchy,
    call: Node<'tree>,
) -> Option<AgentFinding> {
    let method = call.child_by_field_name("name")?;
    if !matches!(
        java.text(method),
        "asString" | "asJson" | "asBytes" | "asEmpty"
    ) || arguments(call)?.next().is_some()
    {
        return None;
    }
    let (request, binding) = local_origin(java, call.child_by_field_name("object")?, true)?;
    let (address, constructor) = builder_address(java, types, request)?;
    let (literal, alias) = endpoint_text(java, types, address)?;
    if !remote_http_literal(java, literal) {
        return None;
    }
    let mut anchor = java.location(method);
    anchor.snippet = "Unirest sends a cleartext request".into();
    let evidence = [
        (Some(constructor), "Unirest request destination [redacted]"),
        (binding, "Unirest request binding"),
        (alias, "Endpoint binding [redacted]"),
    ]
    .into_iter()
    .filter_map(|(node, caption)| {
        let mut location = java.location(node?);
        location.snippet = caption.into();
        Some(location)
    })
    .collect();
    Some(RULE.finding(anchor, evidence))
}

fn builder_address<'tree>(
    java: &Java<'tree>,
    types: &Hierarchy,
    mut request: Node<'tree>,
) -> Option<(Node<'tree>, Node<'tree>)> {
    for _ in 0..24 {
        if request.kind() != "method_invocation" {
            return None;
        }
        let owner = request.child_by_field_name("object")?;
        let method = java.field(request, "name")?;
        match method {
            "get" | "post" | "put" | "patch" | "delete" | "head" | "options" => {
                return UNIREST
                    .iter()
                    .any(|name| jdk::standard_receiver(java, types, owner, name))
                    .then_some((one_argument(request)?, request));
            }
            "header" | "queryString" | "field" | "basicAuth"
                if arguments(request)?.count() == 2 => {}
            "accept" | "contentType" | "body" if one_argument(request).is_some() => {}
            _ => return None,
        }
        request = owner;
    }
    None
}
