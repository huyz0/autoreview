use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::super::{adjacent_statement, Rule};
use super::{bindings, children, descendants, jdk, sql, transport, Hierarchy, Java};

pub(in crate::analyzers::framework_checks) const RULE: Rule = Rule {
    id: "java-httpclient-status-path-abandons-body",
    category: "correctness",
    subcategories: &["resource.lifecycle"],
    title: "HTTP status return abandons the streaming response body",
    message: "The response owns an InputStream from ofInputStream. The status branch returns before the response body reaches its try-with-resources block. Enclose the status check in the same resource scope or close the body on that branch.",
    reference: "https://docs.oracle.com/en/java/javase/21/docs/api/java.net.http/java/net/http/HttpResponse.BodyHandlers.html#ofInputStream()",
};

const CLIENT: &str = "java.net.http.HttpClient";
const RESPONSE: &str = "java.net.http.HttpResponse";
const HANDLERS: &str = "java.net.http.HttpResponse.BodyHandlers";
const INPUT_STREAM: &str = "java.io.InputStream";

pub(super) fn findings(java: &Java<'_>, types: &Hierarchy) -> Vec<AgentFinding> {
    if java.root.has_error() {
        return Vec::new();
    }
    descendants(java.root)
        .filter(|node| node.kind() == "if_statement")
        .filter_map(|guard| {
            let status = error_status(java, guard)?;
            let (response, ty) = receiver_binding(java, status, "statusCode")?;
            if !method_response(java, types, ty, response, guard) {
                return None;
            }
            let previous = adjacent_statement(guard, Node::prev_named_sibling)?;
            if response.parent()? != previous {
                return None;
            }
            let handler = streaming_handler(java, types, response.child_by_field_name("value")?)?;

            let branch = guard.child_by_field_name("consequence")?;
            let returned = if branch.kind() == "block" {
                only_node(branch)?
            } else {
                branch
            };
            if returned.kind() != "return_statement"
                || children(returned)
                    .filter(|part| !part.is_extra())
                    .any(|value| {
                        !matches!(
                            value.kind(),
                            "null_literal"
                                | "true"
                                | "false"
                                | "string_literal"
                                | "decimal_integer_literal"
                        )
                    })
            {
                return None;
            }

            let cleanup = adjacent_statement(guard, Node::next_named_sibling)?;
            if cleanup.kind() != "try_with_resources_statement" {
                return None;
            }
            let body = children(cleanup)
                .find(|node| node.kind() == "resource_specification")
                .into_iter()
                .flat_map(children)
                .find_map(|resource| {
                    let call = resource.child_by_field_name("value")?;
                    let (owner, _) = receiver_binding(java, call, "body")?;
                    (owner == response).then_some(call)
                })?;
            Some(
                RULE.finding(
                    java.location(returned),
                    [handler, status, body]
                        .into_iter()
                        .map(|node| java.location(node))
                        .collect(),
                ),
            )
        })
        .collect()
}

fn method_response<'t>(
    java: &Java<'t>,
    types: &Hierarchy,
    ty: Node<'t>,
    binding: Node<'t>,
    guard: Node<'t>,
) -> bool {
    ty.kind() == "generic_type"
        && jdk::type_name_is(java, types, ty, RESPONSE)
        && children(ty)
            .find(|node| node.kind() == "type_arguments")
            .and_then(only_node)
            .is_some_and(|ty| jdk::type_name_is(java, types, ty, INPUT_STREAM))
        && binding
            .parent()
            .is_some_and(|local| local.kind() == "local_variable_declaration")
        && guard
            .parent()
            .and_then(|block| block.parent())
            .is_some_and(|owner| owner.kind() == "method_declaration")
}

fn error_status<'t>(java: &Java<'t>, guard: Node<'t>) -> Option<Node<'t>> {
    let condition = sql::unwrap(guard.child_by_field_name("condition")?);
    if condition.kind() != "binary_expression" {
        return None;
    }
    let left = sql::unwrap(condition.child_by_field_name("left")?);
    let right = sql::unwrap(condition.child_by_field_name("right")?);
    match java.field(condition, "operator")? {
        ">=" if java.text(right) == "400" => Some(left),
        ">" if java.text(right) == "399" => Some(left),
        "<=" if java.text(left) == "400" => Some(right),
        "<" if java.text(left) == "399" => Some(right),
        _ => None,
    }
}

fn streaming_handler<'t>(java: &Java<'t>, types: &Hierarchy, send: Node<'t>) -> Option<Node<'t>> {
    if send.kind() != "method_invocation" || java.field(send, "name") != Some("send") {
        return None;
    }
    let receiver = send.child_by_field_name("object")?;
    let (_, ty) = bindings::visible_value(java, receiver, java.text(receiver))?;
    if receiver.kind() != "identifier" || !jdk::type_name_is(java, types, ty, CLIENT) {
        return None;
    }
    let mut args = transport::arguments(send)?;
    let handler = args.nth(1)?;
    if args.next().is_some()
        || handler.kind() != "method_invocation"
        || java.field(handler, "name") != Some("ofInputStream")
        || transport::arguments(handler)?.next().is_some()
    {
        return None;
    }
    let owner = handler.child_by_field_name("object")?;
    let is_jdk_handler = jdk::standard_receiver(java, types, owner, HANDLERS)
        || (java.text(owner) == "HttpResponse.BodyHandlers"
            && jdk::standard_receiver(java, types, owner.child_by_field_name("object")?, RESPONSE));
    is_jdk_handler.then_some(handler)
}

fn receiver_binding<'t>(
    java: &Java<'t>,
    call: Node<'t>,
    method: &str,
) -> Option<(Node<'t>, Node<'t>)> {
    if call.kind() != "method_invocation"
        || java.field(call, "name") != Some(method)
        || transport::arguments(call)?.next().is_some()
    {
        return None;
    }
    let ident = call.child_by_field_name("object")?;
    (ident.kind() == "identifier").then_some(())?;
    bindings::visible_value(java, ident, java.text(ident))
}

fn only_node(node: Node<'_>) -> Option<Node<'_>> {
    let mut children = children(node).filter(|part| !part.is_extra());
    let first = children.next()?;
    children.next().is_none().then_some(first)
}
