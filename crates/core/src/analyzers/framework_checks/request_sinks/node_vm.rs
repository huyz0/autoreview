use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::super::web::node_vm;
use super::{delivery, redirects, string_flow, BindingWrites, RequestInputs, Review, Rule, SQL};

pub(super) const EXPRESS_RULE: Rule = Rule {
    id: "express-request-to-node-vm-code",
    subcategories: &["injection.code"],
    title: "Express request data selects a Node VM program",
    message: "Keep the VM program fixed and pass request values separately as data.",
    reference: "https://nodejs.org/api/vm.html",
    ..SQL
};

pub(super) fn express_finding<'tree>(
    review: &Review<'tree, '_>,
    site: Node<'tree>,
    request: &RequestInputs<'tree>,
    registrations: &[Node<'tree>],
    writes: &BindingWrites<'_>,
) -> Option<AgentFinding> {
    let (program, binding) = program(review, site, writes)?;
    let origin = delivery::code_origin(review, program, writes, &|node| {
        delivery::request_source(review, node, request, writes)
    })?;
    Some(
        review.finding(
            site,
            &EXPRESS_RULE,
            "CWE-94",
            std::iter::once(origin)
                .chain((program != origin).then_some(program))
                .chain(registrations.iter().copied())
                .chain(binding),
        ),
    )
}

pub(super) fn program<'tree>(
    review: &Review<'tree, '_>,
    site: Node<'tree>,
    writes: &BindingWrites<'_>,
) -> Option<(Node<'tree>, Option<Node<'tree>>)> {
    let invocation = node_vm::invocation(&review.calls, site, writes)?;
    if invocation
        .arguments
        .get(1)
        .is_some_and(|value| invalid_options_slot(review, site, invocation.method, *value, writes))
    {
        return None;
    }
    let program = redirects::unparenthesized(*invocation.arguments.first()?);
    delivery::unlisted_value_reaches(review, site, program, writes)
        .then_some((program, invocation.binding))
}

fn invalid_options_slot<'tree>(
    review: &Review<'tree, '_>,
    site: Node<'tree>,
    method: node_vm::Method,
    value: Node<'tree>,
    writes: &BindingWrites<'_>,
) -> bool {
    let value = redirects::unparenthesized(value);
    let token = delivery::literal_token(review, value, writes);
    let primitive = |node: Node<'tree>| {
        matches!(
            node.kind(),
            "string" | "template_string" | "number" | "null" | "true" | "false"
        ) || (node.kind() == "undefined" && review.calls.unshadowed(node))
    };
    let literal_object = |node: Node<'tree>| matches!(node.kind(), "object" | "array" | "regex");
    match method {
        node_vm::Method::RunInContext => {
            primitive(token)
                || literal_object(value)
                || review
                    .calls
                    .unescaped_const_initializer(value, site)
                    .is_some_and(|initializer| {
                        literal_object(redirects::unparenthesized(initializer))
                    })
        }
        node_vm::Method::CompileFunction => {
            let params = review
                .calls
                .unescaped_const_initializer(value, site)
                .map(redirects::unparenthesized)
                .unwrap_or(value);
            if params.kind() == "array" {
                string_flow::meaningful_children(params).any(|item| {
                    (primitive(item) && !matches!(item.kind(), "string" | "template_string"))
                        || literal_object(item)
                })
            } else {
                (primitive(token) && token.kind() != "undefined") || literal_object(params)
            }
        }
        _ => false,
    }
}
