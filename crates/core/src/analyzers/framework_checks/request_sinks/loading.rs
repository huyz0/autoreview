use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{delivery, redirects, string_flow, BindingWrites, RequestInputs, Review, SQL};
use crate::analyzers::framework_checks::{
    descendants,
    web::{
        ambient::{Ambient, Environment},
        node_calls::{string_literal, unparenthesized},
    },
    Rule,
};

pub(super) const RULE: Rule = Rule {
    id: "express-request-to-module-loading",
    subcategories: &["module.loading"],
    title: "Express request data selects a CommonJS module",
    message: "Map approved request values to fixed module imports instead of passing request data to require.",
    reference: "https://nodejs.org/api/modules.html#requireid",
    ..SQL
};

pub(super) fn commonjs_context<'a, 'tree, 'source>(
    review: &'a Review<'tree, 'source>,
    root: Node<'tree>,
    writes: &'a BindingWrites<'source>,
) -> Option<Ambient<'a, 'tree, 'source>> {
    if review.path.ends_with(".mjs") || review.path.ends_with(".mts") {
        return None;
    }
    let ambient = Ambient::new(
        root,
        &review.calls,
        review.source,
        writes,
        Environment::Node,
    );
    (review.path.ends_with(".cjs")
        || review.path.ends_with(".cts")
        || descendants(root).any(|node| {
            require_argument(node, &ambient)
                .and_then(|argument| string_literal(argument, review.source))
                == Some("express")
        }))
    .then_some(ambient)
}

fn require_argument<'t>(node: Node<'t>, ambient: &Ambient<'_, 't, '_>) -> Option<Node<'t>> {
    if node.kind() != "call_expression" {
        return None;
    }
    let callee = unparenthesized(node.child_by_field_name("function")?)?;
    if callee.kind() != "identifier" || ambient.name(callee) != Some("require") {
        return None;
    }
    let mut args = string_flow::meaningful_children(node.child_by_field_name("arguments")?);
    let argument = args.next()?;
    (argument.kind() != "spread_element" && args.next().is_none()).then_some(argument)
}

pub(super) fn finding<'t>(
    review: &Review<'t, '_>,
    ambient: &Ambient<'_, 't, '_>,
    call: Node<'t>,
    request: &RequestInputs<'t>,
    registrations: &[Node<'t>],
    writes: &BindingWrites<'_>,
) -> Option<AgentFinding> {
    let argument = unparenthesized(require_argument(call, ambient)?)?;
    let initialize = |value| review.calls.stable_initializer(value, writes);
    let trusted = |literal: &str| !literal.is_empty();
    if review.has_fixed_value_guard(call, argument, &initialize, &trusted)
        || redirects::exact_membership_guard(review, call, argument, writes, &trusted)
    {
        return None;
    }
    let origin = string_flow::origin_with_initializer(argument, 16, &initialize, &|value, _| {
        delivery::request_source(review, value, request, writes)
    })?;
    Some(review.finding(
        call,
        &RULE,
        "CWE-706",
        std::iter::once(origin).chain(registrations.iter().copied()),
    ))
}
