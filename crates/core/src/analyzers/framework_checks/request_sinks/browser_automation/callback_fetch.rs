use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{delivery, redirects, BindingWrites, Review, Rule, DESTINATION_RULE};
use crate::analyzers::framework_checks::{
    descendants,
    request_sinks::{enclosing_function, parameter},
    web::{
        ambient::{Ambient, Environment},
        reachable_literal_branch,
    },
};

pub(in crate::analyzers::framework_checks::request_sinks) const RULE: Rule = Rule {
    id: "javascript-browser-automation-input-to-callback-fetch",
    title: "External input can select a fetch destination inside a browser automation callback",
    message: "Pass a fixed or approved destination to the browser callback. Apply the same destination policy to redirects.",
    reference: "https://playwright.dev/docs/evaluating",
    ..DESTINATION_RULE
};

pub(super) fn finding<'tree>(
    review: &Review<'tree, '_>,
    site: Node<'tree>,
    acquisition: Node<'tree>,
    registrations: &[Node<'tree>],
    writes: &BindingWrites<'_>,
    args: &[Node<'tree>],
    input_origin: &impl Fn(Node<'tree>) -> Option<Node<'tree>>,
) -> Option<AgentFinding> {
    if !reachable_literal_branch(site) {
        return None;
    }
    let (program, passed_args) = args.split_first()?;
    let callback = review.calls.stable_function(*program, writes)?;
    let body = callback.child_by_field_name("body")?;
    let mut transferred = Vec::new();
    for (position, argument) in passed_args.iter().enumerate() {
        let Some(binding) = parameter(callback, position).filter(|binding| {
            binding.kind() == "identifier"
                && review.calls.unique_binding(*binding) == Some(*binding)
                && !writes.reassigned(*binding)
        }) else {
            continue;
        };
        let initialize = |node| redirects::destination::initializer(review, node, writes);
        if let Some(origin) =
            redirects::destination::origin(review, *argument, &initialize, input_origin, 24)
                .filter(|_| delivery::unlisted_value_reaches(review, site, *argument, writes))
        {
            transferred.push((binding, origin));
        }
    }
    if transferred.is_empty() {
        return None;
    }

    let ambient = Ambient::new(
        callback,
        &review.calls,
        review.source,
        writes,
        Environment::Browser,
    );
    let transferred_origin = |node| {
        let binding = review.calls.unique_binding(node)?;
        transferred
            .iter()
            .find_map(|(parameter, origin)| (*parameter == binding).then_some(*origin))
    };
    let (fetch, origin) = descendants(body).find_map(|call| {
        if call.kind() != "call_expression"
            || enclosing_function(call) != Some(callback)
            || !reachable_literal_branch(call)
        {
            return None;
        }
        if ambient.name(call.child_by_field_name("function")?) != Some("fetch") {
            return None;
        }
        let args = delivery::arguments(call)?;
        let url = *args.first()?;
        if args.len() > 2
            || args
                .iter()
                .any(|argument| argument.kind() == "spread_element")
            || !delivery::unlisted_value_reaches_with_parameter(
                review,
                call,
                url,
                writes,
                &|node| transferred_origin(node).is_some(),
            )
        {
            return None;
        }
        let origin = redirects::destination::origin(
            review,
            url,
            &|node| redirects::destination::initializer(review, node, writes),
            &transferred_origin,
            24,
        )?;
        Some((call, origin))
    })?;
    Some(
        review.finding(
            site,
            &RULE,
            "CWE-918",
            [origin, fetch, acquisition]
                .into_iter()
                .chain(registrations.iter().copied()),
        ),
    )
}
