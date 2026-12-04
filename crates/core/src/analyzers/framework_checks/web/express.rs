use tree_sitter::Node;

use super::node_calls::{string_literal, unparenthesized, BindingWrites, NodeCalls};
use super::string_flow::meaningful_children;

pub(in crate::analyzers::framework_checks) struct InlineRoute<'tree, 'source> {
    pub method: &'source str,
    pub path: &'source str,
    pub handler: Node<'tree>,
}

pub(in crate::analyzers::framework_checks) fn inline_route<'tree, 'source>(
    route: Node<'tree>,
    calls: &NodeCalls<'tree, 'source>,
    source: &'source str,
) -> Option<InlineRoute<'tree, 'source>> {
    let (route, receiver) = route_parts(route, calls, source)?;
    let app = calls.const_initializer(receiver)?;
    if calls.resolve(app, &["express"]) != Some(("express", "default"))
        || app.kind() != "call_expression"
    {
        return None;
    }
    (matches!(
        route.method,
        "get" | "post" | "put" | "patch" | "delete" | "all"
    ) && matches!(
        route.handler.kind(),
        "arrow_function" | "function_expression"
    ))
    .then_some(route)
}

pub(in crate::analyzers::framework_checks) fn registered_handler<'t>(
    registration: Node<'t>,
    calls: &NodeCalls<'t, '_>,
    writes: &BindingWrites<'_>,
    source: &str,
) -> Option<Node<'t>> {
    let (route, mut app) = route_parts(registration, calls, source)?;
    for _ in 0..12 {
        let binding = calls.unique_binding(app)?;
        if writes.member_changed(binding, |member| member == route.method) {
            return None;
        }
        app = unparenthesized(calls.stable_initializer(app, writes)?)?;
        if app.kind() == "call_expression" {
            let registered = calls.stable_default_call(app, "express", writes)
                || router_initializer(app, calls, writes);
            return registered.then(|| calls.stable_function(route.handler, writes))?;
        }
    }
    None
}

pub(in crate::analyzers::framework_checks) fn router_initializer<'t>(
    call: Node<'t>,
    calls: &NodeCalls<'t, '_>,
    writes: &BindingWrites<'_>,
) -> bool {
    if call.kind() != "call_expression"
        || calls.resolve(call, &["express"]) != Some(("express", "Router"))
    {
        return false;
    }
    let Some(callee) = call.child_by_field_name("function") else {
        return false;
    };
    let receiver = callee.child_by_field_name("object").unwrap_or(callee);
    calls
        .unique_reference_binding(receiver)
        .is_none_or(|binding| !writes.member_changed(binding, |member| member == "Router"))
}

fn route_parts<'tree, 'source>(
    route: Node<'tree>,
    calls: &NodeCalls<'tree, 'source>,
    source: &'source str,
) -> Option<(InlineRoute<'tree, 'source>, Node<'tree>)> {
    if route.kind() != "call_expression" {
        return None;
    }
    let (receiver, method) = calls.member(route.child_by_field_name("function")?)?;
    if !matches!(
        method,
        "get" | "post" | "put" | "patch" | "delete" | "head" | "options" | "all"
    ) {
        return None;
    }
    let mut args = meaningful_children(route.child_by_field_name("arguments")?);
    let path = string_literal(args.next()?, source)?;
    let handler = args.next()?;
    args.next().is_none().then_some((
        InlineRoute {
            method,
            path,
            handler,
        },
        receiver,
    ))
}
