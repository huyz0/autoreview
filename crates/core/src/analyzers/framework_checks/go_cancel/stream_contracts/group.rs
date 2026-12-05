use tree_sitter::Node;

use super::super::super::Rule;
use super::{Function, direct_statements, only_named_child, single_return};

pub(in crate::analyzers::framework_checks) const REENTRANT_GROUP: Rule = Rule {
    id: "go-errgroup-reenters-its-only-slot",
    category: "correctness",
    subcategories: &["concurrency.scheduling", "reliability.backpressure"],
    title: "errgroup worker waits for a slot it already occupies",
    message: "This private group permits one active worker. The worker submits again to the same group before returning, so Go waits for the only slot it still holds. Submit from the owner, use a separate group, or handle TryGo rejection.",
    reference: "https://pkg.go.dev/golang.org/x/sync/errgroup#Group.Go",
};

pub(super) fn saturated_call<'t>(
    cx: &Function<'_>,
    errgroup: &str,
    statements: &[Node<'t>],
) -> Option<(Node<'t>, Node<'t>)> {
    let [declaration, limit, outer, returned]: [Node<'t>; 4] = statements.try_into().ok()?;
    let group = private_group(cx, declaration, errgroup)?;
    let (limited, args) = cx.method(only_named_child(limit)?, "SetLimit")?;
    let [count] = args.try_into().ok()?;
    if cx.string(limited) != group || cx.string(count) != "1" {
        return None;
    }
    let outer_call = only_named_child(outer)?;
    let callback = submitted_callback(cx, outer_call, group)?;
    let statements = direct_statements(callback.child_by_field_name("body")?)?;
    let first = only_named_child(*statements.first()?)?;
    submitted_callback(cx, first, group)?;
    let (waited, args) = cx.method(single_return(returned)?, "Wait")?;
    (cx.string(waited) == group && args.is_empty()).then_some((first, limit))
}

fn private_group<'a>(
    cx: &'a Function<'_>,
    declaration: Node<'_>,
    errgroup: &str,
) -> Option<&'a str> {
    if declaration.kind() != "var_declaration" {
        return None;
    }
    let spec = only_named_child(declaration)?;
    let ty = spec.child_by_field_name("type")?;
    let name = spec.child_by_field_name("name")?;
    (spec.kind() == "var_spec"
        && spec.named_child_count() == 2
        && cx.string(ty) == format!("{errgroup}.Group"))
    .then_some(cx.string(name))
}

fn submitted_callback<'t>(cx: &Function<'_>, call: Node<'t>, group: &str) -> Option<Node<'t>> {
    let (owner, args) = cx.method(call, "Go")?;
    let [callback]: [Node<'t>; 1] = args.try_into().ok()?;
    (cx.string(owner) == group && callback.kind() == "func_literal").then_some(callback)
}
