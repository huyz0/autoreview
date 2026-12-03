use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{
    descendants, location,
    web::{
        node_calls::{unparenthesized, BindingWrites, NodeCalls},
        string_flow::meaningful_children,
    },
    Rule,
};

const DECODE: &str = "jwt-decode";
const ROUTERS: &[&str] = &["react-router", "react-router-dom"];

pub(super) const RULE: Rule = Rule {
    id: "react-jwt-decoded-route-guard",
    category: "security",
    subcategories: &["auth.jwt"],
    title: "Decoded JWT claims drive a React Router access decision",
    message: "Use verified session state for route decisions and enforce authorization on the server. Decoding a JWT does not verify it.",
    reference: "https://github.com/auth0/jwt-decode#readme",
};

pub(super) fn inspect(path: &str, source: &str, root: Node<'_>) -> Vec<AgentFinding> {
    if !source.contains(DECODE) || !source.contains("react-router") {
        return Vec::new();
    }
    let calls = NodeCalls::new(root, source);
    let writes = BindingWrites::new(root, &calls, &[DECODE, ROUTERS[0], ROUTERS[1]]);
    descendants(root)
        .filter_map(|decision| {
            let (left, right) = route_alternatives(decision)?;
            let left = calls.stable_api_reference(jsx_tag(left)?, ROUTERS, &writes)?;
            let right = calls.stable_api_reference(jsx_tag(right)?, ROUTERS, &writes)?;
            if left.0 != right.0
                || !matches!(
                    (left.1, right.1),
                    ("Outlet", "Navigate") | ("Navigate", "Outlet")
                )
            {
                return None;
            }
            let condition = decision.child_by_field_name("condition")?;
            let decode = claim_in_condition(condition, source, &calls, &writes, 12)?;
            let mut at = location(path, condition, source);
            at.snippet = "React Router condition using a decoded claim".into();
            let mut decoded_at = location(path, decode, source);
            decoded_at.snippet = "JWT decode call".into();
            Some(RULE.finding(at, vec![decoded_at]))
        })
        .collect()
}

fn route_alternatives(node: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    let left = node.child_by_field_name("consequence")?;
    let right = node.child_by_field_name("alternative")?;
    match node.kind() {
        "ternary_expression" if returned_expression(node) => Some((left, right)),
        "if_statement" => Some((
            returned(left)?,
            returned(meaningful_children(right).next()?)?,
        )),
        _ => None,
    }
}

fn returned_expression(mut node: Node<'_>) -> bool {
    while let Some(parent) = node.parent() {
        match parent.kind() {
            "parenthesized_expression" => node = parent,
            "return_statement" => return true,
            "arrow_function" => return parent.child_by_field_name("body") == Some(node),
            _ => return false,
        }
    }
    false
}

fn returned(mut node: Node<'_>) -> Option<Node<'_>> {
    if node.kind() == "statement_block" {
        let mut body = meaningful_children(node);
        node = body.next()?;
        if body.next().is_some() {
            return None;
        }
    }
    (node.kind() == "return_statement").then(|| meaningful_children(node).next())?
}

fn jsx_tag(node: Node<'_>) -> Option<Node<'_>> {
    let node = unparenthesized(node)?;
    match node.kind() {
        "jsx_element" => node
            .child_by_field_name("open_tag")?
            .child_by_field_name("name"),
        "jsx_self_closing_element" => node.child_by_field_name("name"),
        _ => None,
    }
}

fn claim_in_condition<'t>(
    node: Node<'t>,
    source: &str,
    calls: &NodeCalls<'t, '_>,
    writes: &BindingWrites<'_>,
    fuel: usize,
) -> Option<Node<'t>> {
    let fuel = fuel.checked_sub(1)?;
    let node = unparenthesized(node)?;
    let trace = |value| claim_in_condition(value, source, calls, writes, fuel);
    match node.kind() {
        "identifier" => trace(calls.stable_initializer(node, writes)?),
        "unary_expression" if node.child_by_field_name("operator")?.kind() == "!" => {
            trace(node.child_by_field_name("argument")?)
        }
        "binary_expression"
            if matches!(
                node.child_by_field_name("operator")?.kind(),
                "===" | "!==" | "==" | "!=" | ">" | "<" | ">=" | "<="
            ) =>
        {
            ["left", "right"]
                .into_iter()
                .filter_map(|field| node.child_by_field_name(field))
                .find_map(trace)
        }
        "member_expression" => {
            let (object, claim) = calls.member(node)?;
            decoded_object(object, claim, calls, writes)
        }
        "subscript_expression" => {
            let key = node.child_by_field_name("index")?;
            let claim = super::web::node_calls::string_literal(key, source)?;
            decoded_object(node.child_by_field_name("object")?, claim, calls, writes)
        }
        _ => None,
    }
}

fn decoded_object<'t>(
    mut node: Node<'t>,
    claim: &str,
    calls: &NodeCalls<'t, '_>,
    writes: &BindingWrites<'_>,
) -> Option<Node<'t>> {
    for _ in 0..12 {
        node = unparenthesized(node)?;
        if node.kind() == "call_expression"
            && node
                .child_by_field_name("arguments")
                .is_some_and(|arguments| {
                    let mut args = meaningful_children(arguments);
                    args.next()
                        .is_some_and(|arg| arg.kind() != "spread_element")
                        && args.next().is_none()
                })
            && (calls.stable_api_method(node, &[DECODE], writes) == Some((DECODE, "jwtDecode"))
                || calls.stable_default_call(node, DECODE, writes))
        {
            return Some(node);
        }
        let binding = calls.unique_binding(node)?;
        if writes.member_changed(binding, |member| member == claim) {
            return None;
        }
        node = calls.stable_initializer(node, writes)?;
    }
    None
}
