mod destination;
pub(super) mod nestjs;
pub(super) use destination::unparenthesized;

use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::super::{text, Rule};
use super::{
    is_function, string_flow::meaningful_children, BindingWrites, RequestInputs, Review, SQL,
};

pub(super) const RULE: Rule = Rule {
    id: "express-request-to-external-redirect",
    subcategories: &["network.redirect"],
    title: "Express request data can select an external redirect destination",
    message: "Redirect to a fixed route or validate the exact destination against an approved list before calling res.redirect.",
    reference: "https://expressjs.com/en/5x/api/response/#resredirect",
    ..SQL
};

pub(super) fn finding<'tree>(
    review: &Review<'tree, '_>,
    call: Node<'tree>,
    response: Node<'tree>,
    request: &RequestInputs<'tree>,
    registrations: &[Node<'tree>],
    writes: &BindingWrites<'_>,
) -> Option<AgentFinding> {
    let (receiver, Some("redirect")) = review.access(call.child_by_field_name("function")?)? else {
        return None;
    };
    if !response_receiver(review, receiver, response, "redirect", writes)
        || status_alias_changed(review, call, response, "redirect", writes)
        || sent_or_exited_before(review, call, response, writes)
    {
        return None;
    }
    let initialize = |node| {
        let binding = review.calls.unique_binding(node)?;
        if writes.member_changed(binding, |member| {
            matches!(
                member,
                "href"
                    | "host"
                    | "hostname"
                    | "protocol"
                    | "port"
                    | "origin"
                    | "toString"
                    | "valueOf"
            )
        }) {
            return None;
        }
        review.calls.stable_initializer(node, writes)
    };
    let target = redirect_target(review, call, &initialize)?;
    if review.has_fixed_value_guard(call, target, &initialize, &destination::trusted_literal)
        || destination::has_exact_membership_guard(
            review,
            call,
            target,
            writes,
            &destination::trusted_literal,
        )
    {
        return None;
    }
    let source = destination::origin(
        review,
        target,
        &initialize,
        &|value| {
            review
                .bound_request_source(value, request, writes)
                .or_else(|| request_alias(review, value, request, &initialize, writes))
        },
        24,
    )?;
    Some(review.finding(
        call,
        &RULE,
        "CWE-601",
        std::iter::once(source).chain(registrations.iter().copied()),
    ))
}

pub(super) fn sent_or_exited_before<'tree>(
    review: &Review<'tree, '_>,
    call: Node<'tree>,
    response: Node<'tree>,
    writes: &BindingWrites<'_>,
) -> bool {
    std::iter::successors(Some(call), Node::parent)
        .take_while(|node| !is_function(*node))
        .filter(|node| {
            node.parent()
                .is_some_and(|parent| parent.kind() == "statement_block")
        })
        .any(|statement| {
            std::iter::successors(statement.prev_named_sibling(), Node::prev_named_sibling).any(
                |prior| {
                    if matches!(prior.kind(), "return_statement" | "throw_statement") {
                        return true;
                    }
                    let sends = || {
                        let call = (prior.kind() == "expression_statement")
                            .then(|| meaningful_children(prior).next())??;
                        let (receiver, Some(method)) =
                            review.access(call.child_by_field_name("function")?)?
                        else {
                            return None;
                        };
                        Some(
                            matches!(method, "redirect" | "send" | "sendStatus" | "json" | "end")
                                && response_receiver(review, receiver, response, method, writes)
                                && !status_alias_changed(review, call, response, method, writes),
                        )
                    };
                    sends() == Some(true)
                },
            )
        })
}

pub(super) fn status_alias_changed<'tree>(
    review: &Review<'tree, '_>,
    call: Node<'tree>,
    response: Node<'tree>,
    method: &str,
    writes: &BindingWrites<'_>,
) -> bool {
    let Some(handler) = super::enclosing_function(call) else {
        return false;
    };
    super::descendants(handler).any(|node| {
        if node.kind() == "variable_declarator" {
            let Some((name, value)) = node
                .child_by_field_name("name")
                .zip(node.child_by_field_name("value"))
            else {
                return false;
            };
            let value = destination::unparenthesized(value);
            return value.kind() == "call_expression"
                && review.calls.unique_binding(name) == Some(name)
                && writes.member_changed(name, |member| relevant_member(method, member))
                && response_receiver(review, value, response, method, writes);
        }
        let target = match node.kind() {
            "assignment_expression" | "augmented_assignment_expression" => {
                node.child_by_field_name("left")
            }
            "unary_expression"
                if node
                    .child_by_field_name("operator")
                    .is_some_and(|operator| operator.kind() == "delete") =>
            {
                node.child_by_field_name("argument")
            }
            _ => None,
        };
        target
            .and_then(|target| review.access(target))
            .is_some_and(|(receiver, member)| {
                receiver.kind() == "call_expression"
                    && member.is_none_or(|member| relevant_member(method, member))
                    && response_receiver(review, receiver, response, method, writes)
            })
    })
}

fn relevant_member(terminal: &str, member: &str) -> bool {
    member == terminal
        || match terminal {
            "redirect" => matches!(
                member,
                "status" | "location" | "set" | "get" | "end" | "format"
            ),
            "send" | "json" | "sendStatus" => matches!(
                member,
                "send" | "json" | "status" | "type" | "get" | "set" | "end"
            ),
            "sendFile" | "sendfile" => matches!(member, "status" | "setHeader" | "end"),
            _ => false,
        }
}

pub(super) fn request_alias<'tree>(
    review: &Review<'tree, '_>,
    value: Node<'tree>,
    request: &RequestInputs<'tree>,
    initialize: &impl Fn(Node<'tree>) -> Option<Node<'tree>>,
    writes: &BindingWrites<'_>,
) -> Option<Node<'tree>> {
    let RequestInputs::Object(request) = request else {
        return None;
    };
    let (mut object, mut field) = review.access(value)?;
    for _ in 0..12 {
        if let Some(binding) = review.calls.unique_binding(object) {
            if binding == *request {
                return field
                    .is_some_and(super::request_collection)
                    .then_some(value);
            }
            if writes.member_changed(binding, |_| true) {
                return None;
            }
            object = initialize(object)?;
        } else {
            (object, field) = review.access(object)?;
        }
    }
    None
}

pub(super) fn response_receiver<'tree>(
    review: &Review<'tree, '_>,
    mut receiver: Node<'tree>,
    response: Node<'tree>,
    terminal: &str,
    writes: &BindingWrites<'_>,
) -> bool {
    let initialize = |node| review.calls.stable_initializer(node, writes);
    if receiver.kind() == "call_expression" {
        let status_call = || {
            let (object, Some("status")) =
                review.access(receiver.child_by_field_name("function")?)?
            else {
                return None;
            };
            let mut args = meaningful_children(receiver.child_by_field_name("arguments")?);
            let status = args.next()?;
            if args.next().is_some()
                || status.kind() == "spread_element"
                || matches_status(
                    status,
                    review.source,
                    &initialize,
                    &|code| (100..=999).contains(&code),
                    12,
                ) == Some(false)
            {
                return None;
            }
            Some(object)
        };
        let Some(object) = status_call() else {
            return false;
        };
        receiver = object;
    }
    for _ in 0..12 {
        let Some(binding) = review.calls.unique_binding(receiver) else {
            return false;
        };
        if writes.reassigned(binding)
            || writes.member_changed(binding, |member| relevant_member(terminal, member))
        {
            return false;
        }
        if binding == response {
            return true;
        }
        let Some(alias) = initialize(receiver) else {
            return false;
        };
        receiver = destination::unparenthesized(alias);
    }
    false
}

fn redirect_target<'tree>(
    review: &Review<'tree, '_>,
    call: Node<'tree>,
    initialize: &impl Fn(Node<'tree>) -> Option<Node<'tree>>,
) -> Option<Node<'tree>> {
    let args: Vec<_> = meaningful_children(call.child_by_field_name("arguments")?).collect();
    let target = match args.as_slice() {
        [value] => *value,
        [status, value]
            if matches_status(
                *status,
                review.source,
                initialize,
                &|status| matches!(status, 301 | 302 | 303 | 307 | 308),
                12,
            ) == Some(true) =>
        {
            *value
        }
        _ => return None,
    };
    (target.kind() != "spread_element").then_some(destination::unparenthesized(target))
}

pub(super) fn exact_membership_guard<'tree>(
    review: &Review<'tree, '_>,
    call: Node<'tree>,
    value: Node<'tree>,
    writes: &BindingWrites<'_>,
    trusted: &impl Fn(&str) -> bool,
) -> bool {
    destination::has_exact_membership_guard(review, call, value, writes, trusted)
}

fn matches_status<'tree>(
    node: Node<'tree>,
    source: &str,
    initialize: &impl Fn(Node<'tree>) -> Option<Node<'tree>>,
    accepts: &impl Fn(u16) -> bool,
    fuel: u8,
) -> Option<bool> {
    let fuel = fuel.checked_sub(1)?;
    let node = destination::unparenthesized(node);
    if let Some(previous) = initialize(node) {
        return matches_status(previous, source, initialize, accepts, fuel);
    }
    if node.kind() == "ternary_expression" {
        let yes = || {
            matches_status(
                node.child_by_field_name("consequence")?,
                source,
                initialize,
                accepts,
                fuel,
            )
        };
        let no = || {
            matches_status(
                node.child_by_field_name("alternative")?,
                source,
                initialize,
                accepts,
                fuel,
            )
        };
        return match destination::unparenthesized(node.child_by_field_name("condition")?).kind() {
            "true" => yes(),
            "false" => no(),
            _ => {
                let (yes, no) = (yes()?, no()?);
                Some(yes || no)
            }
        };
    }
    if node.kind() != "number" {
        return None;
    }
    let number = text(node, source).replace('_', "");
    for (prefix, base) in [("0x", 16), ("0o", 8), ("0b", 2)] {
        if let Some(digits) = number
            .get(..2)
            .filter(|start| start.eq_ignore_ascii_case(prefix))
            .and_then(|_| number.get(2..))
        {
            return u16::from_str_radix(digits, base).ok().map(accepts);
        }
    }
    let number: f64 = number.parse().ok()?;
    Some(
        number.fract() == 0.0
            && (0.0..=u16::MAX as f64).contains(&number)
            && accepts(number as u16),
    )
}
