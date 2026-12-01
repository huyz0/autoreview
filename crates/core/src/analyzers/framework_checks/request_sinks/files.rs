use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{
    delivery, redirects, string_flow, string_literal, text, BindingWrites, RequestInputs, Review,
    Rule, SQL,
};

pub(super) const RULE: Rule = Rule {
    id: "express-request-to-file-response",
    subcategories: &["files.path-selection"],
    title: "Express request data can select a served file",
    message: "Map request values to approved filenames and keep the serving directory under application control.",
    reference: "https://expressjs.com/en/5x/api/response/#ressendfile",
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
    let (_, Some(method @ ("sendFile" | "sendfile"))) =
        review.access(call.child_by_field_name("function")?)?
    else {
        return None;
    };
    delivery::chain(review, call, response, writes)?;
    if redirects::sent_or_exited_before(review, call, response, writes) {
        return None;
    }
    let args = delivery::arguments(call)?;
    if args.is_empty() || args.len() > 3 || args.iter().any(|arg| arg.kind() == "spread_element") {
        return None;
    }
    let filename = redirects::unparenthesized(args[0]);
    if method == "sendFile" && args.get(1).is_none() && known_relative(review, filename, writes, 8)
    {
        return None;
    }
    let root = args
        .get(1)
        .and_then(|options| option_root(review, *options, writes));
    let filename_origin = unapproved_path_origin(review, call, filename, request, writes);
    let root_origin =
        root.and_then(|root| unapproved_path_origin(review, call, root, request, writes));
    if filename_origin.is_none() && root_origin.is_none() {
        return None;
    }
    Some(
        review.finding(
            call,
            &RULE,
            "CWE-73",
            filename_origin
                .into_iter()
                .chain(root_origin)
                .chain(registrations.iter().copied()),
        ),
    )
}

pub(super) fn unapproved_path_origin<'tree>(
    review: &Review<'tree, '_>,
    call: Node<'tree>,
    path: Node<'tree>,
    request: &RequestInputs<'tree>,
    writes: &BindingWrites<'_>,
) -> Option<Node<'tree>> {
    let initialize = |value| delivery::initializer(review, value, writes);
    let approved_path = |value: &str| !value.is_empty() && !value.chars().any(char::is_control);
    if review.has_fixed_value_guard(call, path, &initialize, &approved_path)
        || redirects::exact_membership_guard(review, call, path, writes, &approved_path)
    {
        return None;
    }
    path_origin(review, path, request, writes, 24)
}

fn known_relative<'tree>(
    review: &Review<'tree, '_>,
    path: Node<'tree>,
    writes: &BindingWrites<'_>,
    fuel: u8,
) -> bool {
    let Some(remaining) = fuel.checked_sub(1) else {
        return false;
    };
    let path = delivery::literal_token(review, path, writes);
    if let Some(literal) = string_literal(path, review.source) {
        return relative_prefix(literal);
    }
    if path.kind() == "binary_expression"
        && path
            .child_by_field_name("operator")
            .is_some_and(|operator| operator.kind() == "+")
    {
        let mut first = path;
        while first.kind() == "binary_expression"
            && first
                .child_by_field_name("operator")
                .is_some_and(|operator| operator.kind() == "+")
        {
            let Some(left) = first.child_by_field_name("left") else {
                return false;
            };
            first = delivery::literal_token(review, left, writes);
        }
        return string_literal(first, review.source).is_some_and(|prefix| {
            relative_prefix(prefix) && (prefix.len() >= 2 || prefix.ends_with('/'))
        });
    }
    if path.kind() == "call_expression"
        && review
            .calls
            .resolve(path, &["node:path", "path"])
            .is_some_and(|(_, method)| method == "join")
    {
        return delivery::arguments(path)
            .and_then(|args| args.first().copied())
            .is_some_and(|first| known_relative(review, first, writes, remaining));
    }
    false
}

fn relative_prefix(prefix: &str) -> bool {
    let bytes = prefix.as_bytes();
    bytes
        .first()
        .is_some_and(|first| first.is_ascii_alphanumeric() || b"._-".contains(first))
        && bytes.get(1) != Some(&b':')
        && !prefix.contains('\0')
}

fn option_root<'tree>(
    review: &Review<'tree, '_>,
    options: Node<'tree>,
    writes: &BindingWrites<'_>,
) -> Option<Node<'tree>> {
    if let Some(binding) = review.calls.unique_binding(options) {
        if writes.member_changed(binding, |member| member == "root") && !writes.reassigned(binding)
        {
            for statement in delivery::earlier_statements(options).into_iter().rev() {
                if let Some(assignment) = delivery::direct_assignment(statement) {
                    if let Some((receiver, Some("root"))) = assignment
                        .child_by_field_name("left")
                        .and_then(|target| review.access(target))
                    {
                        if review.calls.unique_binding(receiver) == Some(binding) {
                            return assignment.child_by_field_name("right");
                        }
                    }
                }
                if super::descendants(statement).any(|node| {
                    match node.kind() {
                        "assignment_expression" | "augmented_assignment_expression" => node
                            .child_by_field_name("left")
                            .and_then(|target| review.access(target)),
                        _ => None,
                    }
                    .is_some_and(|(receiver, member)| {
                        member.is_none_or(|member| member == "root")
                            && review.calls.unique_binding(receiver) == Some(binding)
                    })
                }) {
                    return None;
                }
            }
            return None;
        }
    }
    let object = delivery::literal_token(review, options, writes);
    if object.kind() != "object" {
        return None;
    }
    for member in string_flow::meaningful_children(object).rev() {
        if member.kind() == "shorthand_property_identifier" {
            if text(member, review.source) == "root" {
                return Some(member);
            }
            continue;
        }
        let key = member.child_by_field_name("key")?;
        if key.kind() == "computed_property_name" {
            return None;
        }
        let name = string_literal(key, review.source).unwrap_or_else(|| text(key, review.source));
        if name == "root" {
            return member.child_by_field_name("value");
        }
    }
    None
}

fn path_origin<'tree>(
    review: &Review<'tree, '_>,
    value: Node<'tree>,
    request: &RequestInputs<'tree>,
    writes: &BindingWrites<'_>,
    fuel: usize,
) -> Option<Node<'tree>> {
    let remaining = fuel.checked_sub(1)?;
    string_flow::origin_with_initializer(
        redirects::unparenthesized(value),
        remaining,
        &|value| delivery::initializer(review, value, writes),
        &|value, left| {
            let trace = |part| path_origin(review, part, request, writes, left);
            delivery::request_source(review, value, request, writes)
                .map(|source| {
                    review
                        .access(source)
                        .and_then(|(object, _)| review.calls.stable_initializer(object, writes))
                        .and_then(trace)
                        .unwrap_or(source)
                })
                .or_else(|| delivery::object_property(review, value, writes).and_then(trace))
                .or_else(|| {
                    let expression = redirects::unparenthesized(value);
                    if expression != value {
                        return trace(expression);
                    }
                    if value.kind() == "ternary_expression" {
                        return ["consequence", "alternative"]
                            .into_iter()
                            .filter_map(|field| value.child_by_field_name(field))
                            .find_map(trace);
                    }
                    path_operands(review, value, writes)?
                        .into_iter()
                        .find_map(trace)
                })
        },
    )
}

fn path_operands<'tree>(
    review: &Review<'tree, '_>,
    call: Node<'tree>,
    writes: &BindingWrites<'_>,
) -> Option<Vec<Node<'tree>>> {
    if call.kind() != "call_expression" {
        return None;
    }
    let function = redirects::unparenthesized(call.child_by_field_name("function")?);
    let method = if let Some((_, method)) = review.calls.resolve(call, &["path", "node:path"]) {
        let object = function.child_by_field_name("object").unwrap_or(function);
        if review
            .calls
            .unique_reference_binding(object)
            .is_some_and(|binding| writes.member_changed(binding, |field| method == field))
        {
            return None;
        }
        method
    } else {
        let (object, Some(method)) = review.access(function)? else {
            return None;
        };
        let (_, variant) = review
            .calls
            .resolve_reference(object, &["path", "node:path"])?;
        if !matches!(variant, "posix" | "win32") {
            return None;
        }
        let namespace = object.child_by_field_name("object").unwrap_or(object);
        if review
            .calls
            .unique_reference_binding(namespace)
            .is_some_and(|binding| writes.member_changed(binding, |field| variant == field))
        {
            return None;
        }
        method
    };
    let mut args = delivery::arguments(call)?;
    if args.iter().any(|arg| arg.kind() == "spread_element") {
        return None;
    }
    match method {
        "join" | "resolve" | "relative" => Some(args),
        "normalize" | "basename" | "dirname" => {
            args.truncate(1);
            Some(args)
        }
        _ => None,
    }
}
