use tree_sitter::Node;

use super::{
    descendants, is_function, property, redirects, string_flow, text, BindingWrites, RequestInputs,
    Review,
};
use redirects::unparenthesized;

pub(super) fn unlisted_value_reaches<'tree>(
    review: &Review<'tree, '_>,
    site: Node<'tree>,
    value: Node<'tree>,
    writes: &BindingWrites<'_>,
) -> bool {
    unlisted_value_reaches_with_parameter(review, site, value, writes, &|_| false)
}

pub(super) fn unlisted_value_reaches_with_parameter<'tree>(
    review: &Review<'tree, '_>,
    site: Node<'tree>,
    value: Node<'tree>,
    writes: &BindingWrites<'_>,
    stable_parameter: &impl Fn(Node<'tree>) -> bool,
) -> bool {
    !earlier_statements(site)
        .iter()
        .any(|prior| matches!(prior.kind(), "return_statement" | "throw_statement"))
        && !review.has_fixed_value_guard(
            site,
            value,
            &|node| {
                initializer(review, node, writes).or_else(|| stable_parameter(node).then_some(node))
            },
            &|_| true,
        )
        && !redirects::destination::has_exact_membership_guard_with_stability(
            review,
            site,
            value,
            writes,
            &|node| {
                stable_parameter(node) || review.calls.stable_initializer(node, writes).is_some()
            },
            &|_| true,
        )
}

pub(super) fn code_origin<'tree>(
    review: &Review<'tree, '_>,
    program: Node<'tree>,
    writes: &BindingWrites<'_>,
    source: &impl Fn(Node<'tree>) -> Option<Node<'tree>>,
) -> Option<Node<'tree>> {
    trace(review, program, writes, source, 24)
}

fn trace<'tree>(
    review: &Review<'tree, '_>,
    value: Node<'tree>,
    writes: &BindingWrites<'_>,
    source: &impl Fn(Node<'tree>) -> Option<Node<'tree>>,
    fuel: usize,
) -> Option<Node<'tree>> {
    string_flow::origin_with_initializer(
        value,
        fuel,
        &|part| initializer(review, part, writes),
        &|part, remaining| {
            source(part).or_else(|| {
                let next = |node| trace(review, node, writes, source, remaining);
                match part.kind() {
                    "ternary_expression" => ["consequence", "alternative"]
                        .into_iter()
                        .filter_map(|field| part.child_by_field_name(field))
                        .find_map(next),
                    "as_expression" | "satisfies_expression" | "non_null_expression" => {
                        string_flow::meaningful_children(part).next().and_then(next)
                    }
                    "call_expression" => {
                        let callee =
                            redirects::unparenthesized(part.child_by_field_name("function")?);
                        if text(callee, review.source) != "String"
                            || !review.calls.unshadowed(callee)
                        {
                            return None;
                        }
                        let args = arguments(part)?;
                        (args.len() == 1).then(|| next(args[0])).flatten()
                    }
                    _ => object_property(review, part, writes).and_then(next),
                }
            })
        },
    )
}

pub(super) fn chain<'tree>(
    review: &Review<'tree, '_>,
    call: Node<'tree>,
    response: Node<'tree>,
    writes: &BindingWrites<'_>,
) -> Option<Vec<Node<'tree>>> {
    let (mut receiver, Some(terminal)) = review.access(call.child_by_field_name("function")?)?
    else {
        return None;
    };
    if redirects::status_alias_changed(review, call, response, terminal, writes) {
        return None;
    }
    let mut chain = Vec::new();
    for _ in 0..16 {
        receiver = unparenthesized(receiver);
        if receiver.kind() != "call_expression" {
            if !redirects::response_receiver(review, receiver, response, terminal, writes) {
                return None;
            }
            chain.reverse();
            return Some(chain);
        }
        let (base, Some(setter)) = review.access(receiver.child_by_field_name("function")?)? else {
            return None;
        };
        if !matches!(
            setter,
            "status"
                | "type"
                | "contentType"
                | "set"
                | "header"
                | "setHeader"
                | "append"
                | "writeHead"
        ) || writes.member_changed(response, |name| name == setter)
            || redirects::status_alias_changed(review, call, response, setter, writes)
        {
            return None;
        }
        chain.push(receiver);
        receiver = base;
    }
    None
}

pub(super) fn earlier_statements(call: Node<'_>) -> Vec<Node<'_>> {
    let mut statements = Vec::new();
    for statement in std::iter::successors(Some(call), Node::parent)
        .take_while(|node| !is_function(*node))
        .filter(|node| {
            node.parent()
                .is_some_and(|parent| parent.kind() == "statement_block")
        })
    {
        statements.extend(std::iter::successors(
            statement.prev_named_sibling(),
            Node::prev_named_sibling,
        ));
    }
    statements.reverse();
    statements
}

pub(super) fn initializer<'tree>(
    review: &Review<'tree, '_>,
    value: Node<'tree>,
    writes: &BindingWrites<'_>,
) -> Option<Node<'tree>> {
    if let Some(initial) = review.calls.stable_initializer(value, writes) {
        return Some(initial);
    }
    let binding = review.calls.unique_binding(value)?;
    if !writes.reassigned(binding) {
        return None;
    }
    for statement in earlier_statements(value).into_iter().rev() {
        if let Some(assignment) = direct_assignment(statement) {
            let target = assignment.child_by_field_name("left")?;
            if review.calls.unique_binding(target) == Some(binding) {
                return assignment.child_by_field_name("right");
            }
        }
        if matches!(
            statement.kind(),
            "lexical_declaration" | "variable_declaration"
        ) {
            if let Some(initializer) = statement
                .byte_range()
                .contains(&binding.start_byte())
                .then(|| binding.parent())
                .flatten()
                .filter(|node| node.child_by_field_name("name") == Some(binding))
                .and_then(|declarator| declarator.child_by_field_name("value"))
            {
                return Some(initializer);
            }
        }
        if descendants(statement).any(|node| written_binding(review, node) == Some(binding)) {
            return None;
        }
    }
    None
}

pub(super) fn direct_assignment(statement: Node<'_>) -> Option<Node<'_>> {
    (statement.kind() == "expression_statement")
        .then(|| string_flow::meaningful_children(statement).next())?
        .filter(|node| node.kind() == "assignment_expression")
}

fn written_binding<'tree>(review: &Review<'tree, '_>, node: Node<'tree>) -> Option<Node<'tree>> {
    let target = match node.kind() {
        "assignment_expression" | "augmented_assignment_expression" => {
            node.child_by_field_name("left")
        }
        "update_expression" => node.child_by_field_name("argument"),
        _ => None,
    }?;
    review.calls.unique_binding(target)
}

pub(super) fn request_source<'tree>(
    review: &Review<'tree, '_>,
    value: Node<'tree>,
    request: &RequestInputs<'tree>,
    writes: &BindingWrites<'_>,
) -> Option<Node<'tree>> {
    let value = unparenthesized(value);
    let initialize = |node| review.calls.stable_initializer(node, writes);
    if let Some(origin) = review
        .bound_request_source(value, request, writes)
        .or_else(|| redirects::request_alias(review, value, request, &initialize, writes))
    {
        return Some(origin);
    }
    let binding = review.calls.unique_binding(value)?;
    if writes.reassigned(binding) {
        return None;
    }
    let mut pattern = binding.parent()?;
    if pattern.kind() == "pair_pattern" && pattern.child_by_field_name("value") == Some(binding) {
        pattern = pattern.parent()?;
    }
    if pattern.kind() != "object_pattern" {
        return None;
    }
    let declaration = pattern.parent()?;
    if declaration.kind() != "variable_declarator"
        || declaration.child_by_field_name("name") != Some(pattern)
        || declaration.end_byte() > value.start_byte()
    {
        return None;
    }
    let container = declaration.parent()?.parent()?;
    let scope = review.calls.binding_scope(value)?;
    if container != scope && scope.child_by_field_name("body") != Some(container) {
        return None;
    }
    let initializer = unparenthesized(declaration.child_by_field_name("value")?);
    review
        .bound_request_source(initializer, request, writes)
        .or_else(|| redirects::request_alias(review, initializer, request, &initialize, writes))
        .map(|_| value)
}

pub(super) fn object_property<'tree>(
    review: &Review<'tree, '_>,
    value: Node<'tree>,
    writes: &BindingWrites<'_>,
) -> Option<Node<'tree>> {
    let (object, Some(name)) = review.access(value)? else {
        return None;
    };
    let binding = review.calls.unique_binding(object)?;
    if writes.member_changed(binding, |member| member == name) {
        return None;
    }
    let object = review.calls.stable_initializer(object, writes)?;
    let (_, part) = property(object, name, review.source)?;
    (!descendants(object).any(|node| node.kind() == "spread_element")).then_some(part)
}

pub(super) fn literal_token<'tree>(
    review: &Review<'tree, '_>,
    mut value: Node<'tree>,
    writes: &BindingWrites<'_>,
) -> Node<'tree> {
    for _ in 0..12 {
        value = unparenthesized(value);
        let Some(next) = initializer(review, value, writes) else {
            break;
        };
        value = next;
    }
    value
}

pub(super) fn number<'tree>(
    review: &Review<'tree, '_>,
    value: Node<'tree>,
    writes: &BindingWrites<'_>,
) -> Option<u16> {
    let value = literal_token(review, value, writes);
    (value.kind() == "number")
        .then(|| super::text(value, review.source).parse().ok())
        .flatten()
}

pub(super) fn arguments(call: Node<'_>) -> Option<Vec<Node<'_>>> {
    Some(string_flow::meaningful_children(call.child_by_field_name("arguments")?).collect())
}
