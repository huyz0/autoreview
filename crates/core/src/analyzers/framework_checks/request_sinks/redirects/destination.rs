use std::net::Ipv6Addr;

use tree_sitter::Node;

use super::super::{
    descendants, preceding_statement, rejection_guard, string_literal, text, BindingWrites, Review,
};
use super::meaningful_children;

enum Part<'tree, 'source> {
    Text(&'source str),
    Value(Node<'tree>),
}

pub(in crate::analyzers::framework_checks::request_sinks) fn initializer<'tree>(
    review: &Review<'tree, '_>,
    node: Node<'tree>,
    writes: &BindingWrites<'_>,
) -> Option<Node<'tree>> {
    let binding = review.calls.unique_binding(node)?;
    if writes.member_changed(binding, |member| {
        matches!(
            member,
            "href" | "host" | "hostname" | "protocol" | "port" | "origin" | "toString" | "valueOf"
        )
    }) {
        return None;
    }
    review.calls.stable_initializer(node, writes)
}

pub(in crate::analyzers::framework_checks::request_sinks) fn origin<'tree>(
    review: &Review<'tree, '_>,
    value: Node<'tree>,
    initialize: &impl Fn(Node<'tree>) -> Option<Node<'tree>>,
    direct: &impl Fn(Node<'tree>) -> Option<Node<'tree>>,
    fuel: u8,
) -> Option<Node<'tree>> {
    let fuel = fuel.checked_sub(1)?;
    let value = unparenthesized(value);
    if let Some(source) = direct(value) {
        return Some(source);
    }
    if let Some(previous) = initialize(value) {
        return origin(review, previous, initialize, direct, fuel);
    }
    if let Some((input, base)) = url_arguments(review, value) {
        return origin(review, input, initialize, direct, fuel).or_else(|| {
            let base = base?;
            has_base_dependent_origin(review, input, initialize)
                .then(|| origin(review, base, initialize, direct, fuel))
                .flatten()
        });
    }
    if let Some(inner) = string_input(review, value, initialize) {
        return origin(review, inner, initialize, direct, fuel);
    }
    if value.kind() == "ternary_expression" {
        let fields: &[&str] = match unparenthesized(value.child_by_field_name("condition")?).kind()
        {
            "true" => &["consequence"],
            "false" => &["alternative"],
            _ => &["consequence", "alternative"],
        };
        return fields
            .iter()
            .filter_map(|field| value.child_by_field_name(field))
            .find_map(|branch| origin(review, branch, initialize, direct, fuel));
    }
    if value.kind() == "binary_expression"
        && value
            .child_by_field_name("operator")
            .is_some_and(|operator| matches!(operator.kind(), "||" | "??" | "&&"))
    {
        let fields: &[&str] = if value.child_by_field_name("operator")?.kind() == "&&" {
            &["right"]
        } else {
            &["left", "right"]
        };
        return fields
            .iter()
            .filter_map(|field| value.child_by_field_name(field))
            .find_map(|branch| origin(review, branch, initialize, direct, fuel));
    }
    let mut pieces = Vec::new();
    segments(value, review, initialize, &mut pieces, &mut 96)?;
    origin_operand(pieces, |part| {
        (part != value)
            .then(|| origin(review, part, initialize, direct, fuel))
            .flatten()
    })
}

fn url_arguments<'tree>(
    review: &Review<'tree, '_>,
    value: Node<'tree>,
) -> Option<(Node<'tree>, Option<Node<'tree>>)> {
    if value.kind() != "new_expression" {
        return None;
    }
    let constructor = value.child_by_field_name("constructor")?;
    if text(constructor, review.source) != "URL" || !review.calls.unshadowed(constructor) {
        return None;
    }
    let mut args = meaningful_children(value.child_by_field_name("arguments")?);
    let input = args.next()?;
    let base = args.next();
    (args.next().is_none()
        && input.kind() != "spread_element"
        && base.is_none_or(|base| base.kind() != "spread_element"))
    .then_some((input, base))
}

fn has_base_dependent_origin<'tree>(
    review: &Review<'tree, '_>,
    input: Node<'tree>,
    initialize: &impl Fn(Node<'tree>) -> Option<Node<'tree>>,
) -> bool {
    let mut parts = Vec::new();
    if segments(input, review, initialize, &mut parts, &mut 96).is_none() {
        return true;
    }
    let mut prefix = String::new();
    for part in parts {
        let Part::Text(text) = part else { break };
        prefix.push_str(text);
    }
    let Some((scheme, rest)) = prefix.trim_start().split_once(':') else {
        return true;
    };
    if scheme
        .as_bytes()
        .first()
        .is_none_or(|first| !first.is_ascii_alphabetic())
        || !scheme
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"+.-".contains(&byte))
    {
        return true;
    }
    if !matches!(
        scheme.to_ascii_lowercase().as_str(),
        "http" | "https" | "ftp" | "ws" | "wss" | "file"
    ) {
        return false;
    }
    !rest.strip_prefix("//").is_some_and(|authority| {
        fixed_authority(authority.split(['/', '?', '#']).next().unwrap_or_default())
    })
}

fn string_input<'tree>(
    review: &Review<'tree, '_>,
    value: Node<'tree>,
    initialize: &impl Fn(Node<'tree>) -> Option<Node<'tree>>,
) -> Option<Node<'tree>> {
    if let Some((mut object, Some("href" | "origin"))) = review.access(value) {
        for _ in 0..12 {
            object = unparenthesized(object);
            if url_arguments(review, object).is_some() {
                return Some(object);
            }
            object = initialize(object)?;
        }
        return None;
    }
    if value.kind() != "call_expression" {
        return None;
    }
    let callee = value.child_by_field_name("function")?;
    let mut args = meaningful_children(value.child_by_field_name("arguments")?);
    if matches!(
        text(callee, review.source),
        "String" | "decodeURI" | "decodeURIComponent"
    ) && review.calls.unshadowed(callee)
    {
        let input = args.next()?;
        return (input.kind() != "spread_element" && args.next().is_none()).then_some(input);
    }
    let (input, Some("toString" | "trim" | "trimStart" | "trimEnd")) = review.access(callee)?
    else {
        return None;
    };
    args.next().is_none().then_some(input)
}

fn segments<'tree, 'source>(
    value: Node<'tree>,
    review: &Review<'tree, 'source>,
    initialize: &impl Fn(Node<'tree>) -> Option<Node<'tree>>,
    parts: &mut Vec<Part<'tree, 'source>>,
    fuel: &mut u8,
) -> Option<()> {
    *fuel = fuel.checked_sub(1)?;
    let value = unparenthesized(value);
    if let Some(literal) = string_literal(value, review.source) {
        parts.push(Part::Text(literal));
    } else if let Some(previous) = initialize(value) {
        segments(previous, review, initialize, parts, fuel)?;
    } else if let Some(cast) = value
        .child_by_field_name("function")
        .filter(|callee| {
            value.kind() == "call_expression" && text(*callee, review.source) == "String"
        })
        .filter(|callee| review.calls.unshadowed(*callee))
        .and_then(|_| string_input(review, value, initialize))
    {
        segments(cast, review, initialize, parts, fuel)?;
    } else {
        match value.kind() {
            "string" if value.named_child_count() == 0 => {}
            "string_fragment" => parts.push(Part::Text(text(value, review.source))),
            "binary_expression" if value.child_by_field_name("operator")?.kind() == "+" => {
                segments(
                    value.child_by_field_name("left")?,
                    review,
                    initialize,
                    parts,
                    fuel,
                )?;
                segments(
                    value.child_by_field_name("right")?,
                    review,
                    initialize,
                    parts,
                    fuel,
                )?;
            }
            "template_string" | "template_substitution" => {
                for part in meaningful_children(value) {
                    segments(part, review, initialize, parts, fuel)?;
                }
            }
            _ => parts.push(Part::Value(value)),
        }
    }
    Some(())
}

fn origin_operand<'tree>(
    pieces: Vec<Part<'tree, '_>>,
    origin: impl Fn(Node<'tree>) -> Option<Node<'tree>>,
) -> Option<Node<'tree>> {
    let mut prefix = String::new();
    let mut pieces = pieces.into_iter();
    let first = loop {
        match pieces.next()? {
            Part::Text(text) => prefix.push_str(text),
            Part::Value(value) => break value,
        }
    };
    let prefix = prefix.trim_start_matches(|ch: char| ch.is_ascii_whitespace());
    let Some(authority) = authority_start(prefix) else {
        return (!fixed_relative_prefix(prefix))
            .then(|| origin(first))
            .flatten();
    };
    // A slash only settles authority once some hostname material precedes it.
    let authority = authority.trim_start_matches(['/', '\\']);
    if let Some(end) = authority.find(['/', '\\', '?', '#']) {
        return (!fixed_authority(&authority[..end]))
            .then(|| origin(first))
            .flatten();
    }
    if let Some(source) = origin(first) {
        return Some(source);
    }
    for part in pieces {
        match part {
            Part::Value(value) => {
                if let Some(source) = origin(value) {
                    return Some(source);
                }
            }
            Part::Text(text) => {
                if text.contains(['/', '\\', '?', '#']) {
                    break;
                }
            }
        }
    }
    None
}

pub(super) fn trusted_literal(value: &str) -> bool {
    if value == "back"
        || value.chars().any(|ch| ch.is_control() || ch == '\\')
        || value.trim() != value
    {
        return false;
    }
    if let Some(authority) = authority_start(value) {
        return fixed_authority(authority.split(['/', '?', '#']).next().unwrap_or_default());
    }
    value.split(['/', '?', '#']).next().is_some_and(|first| {
        first
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-._~".contains(&byte))
    })
}

fn authority_start(value: &str) -> Option<&str> {
    if value.starts_with("//") {
        return value.get(2..);
    }
    ["https://", "http://"].into_iter().find_map(|scheme| {
        value
            .get(..scheme.len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(scheme))
            .then(|| &value[scheme.len()..])
    })
}

fn fixed_relative_prefix(prefix: &str) -> bool {
    if prefix.starts_with(['?', '#']) {
        return true;
    }
    let path_start = prefix.strip_prefix('/').unwrap_or(prefix);
    let initial_component = path_start.split(['/', '?', '#']).next().unwrap_or_default();
    !initial_component.is_empty()
        && initial_component
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-._~".contains(&byte))
        && (prefix.starts_with('/') || initial_component.len() < path_start.len())
}

fn fixed_authority(value: &str) -> bool {
    let value = value.rsplit_once('@').map_or(value, |(_, host)| host);
    if let Some(ip) = value.strip_prefix('[') {
        let Some((address, suffix)) = ip.split_once(']') else {
            return false;
        };
        return address.parse::<Ipv6Addr>().is_ok()
            && (suffix.is_empty() || suffix.strip_prefix(':').is_some_and(fixed_port));
    }
    let host = if let Some((host, port)) = value.split_once(':') {
        if !fixed_port(port) {
            return false;
        }
        host
    } else {
        value
    };
    host.bytes().any(|byte| byte.is_ascii_alphanumeric())
        && host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b".-".contains(&byte))
}

fn fixed_port(port: &str) -> bool {
    !port.is_empty()
        && port.bytes().all(|byte| byte.is_ascii_digit())
        && port.parse::<u16>().is_ok()
}

pub(in crate::analyzers::framework_checks::request_sinks) fn unparenthesized(
    mut node: Node<'_>,
) -> Node<'_> {
    while matches!(
        node.kind(),
        "parenthesized_expression"
            | "as_expression"
            | "non_null_expression"
            | "satisfies_expression"
            | "type_assertion"
    ) {
        let mut children = meaningful_children(node);
        let inner = if node.kind() == "type_assertion" {
            children.next_back()
        } else {
            children.next()
        };
        let Some(inner) = inner else {
            break;
        };
        node = inner;
    }
    node
}

pub(super) fn has_exact_membership_guard<'tree>(
    review: &Review<'tree, '_>,
    action: Node<'tree>,
    target: Node<'tree>,
    writes: &BindingWrites<'_>,
    trusted: &impl Fn(&str) -> bool,
) -> bool {
    has_exact_membership_guard_with_stability(
        review,
        action,
        target,
        writes,
        &|target| review.calls.stable_initializer(target, writes).is_some(),
        trusted,
    )
}

pub(in crate::analyzers::framework_checks::request_sinks) fn has_exact_membership_guard_with_stability<
    'tree,
>(
    review: &Review<'tree, '_>,
    action: Node<'tree>,
    target: Node<'tree>,
    writes: &BindingWrites<'_>,
    stable_target: &impl Fn(Node<'tree>) -> bool,
    trusted: &impl Fn(&str) -> bool,
) -> bool {
    let check = || {
        let binding = review.calls.unique_binding(target)?;
        stable_target(target).then_some(())?;
        let (condition, reject) = rejection_guard(preceding_statement(action)?)?;
        if !matches!(reject.kind(), "return_statement" | "throw_statement") {
            return None;
        }
        let condition = unparenthesized(condition);
        if condition.kind() != "unary_expression"
            || condition.child_by_field_name("operator")?.kind() != "!"
        {
            return None;
        }
        let test = unparenthesized(condition.child_by_field_name("argument")?);
        if test.kind() != "call_expression" {
            return None;
        }
        let (collection, Some(method @ ("has" | "includes"))) =
            review.access(test.child_by_field_name("function")?)?
        else {
            return None;
        };
        if membership_method_changed(review, test, method) {
            return None;
        }
        let mut args = meaningful_children(test.child_by_field_name("arguments")?);
        if review.calls.unique_binding(args.next()?) != Some(binding) || args.next().is_some() {
            return None;
        }
        let collection = private_collection(review, collection, writes)?;
        let literal = if method == "has" {
            if collection.kind() != "new_expression" {
                return None;
            }
            let constructor = collection.child_by_field_name("constructor")?;
            if text(constructor, review.source) != "Set" || !review.calls.unshadowed(constructor) {
                return None;
            }
            let mut values = meaningful_children(collection.child_by_field_name("arguments")?);
            let literal = values.next()?;
            if values.next().is_some() {
                return None;
            }
            literal
        } else {
            collection
        };
        Some(
            literal.kind() == "array"
                && meaningful_children(literal)
                    .all(|item| string_literal(item, review.source).is_some_and(trusted)),
        )
    };
    check() == Some(true)
}

fn membership_method_changed<'tree>(
    review: &Review<'tree, '_>,
    test: Node<'tree>,
    method: &str,
) -> bool {
    let root = std::iter::successors(Some(test), Node::parent)
        .last()
        .unwrap_or(test);
    let builtin = if method == "has" { "Set" } else { "Array" };
    descendants(root).any(|node| {
        let left = match node.kind() {
            "assignment_expression" | "augmented_assignment_expression" => {
                node.child_by_field_name("left")
            }
            "unary_expression"
                if node
                    .child_by_field_name("operator")
                    .is_some_and(|op| op.kind() == "delete") =>
            {
                node.child_by_field_name("argument")
            }
            _ => None,
        };
        left.and_then(|left| review.access(left))
            .is_some_and(|(receiver, member)| {
                member.is_none_or(|member| method == member)
                    && review
                        .access(receiver)
                        .is_some_and(|(constructor, property)| {
                            property == Some("prototype")
                                && text(constructor, review.source) == builtin
                                && review.calls.unshadowed(constructor)
                        })
            })
    })
}

fn private_collection<'tree>(
    review: &Review<'tree, '_>,
    collection: Node<'tree>,
    writes: &BindingWrites<'_>,
) -> Option<Node<'tree>> {
    let collection = unparenthesized(collection);
    if collection.kind() != "identifier" {
        return Some(collection);
    }
    let binding = review.calls.unique_binding(collection)?;
    let initialize = review.calls.stable_initializer(collection, writes)?;
    let scope = review.calls.binding_scope(collection)?;
    let name = text(binding, review.source);
    (!descendants(scope).any(|node| {
        node != collection
            && node != binding
            && matches!(node.kind(), "identifier" | "shorthand_property_identifier")
            && text(node, review.source) == name
    }))
    .then_some(initialize)
}
