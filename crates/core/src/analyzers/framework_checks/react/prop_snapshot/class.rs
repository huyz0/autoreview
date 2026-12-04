use super::{jsx_child_expression, parts, sole_part, REACT, RULE};
use crate::analyzers::framework_checks::web::node_calls::{
    unparenthesized, BindingWrites, NodeCalls,
};
use crate::analyzers::framework_checks::{
    children, descendants, location, text, AgentFinding, Node,
};

pub(super) fn inspect<'t>(
    path: &str,
    source: &str,
    class: Node<'t>,
    calls: &NodeCalls<'t, '_>,
    writes: &BindingWrites<'_>,
) -> Option<AgentFinding> {
    if children(class).any(|node| node.kind() == "decorator") {
        return None;
    }
    let base = super::super::class_base(class)?;
    if !matches!(
        calls.stable_api_reference(base, REACT, writes),
        Some(("react", "Component" | "PureComponent"))
    ) {
        return None;
    }

    // Restrict the proof to a class with an initializer and a render method.
    // Extra methods or fields could update state, install accessors, or introduce effects.
    let [first, second] = parts(class.child_by_field_name("body")?)
        .collect::<Vec<_>>()
        .try_into()
        .ok()?;
    let (initializer, render) = if instance_method(first, "render", source) {
        (second, first)
    } else if instance_method(second, "render", source) {
        (first, second)
    } else {
        return None;
    };
    if parts(render.child_by_field_name("parameters")?)
        .next()
        .is_some()
    {
        return None;
    }
    let (site, initial_state, parameter) = if instance_method(initializer, "constructor", source) {
        constructor_state(initializer, calls)?
    } else {
        if !matches!(
            initializer.kind(),
            "field_definition" | "public_field_definition"
        ) || has_member_modifier(initializer)
        {
            return None;
        }
        let name = initializer
            .child_by_field_name("property")
            .or_else(|| initializer.child_by_field_name("name"))?;
        if name.kind() != "property_identifier" || text(name, source) != "state" {
            return None;
        }
        (initializer, initializer.child_by_field_name("value")?, None)
    };
    let snapshots = snapshot_fields(initial_state, parameter, calls, source)?;
    let returned = sole_part(render.child_by_field_name("body")?)?;
    if returned.kind() != "return_statement" {
        return None;
    }
    let jsx = unparenthesized(sole_part(returned)?)?;
    if jsx.kind() != "jsx_element" {
        return None;
    }

    let mut evidence = None;
    for receiver in descendants(jsx).filter(|node| node.kind() == "this") {
        let object = receiver.parent()?;
        let field = object.parent()?;
        let expression = field.parent()?;
        let (owner, key) = direct_member(field, calls)?;
        let (instance, container) = direct_member(owner, calls)?;
        if instance != receiver
            || !matches!(container, "props" | "state")
            || expression.kind() != "jsx_expression"
            || sole_part(expression) != Some(field)
            || !jsx_child_expression(expression, jsx, source)
        {
            return None;
        }
        if container == "state" && evidence.is_none() {
            evidence = snapshots
                .iter()
                .find(|(candidate, _)| *candidate == key)
                .map(|(_, prop)| (*prop, field));
        }
    }
    let (prop, use_site) = evidence?;
    Some(RULE.finding(
        location(path, site, source),
        vec![
            location(path, prop, source),
            location(path, use_site, source),
        ],
    ))
}

fn constructor_state<'t>(
    method: Node<'t>,
    calls: &NodeCalls<'t, '_>,
) -> Option<(Node<'t>, Node<'t>, Option<Node<'t>>)> {
    let parameter = sole_part(method.child_by_field_name("parameters")?)?;
    let parameter = match parameter.kind() {
        "required_parameter" if parameter.child_by_field_name("value").is_none() => {
            parameter.child_by_field_name("pattern")?
        }
        "identifier" => parameter,
        _ => return None,
    };
    if parameter.kind() != "identifier" {
        return None;
    }
    let mut body = parts(method.child_by_field_name("body")?);
    let statement = body.next()?;
    if statement.kind() != "expression_statement" {
        return None;
    }
    let base = sole_part(statement)?;
    if base.kind() != "call_expression" || base.child_by_field_name("function")?.kind() != "super" {
        return None;
    }
    let forwarded = sole_part(base.child_by_field_name("arguments")?)?;
    if forwarded.kind() != "identifier" || calls.unique_binding(forwarded) != Some(parameter) {
        return None;
    }
    let statement = body.next()?;
    if statement.kind() != "expression_statement" || body.next().is_some() {
        return None;
    }
    let assignment = sole_part(statement)?;
    if assignment.kind() != "assignment_expression" {
        return None;
    }
    let (target, name) = direct_member(assignment.child_by_field_name("left")?, calls)?;
    if target.kind() != "this" || name != "state" {
        return None;
    }
    Some((
        assignment,
        assignment.child_by_field_name("right")?,
        Some(parameter),
    ))
}

fn snapshot_fields<'t, 's>(
    object: Node<'t>,
    parameter: Option<Node<'t>>,
    calls: &NodeCalls<'t, 's>,
    source: &'s str,
) -> Option<Vec<(&'s str, Node<'t>)>> {
    let object = unparenthesized(object)?;
    if object.kind() != "object" {
        return None;
    }
    let mut names = std::collections::HashSet::new();
    let mut snapshots = Vec::new();
    for pair in parts(object) {
        if pair.kind() != "pair" {
            return None;
        }
        let key = pair.child_by_field_name("key")?;
        if key.kind() != "property_identifier" {
            return None;
        }
        let name = text(key, source);
        if name == "__proto__" || !names.insert(name) {
            return None;
        }
        let value = unparenthesized(pair.child_by_field_name("value")?)?;
        if matches!(
            value.kind(),
            "string" | "number" | "true" | "false" | "null"
        ) {
            continue;
        }
        let (receiver, prop) = direct_member(value, calls)?;
        let from_parameter = parameter.is_some_and(|id| calls.unique_binding(receiver) == Some(id));
        let from_props = direct_member(receiver, calls)
            .is_some_and(|(owner, field)| owner.kind() == "this" && field == "props");
        if !from_parameter && !from_props {
            return None;
        }
        if ![name, prop]
            .iter()
            .any(|value| value.starts_with("initial") || value.starts_with("default"))
        {
            snapshots.push((name, value));
        }
    }
    Some(snapshots)
}

fn direct_member<'t, 's>(node: Node<'t>, calls: &NodeCalls<'t, 's>) -> Option<(Node<'t>, &'s str)> {
    if children(node).any(|part| part.kind() == "optional_chain")
        || node.child_by_field_name("property")?.kind() != "property_identifier"
    {
        return None;
    }
    calls.member(node)
}

fn instance_method(node: Node<'_>, expected: &str, source: &str) -> bool {
    node.kind() == "method_definition"
        && node.child_by_field_name("name").is_some_and(|name| {
            name.kind() == "property_identifier" && text(name, source) == expected
        })
        && !has_member_modifier(node)
}

fn has_member_modifier(node: Node<'_>) -> bool {
    node.children(&mut node.walk()).any(|part| {
        matches!(
            part.kind(),
            "static" | "get" | "set" | "async" | "*" | "decorator" | "declare" | "override"
        )
    })
}
