use super::super::web::first_argument;
use super::super::web::node_calls::NodeCalls;
use super::super::{children, descendants, location, text, AgentFinding, Node};
use super::STATE_NOOP_RULE;

pub(super) fn inspect(path: &str, source: &str, root: Node<'_>) -> Vec<AgentFinding> {
    if !source.contains("react") || !source.contains("useState") {
        return Vec::new();
    }
    let calls = NodeCalls::new(root, source);
    let mut findings = Vec::new();
    for declarator in descendants(root).filter(|node| node.kind() == "variable_declarator") {
        let Some(pair) = declarator.child_by_field_name("name") else {
            continue;
        };
        if pair.kind() != "array_pattern" {
            continue;
        }
        let bindings: Vec<_> = children(pair).collect();
        if bindings.len() != 2
            || bindings
                .iter()
                .any(|binding| binding.kind() != "identifier")
        {
            continue;
        }
        let [state_binding, setter_binding] = [bindings[0], bindings[1]];
        if !setter_binding.prev_sibling().is_some_and(|separator| {
            separator.kind() == "," && separator.prev_sibling() == Some(state_binding)
        }) {
            continue;
        }
        let declaration = declarator.parent();
        if !declaration.is_some_and(|node| {
            node.kind() == "lexical_declaration"
                && node.child(0).is_some_and(|kind| kind.kind() == "const")
        }) {
            continue;
        }
        let state_name = text(bindings[0], source);
        let setter_name = text(bindings[1], source);
        let Some(initializer) = declarator.child_by_field_name("value") else {
            continue;
        };
        if initializer.kind() != "call_expression"
            || calls.resolve(initializer, &["react"]) != Some(("react", "useState"))
            || !primitive_state_initializer(first_argument(initializer).unwrap_or(initializer))
        {
            continue;
        }
        let Some(owner) = nearest_function(declarator) else {
            continue;
        };
        let Some(setter_calls) =
            setter_call_sites(owner, setter_binding, setter_name, source, &calls)
        else {
            continue;
        };
        if setter_calls
            .iter()
            .any(|call| !keeps_primitive_state(*call, state_binding, &calls))
        {
            continue;
        }

        for call in setter_calls.iter().copied() {
            let Some((callback, callback_owner)) = event_callback(call, source) else {
                continue;
            };
            if callback_owner != owner
                || call.start_byte() <= declarator.end_byte()
                || setter_calls.iter().any(|other| {
                    other.start_byte() >= callback.start_byte()
                        && other.start_byte() < call.start_byte()
                })
            {
                continue;
            }
            let Some(argument) = only_argument(call) else {
                continue;
            };
            if argument.kind() != "identifier"
                || text(argument, source) != state_name
                || calls.unique_binding(argument) != Some(state_binding)
            {
                continue;
            }
            findings.push(STATE_NOOP_RULE.finding(
                location(path, call, source),
                vec![location(path, declarator, source)],
            ));
        }
    }
    findings
}

fn primitive_state_initializer(value: Node<'_>) -> bool {
    matches!(
        value.kind(),
        "number" | "string" | "template_string" | "true" | "false" | "null"
    )
}

fn nearest_function(mut node: Node<'_>) -> Option<Node<'_>> {
    while let Some(parent) = node.parent() {
        if matches!(
            parent.kind(),
            "function_declaration" | "function_expression" | "arrow_function" | "method_definition"
        ) {
            return Some(parent);
        }
        node = parent;
    }
    None
}

fn event_callback<'t>(call: Node<'t>, source: &str) -> Option<(Node<'t>, Node<'t>)> {
    let mut node = call;
    while let Some(parent) = node.parent() {
        if parent.kind() == "arrow_function" {
            if parent
                .children(&mut parent.walk())
                .any(|token| token.kind() == "async")
            {
                return None;
            }
            let mut attribute = parent.parent()?;
            while attribute.kind() != "jsx_attribute" {
                if !matches!(
                    attribute.kind(),
                    "parenthesized_expression" | "jsx_expression"
                ) {
                    return None;
                }
                attribute = attribute.parent()?;
            }
            let name = children(attribute).next()?;
            let spelling = text(name, source);
            if !spelling
                .strip_prefix("on")
                .and_then(|rest| rest.chars().next())
                .is_some_and(|letter| letter.is_ascii_uppercase())
            {
                return None;
            }
            let value = children(attribute).nth(1)?;
            if value.kind() != "jsx_expression"
                || !children(value).any(|child| unwrapped_arrow(child) == Some(parent))
            {
                return None;
            }
            return Some((parent, nearest_function(attribute)?));
        }
        if matches!(
            parent.kind(),
            "call_expression"
                | "await_expression"
                | "function_declaration"
                | "function_expression"
                | "generator_function"
                | "generator_function_declaration"
                | "method_definition"
        ) {
            return None;
        }
        node = parent;
    }
    None
}

fn unwrapped_arrow(mut node: Node<'_>) -> Option<Node<'_>> {
    while node.kind() == "parenthesized_expression" {
        node = children(node).next()?;
    }
    (node.kind() == "arrow_function").then_some(node)
}

fn setter_call_sites<'tree>(
    owner: Node<'tree>,
    binding: Node<'tree>,
    setter: &str,
    source: &str,
    calls: &NodeCalls<'tree, '_>,
) -> Option<Vec<Node<'tree>>> {
    let mut sites = Vec::new();
    for reference in descendants(owner).filter(|reference| {
        matches!(
            reference.kind(),
            "identifier" | "shorthand_property_identifier"
        ) && text(*reference, source) == setter
            && *reference != binding
            && calls.unique_binding(*reference) == Some(binding)
    }) {
        let parent = reference.parent()?;
        if parent.kind() != "call_expression"
            || parent.child_by_field_name("function") != Some(reference)
        {
            return None;
        }
        sites.push(parent);
    }
    Some(sites)
}

fn only_argument(call: Node<'_>) -> Option<Node<'_>> {
    let mut arguments = children(call.child_by_field_name("arguments")?)
        .filter(|argument| argument.kind() != "comment");
    let argument = arguments.next()?;
    arguments.next().is_none().then_some(argument)
}

fn keeps_primitive_state<'tree>(
    call: Node<'tree>,
    state: Node<'tree>,
    calls: &NodeCalls<'tree, '_>,
) -> bool {
    only_argument(call).is_some_and(|argument| {
        primitive_state_initializer(argument)
            || (argument.kind() == "identifier" && calls.unique_binding(argument) == Some(state))
            || (argument.kind() == "unary_expression"
                && argument
                    .child_by_field_name("operator")
                    .is_some_and(|operator| operator.kind() == "!"))
    })
}
