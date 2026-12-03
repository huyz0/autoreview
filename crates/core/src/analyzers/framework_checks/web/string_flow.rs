use tree_sitter::Node;

use super::node_calls::NodeCalls;
use crate::analyzers::framework_checks::children;

pub(in crate::analyzers::framework_checks) fn origin<'t>(
    calls: &NodeCalls<'t, '_>,
    expression: Node<'t>,
    fuel: usize,
    direct: &impl Fn(Node<'t>, usize) -> Option<Node<'t>>,
) -> Option<Node<'t>> {
    origin_with_initializer(
        expression,
        fuel,
        &|value| calls.const_initializer(value),
        direct,
    )
}

pub(in crate::analyzers::framework_checks) fn origin_with_initializer<'t>(
    expression: Node<'t>,
    fuel: usize,
    initializer: &impl Fn(Node<'t>) -> Option<Node<'t>>,
    direct: &impl Fn(Node<'t>, usize) -> Option<Node<'t>>,
) -> Option<Node<'t>> {
    let remaining = fuel.checked_sub(1)?;
    let trace = |part| origin_with_initializer(part, remaining, initializer, direct);
    match expression.kind() {
        "identifier" | "shorthand_property_identifier" => {
            direct(expression, remaining).or_else(|| initializer(expression).and_then(trace))
        }
        "parenthesized_expression" | "template_substitution" => {
            trace(meaningful_children(expression).next()?)
        }
        "template_string" => meaningful_children(expression)
            .filter(|part| part.kind() == "template_substitution")
            .find_map(trace),
        "binary_expression" if expression.child_by_field_name("operator")?.kind() == "+" => {
            ["left", "right"]
                .iter()
                .filter_map(|field| expression.child_by_field_name(*field))
                .find_map(trace)
        }
        _ => direct(expression, remaining),
    }
}

pub(in crate::analyzers::framework_checks) fn meaningful_children(
    node: Node<'_>,
) -> impl DoubleEndedIterator<Item = Node<'_>> {
    children(node).filter(|part| part.kind() != "comment")
}
