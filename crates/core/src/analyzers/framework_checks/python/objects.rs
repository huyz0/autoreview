use std::collections::HashSet;

use autoreview_dataflow::lower::python::StatementEffect;
use tree_sitter::Node;

use super::{children, descendants, text, unparenthesized, PythonBindings};

pub(super) fn local_constructor<'tree>(
    file: &PythonBindings<'_, 'tree>,
    value: Node<'tree>,
) -> Option<Node<'tree>> {
    let mut value = unparenthesized(value);
    while value.kind() == "identifier" {
        let (earlier, _) = file
            .bindings
            .module_value_with_member_writes(value, |_| true)
            .or_else(|| file.bindings.preceding_assignment(value, value.end_byte()))?;
        value = unparenthesized(earlier);
    }
    (value.kind() == "call").then_some(value)
}

pub(super) fn field_writes<'tree>(
    file: &PythonBindings<'_, 'tree>,
    constructor: Node<'tree>,
    value: Node<'tree>,
    consumer: Node<'tree>,
    mut update: impl FnMut(Node<'tree>, Node<'tree>) -> Option<Node<'tree>>,
) -> Option<Vec<StatementEffect<'tree>>> {
    let initialization = std::iter::successors(constructor.parent(), Node::parent)
        .find(|node| node.kind() != "parenthesized_expression")?;
    let (left, right) = assignment(initialization)?;
    let start = initialization.parent()?;
    if left.kind() != "identifier"
        || right != constructor
        || start.kind() != "expression_statement"
        || start.parent() != consumer.parent()
    {
        return None;
    }
    let mut aliases = HashSet::from([text(left, file.source)]);
    let mut effects = Vec::new();
    for statement in std::iter::successors(start.next_named_sibling(), Node::next_named_sibling) {
        if statement == consumer {
            let value = unparenthesized(value);
            let single_alias = reference(file, value, &aliases)
                && !descendants(consumer)
                    .any(|node| node != value && reference(file, node, &aliases));
            return single_alias.then_some(effects);
        }
        if !descendants(statement).any(|node| reference(file, node, &aliases)) {
            continue;
        }
        let (left, right) = (statement.kind() == "expression_statement")
            .then(|| children(statement).find(|node| !node.is_extra()))
            .flatten()
            .and_then(assignment)?;
        if left.kind() == "identifier" && reference(file, right, &aliases) {
            aliases.insert(text(left, file.source));
            continue;
        }
        if descendants(right).any(|node| reference(file, node, &aliases)) {
            return None;
        }
        if left.kind() == "identifier" && aliases.remove(text(left, file.source)) {
            continue;
        }
        if !reference(file, update(left, right)?, &aliases) {
            return None;
        }
        effects.push(StatementEffect {
            statement,
            operand: right,
            sink: None,
        });
    }
    None
}

fn assignment(node: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    (node.kind() == "assignment").then_some(())?;
    Some((
        unparenthesized(node.child_by_field_name("left")?),
        unparenthesized(node.child_by_field_name("right")?),
    ))
}

fn reference(file: &PythonBindings<'_, '_>, node: Node<'_>, aliases: &HashSet<&str>) -> bool {
    node.kind() == "identifier"
        && aliases.contains(text(node, file.source))
        && !node.parent().is_some_and(|parent| {
            (parent.kind() == "attribute" && parent.child_by_field_name("attribute") == Some(node))
                || (parent.kind() == "keyword_argument"
                    && parent.child_by_field_name("name") == Some(node))
        })
}
