use tree_sitter::Node;

use super::{children, text};

pub(super) fn resolves_class(
    program: Node<'_>,
    class: Node<'_>,
    qualified: &str,
    source: &str,
) -> bool {
    let name = text(class, source);
    if let Some(full) = name.strip_prefix('\\') {
        return full.eq_ignore_ascii_case(qualified);
    }
    let mut imports = children(program)
        .filter(|node| node.kind() == "namespace_use_declaration")
        .flat_map(children)
        .filter(|node| {
            node.kind() == "namespace_use_clause" && node.child_by_field_name("type").is_none()
        })
        .filter_map(|clause| {
            let target = children(clause).find(|node| !node.is_extra())?;
            let full = text(target, source).trim_start_matches('\\');
            let alias = clause
                .child_by_field_name("alias")
                .map(|node| text(node, source))
                .or_else(|| full.rsplit('\\').next())?;
            alias.eq_ignore_ascii_case(name).then_some(full)
        });
    imports
        .next()
        .is_some_and(|target| target.eq_ignore_ascii_case(qualified))
        && imports.next().is_none()
}

pub(super) fn single_child(node: Node<'_>) -> Option<Node<'_>> {
    let mut children = children(node).filter(|node| !node.is_extra());
    let first = children.next()?;
    children.next().is_none().then_some(first)
}

pub(super) fn arguments(node: Node<'_>) -> Option<Vec<Node<'_>>> {
    children(node)
        .filter(|node| !node.is_extra())
        .map(|argument| {
            if argument.kind() != "argument" || argument.child_by_field_name("name").is_some() {
                return None;
            }
            let value = expression(single_child(argument)?)?;
            (value.kind() != "variadic_unpacking").then_some(value)
        })
        .collect()
}

pub(super) fn expression(mut node: Node<'_>) -> Option<Node<'_>> {
    while node.kind() == "parenthesized_expression" {
        node = children(node).find(|child| !child.is_extra())?;
    }
    Some(node)
}
