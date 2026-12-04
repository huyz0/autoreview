use std::borrow::Cow;

use tree_sitter::Node;

use super::super::{bindings, children, jdk, modifiers, Hierarchy, Java};

pub(super) fn value<'tree>(
    java: &Java<'tree>,
    types: &Hierarchy,
    expression: Node<'tree>,
) -> Option<Cow<'tree, str>> {
    let mut remaining = super::MAX_CONSTANT_NODES;
    constant_string(java, types, expression, &mut remaining)
}

fn constant_string<'tree>(
    java: &Java<'tree>,
    types: &Hierarchy,
    node: Node<'tree>,
    remaining: &mut u8,
) -> Option<Cow<'tree, str>> {
    *remaining = remaining.checked_sub(1)?;
    match node.kind() {
        "string_literal" => jdk::literal(java, node).map(Cow::Borrowed),
        "parenthesized_expression" => constant_string(
            java,
            types,
            children(node).find(|child| !child.is_extra())?,
            remaining,
        ),
        "binary_expression" if java.field(node, "operator") == Some("+") => {
            let mut combined =
                constant_string(java, types, node.child_by_field_name("left")?, remaining)?
                    .into_owned();
            combined.push_str(&constant_string(
                java,
                types,
                node.child_by_field_name("right")?,
                remaining,
            )?);
            Some(Cow::Owned(combined))
        }
        "identifier" => {
            let (binding, ty) = bindings::visible_value(java, node, java.text(node))?;
            let declaration = binding.parent()?;
            if binding.kind() != "variable_declarator"
                || !matches!(
                    declaration.kind(),
                    "field_declaration" | "local_variable_declaration"
                )
                || !modifiers(declaration).any(|modifier| modifier.kind() == "final")
                || (declaration.kind() == "field_declaration"
                    && !modifiers(declaration).any(|modifier| modifier.kind() == "static"))
                || !jdk::type_name_is(java, types, ty, "java.lang.String")
                || std::iter::successors(node.parent(), Node::parent).any(|scope| {
                    matches!(
                        scope.kind(),
                        "switch_expression" | "switch_statement" | "record_pattern"
                    )
                })
            {
                return None;
            }
            let initializer = binding.child_by_field_name("value")?;
            if declaration.kind() == "local_variable_declaration"
                && initializer.end_byte() >= node.start_byte()
            {
                return None;
            }
            constant_string(java, types, initializer, remaining)
        }
        _ => None,
    }
}
