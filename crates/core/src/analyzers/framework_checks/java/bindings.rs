use tree_sitter::Node;

use super::{children, class_members, containing, descendants, Java};

pub(super) fn is_single_local(binding: Node<'_>, declaration: Node<'_>) -> bool {
    binding.parent() == Some(declaration)
        && declaration.kind() == "local_variable_declaration"
        && children(declaration)
            .filter(|node| node.kind() == "variable_declarator")
            .count()
            == 1
}

pub(super) fn visible_declaration<'t>(
    java: &Java<'t>,
    receiver: Node<'t>,
    name: &str,
) -> Option<(Node<'t>, Node<'t>)> {
    let callable = std::iter::successors(receiver.parent(), |node| node.parent()).find(|node| {
        matches!(
            node.kind(),
            "method_declaration"
                | "constructor_declaration"
                | "compact_constructor_declaration"
                | "static_initializer"
        ) || (node.kind() == "block"
            && node
                .parent()
                .is_some_and(|parent| parent.kind() == "class_body"))
    });
    let locals = callable
        .into_iter()
        .flat_map(descendants)
        .filter(|node| {
            matches!(
                node.kind(),
                "local_variable_declaration" | "formal_parameter"
            )
        })
        .filter_map(|declaration| local_binding(java, receiver, declaration, name))
        .max_by_key(|(binding, _)| binding.start_byte());
    locals.or_else(|| declared_field(java, receiver, name))
}

fn local_binding<'t>(
    java: &Java<'t>,
    receiver: Node<'t>,
    declaration: Node<'t>,
    name: &str,
) -> Option<(Node<'t>, Node<'t>)> {
    if declaration.start_byte() > receiver.start_byte() {
        return None;
    }
    let scope = std::iter::successors(declaration.parent(), |node| node.parent()).find(|node| {
        matches!(
            node.kind(),
            "block"
                | "method_declaration"
                | "constructor_declaration"
                | "lambda_expression"
                | "for_statement"
                | "catch_clause"
        )
    })?;
    if !(scope.start_byte() <= receiver.start_byte() && receiver.end_byte() <= scope.end_byte()) {
        return None;
    }
    declared_variable(java, declaration, name)
}

pub(super) fn visible_value<'t>(
    java: &Java<'t>,
    reference: Node<'t>,
    name: &str,
) -> Option<(Node<'t>, Node<'t>)> {
    for owner in std::iter::successors(reference.parent(), Node::parent) {
        if owner.kind() == "try_with_resources_statement"
            && owner
                .child_by_field_name("body")
                .is_some_and(|body| body.byte_range().contains(&reference.start_byte()))
        {
            if let Some(resource) = children(owner)
                .find(|node| node.kind() == "resource_specification")
                .into_iter()
                .flat_map(children)
                .find(|node| node.kind() == "resource" && java.field(*node, "name") == Some(name))
            {
                return Some((resource, resource.child_by_field_name("type")?));
            }
        }
        if owner.kind() == "enhanced_for_statement"
            && java.field(owner, "name") == Some(name)
            && owner
                .child_by_field_name("body")
                .is_some_and(|body| body.byte_range().contains(&reference.start_byte()))
        {
            return Some((
                owner.child_by_field_name("name")?,
                owner.child_by_field_name("type")?,
            ));
        }
        if owner.kind() == "catch_clause"
            && children(owner).any(|node| {
                node.kind() == "catch_formal_parameter" && java.field(node, "name") == Some(name)
            })
        {
            return None;
        }
        if matches!(
            owner.kind(),
            "if_statement" | "while_statement" | "for_statement" | "binary_expression"
        ) && owner
            .child_by_field_name("condition")
            .or_else(|| owner.child_by_field_name("left"))
            .is_some_and(|condition| {
                descendants(condition).any(|node| {
                    (node.kind() == "instanceof_expression"
                        && java.field(node, "name") == Some(name))
                        || (node.kind() == "type_pattern"
                            && children(node)
                                .any(|part| part.kind() == "identifier" && java.text(part) == name))
                })
            })
        {
            return None;
        }
        if owner.kind() == "lambda_expression"
            && owner
                .child_by_field_name("parameters")
                .is_some_and(|params| {
                    let single = params.kind() == "identifier" && java.text(params) == name;
                    single
                        || (params.kind() == "inferred_parameters"
                            && children(params).any(|param| java.text(param) == name))
                })
        {
            return None;
        }
        if owner.kind() == "object_creation_expression"
            && children(owner).any(|node| node.kind() == "class_body")
        {
            return None;
        }
    }
    visible_declaration(java, reference, name)
}

pub(super) fn declared_field<'t>(
    java: &Java<'t>,
    receiver: Node<'t>,
    name: &str,
) -> Option<(Node<'t>, Node<'t>)> {
    let class = containing(receiver, "class_declaration")?;
    class_members(class)
        .filter(|field| field.kind() == "field_declaration")
        .find_map(|field| declared_variable(java, field, name))
}

fn declared_variable<'t>(
    java: &Java<'t>,
    declaration: Node<'t>,
    name: &str,
) -> Option<(Node<'t>, Node<'t>)> {
    let key = if declaration.kind() == "formal_parameter" {
        declaration
            .child_by_field_name("name")
            .filter(|node| java.text(*node) == name)
    } else {
        children(declaration).find(|node| {
            node.kind() == "variable_declarator" && java.field(*node, "name") == Some(name)
        })
    }?;
    Some((key, declaration.child_by_field_name("type")?))
}
