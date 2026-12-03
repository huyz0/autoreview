use tree_sitter::Node;

use super::{bindings, children, class_members, descendants, Hierarchy, Java};

pub(super) fn literal<'source>(java: &Java<'source>, node: Node<'_>) -> Option<&'source str> {
    if node.kind() != "string_literal" {
        return None;
    }
    let raw = java.text(node);
    let value = raw.strip_prefix('"')?.strip_suffix('"')?;
    (!value.contains(['"', '\\', '\r', '\n'])).then_some(value)
}

pub(super) const OBSOLETE_TLS_PROTOCOLS: &[&str] = &["SSLv3", "TLSv1", "TLSv1.1"];

pub(super) fn obsolete_tls_protocol(value: &str) -> bool {
    OBSOLETE_TLS_PROTOCOLS
        .iter()
        .any(|protocol| value.eq_ignore_ascii_case(protocol))
}

pub(super) fn binding_import<'tree>(
    java: &Java<'tree>,
    reference: Node<'tree>,
    qualified: &str,
) -> Option<Node<'tree>> {
    let (package, short) = qualified.rsplit_once('.')?;
    if java.text(reference) != short {
        return None;
    }
    let explicit = java.imports.contains_key(short);
    children(java.root).find(|node| {
        if node.kind() != "import_declaration" {
            return false;
        }
        let imported = java.import_name(*node);
        if explicit {
            imported == qualified
        } else {
            imported.strip_suffix(".*") == Some(package)
        }
    })
}

pub(super) fn type_name_is<'t>(
    java: &Java<'t>,
    types: &Hierarchy,
    node: Node<'t>,
    qualified: &str,
) -> bool {
    let node = if node.kind() == "generic_type" {
        let Some(raw) = children(node).find(|part| !part.is_extra()) else {
            return false;
        };
        raw
    } else {
        node
    };
    let Some((package, short)) = qualified.rsplit_once('.') else {
        return false;
    };
    let raw = java.text(node);
    let qualifier = if raw == short {
        short
    } else if raw == qualified {
        package.split('.').next().unwrap_or(package)
    } else {
        return false;
    };
    if children(java.root).any(|import| static_import_can_bind(java, import, qualifier)) {
        return false;
    }
    let mut owners = std::iter::successors(node.parent(), Node::parent);
    if owners.any(|scope| {
        let declares_qualifier = |declaration: Node<'_>| {
            matches!(
                declaration.kind(),
                "class_declaration"
                    | "interface_declaration"
                    | "enum_declaration"
                    | "record_declaration"
                    | "annotation_type_declaration"
            ) && java.field(declaration, "name") == Some(qualifier)
        };
        let local_type = scope.kind() == "block"
            && children(scope).any(|declaration| {
                declaration.start_byte() < node.start_byte() && declares_qualifier(declaration)
            });
        let anonymous_member = scope.kind() == "class_body"
            && scope
                .parent()
                .is_some_and(|owner| owner.kind() == "object_creation_expression")
            && children(scope).any(declares_qualifier);
        let generic = scope
            .child_by_field_name("type_parameters")
            .is_some_and(|parameters| {
                children(parameters).any(|parameter| {
                    children(parameter)
                        .next()
                        .is_some_and(|name| java.text(name) == qualifier)
                })
            });
        local_type
            || anonymous_member
            || generic
            || types.owner(java, scope).is_some_and(|owner| {
                types
                    .source_name(owner, qualifier)
                    .is_some_and(|known| known != qualified)
                    || types.ancestor_can_shadow(owner, qualifier)
            })
    }) {
        return false;
    }
    if raw == qualified {
        return !java.imports.contains_key(qualifier);
    }
    java.imports.get(short).map_or_else(
        || {
            (java.wildcards.contains(&package)
                && java.wildcards.iter().all(|name| *name == package))
                || (package == "java.lang"
                    && java.wildcards.iter().all(|name| name.starts_with("java.")))
        },
        |name| *name == qualified,
    )
}

pub(super) fn standard_receiver<'tree>(
    java: &Java<'tree>,
    types: &Hierarchy,
    receiver: Node<'tree>,
    qualified: &str,
) -> bool {
    standard_receiver_with_imports(java, types, receiver, qualified, false)
}

/// The caller may accept extra wildcard imports when a competing type would
/// make a use of the known JDK class ambiguous and therefore fail compilation.
pub(super) fn standard_receiver_with_imports<'tree>(
    java: &Java<'tree>,
    types: &Hierarchy,
    receiver: Node<'tree>,
    qualified: &str,
    allow_competing_wildcards: bool,
) -> bool {
    let (package, short) = qualified.rsplit_once('.').expect("fully qualified type");
    let name = java.text(receiver);
    let qualifier = if name == qualified {
        package.split('.').next().expect("nonempty package")
    } else if name == short {
        short
    } else {
        return false;
    };
    if bindings::visible_declaration(java, receiver, qualifier).is_some()
        || contextual_shadow(java, receiver, qualifier)
    {
        return false;
    }
    if descendants(java.root).any(|declaration| {
        matches!(
            declaration.kind(),
            "class_declaration"
                | "interface_declaration"
                | "enum_declaration"
                | "record_declaration"
                | "annotation_type_declaration"
                | "catch_formal_parameter"
                | "enhanced_for_statement"
                | "type_parameter"
        ) && java.field(declaration, "name") == Some(qualifier)
            || declaration.kind() == "lambda_expression"
                && declaration
                    .child_by_field_name("parameters")
                    .is_some_and(|parameters| {
                        std::iter::once(parameters)
                            .chain(descendants(parameters))
                            .any(|parameter| {
                                parameter.kind() == "identifier"
                                    && java.text(parameter) == qualifier
                            })
                    })
    }) {
        return false;
    }
    if children(java.root).any(|child| static_import_can_bind(java, child, qualifier)) {
        return false;
    }
    let mut owners = std::iter::successors(receiver.parent(), |node| node.parent())
        .filter_map(|node| types.owner(java, node).map(|owner| (node, owner)))
        .peekable();
    let Some((_, nearest)) = owners.peek().copied() else {
        return false;
    };
    if owners.any(|(node, owner)| {
        types.ancestor_can_shadow(owner, qualifier)
            || class_members(node)
                .filter(|field| {
                    matches!(field.kind(), "field_declaration" | "constant_declaration")
                })
                .flat_map(children)
                .any(|field| {
                    field.kind() == "variable_declarator"
                        && java.field(field, "name") == Some(qualifier)
                })
    }) {
        return false;
    }
    if name == qualified {
        return types.canonical(nearest, qualifier).is_none();
    }
    let canonical = types.canonical(nearest, short);
    let expected_wildcards = allow_competing_wildcards
        || java.wildcards.iter().all(|registered| *registered == package);
    match canonical.as_deref() {
        Some(resolved) => {
            resolved == qualified
                && (java.imports.get(short) == Some(&qualified) || expected_wildcards)
        }
        None => expected_wildcards && java.wildcards.contains(&package),
    }
}

fn contextual_shadow(java: &Java<'_>, receiver: Node<'_>, name: &str) -> bool {
    let declares_name = |node| java.field(node, "name") == Some(name);
    std::iter::successors(receiver.parent(), Node::parent).any(|scope| match scope.kind() {
        "class_body" => children(scope)
            .filter(|node| matches!(node.kind(), "field_declaration" | "constant_declaration"))
            .flat_map(children)
            .any(|node| node.kind() == "variable_declarator" && declares_name(node)),
        "record_declaration" => scope
            .child_by_field_name("parameters")
            .is_some_and(|parameters| children(parameters).any(declares_name)),
        "try_with_resources_statement" => children(scope)
            .filter(|node| node.kind() == "resource_specification")
            .flat_map(children)
            .any(|node| node.kind() == "resource" && declares_name(node)),
        // Pattern binding can depend on a guard or an earlier early exit.
        "block" | "switch_rule" | "switch_block_statement_group" => {
            descendants(scope).any(|node| {
                node.start_byte() < receiver.start_byte()
                    && match node.kind() {
                        "instanceof_expression" => declares_name(node),
                        "type_pattern" | "record_pattern_component" => children(node)
                            .any(|part| part.kind() == "identifier" && java.text(part) == name),
                        _ => false,
                    }
            })
        }
        _ => false,
    })
}

pub(super) fn static_import_can_bind(java: &Java<'_>, node: Node<'_>, name: &str) -> bool {
    if node.kind() != "import_declaration" {
        return false;
    }
    let mut cursor = node.walk();
    if !node
        .children(&mut cursor)
        .any(|child| child.kind() == "static")
    {
        return false;
    }
    children(node).any(|item| {
        item.kind() == "asterisk"
            || (item.kind() == "scoped_identifier" && java.field(item, "name") == Some(name))
    })
}
