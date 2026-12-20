use super::{arm_pattern, children, Node};
use std::collections::BTreeSet;

enum Payload<'src> {
    Unit,
    Tuple(usize),
    Struct(Vec<&'src str>),
}

pub(super) fn covers_enum(node: Node<'_>, arms: &[Node<'_>], source: &[u8]) -> bool {
    if node.end_byte() > source.len() {
        return false;
    }
    let Some((owner, _, _)) = arms.first().and_then(|arm| variant_pattern(*arm, source)) else {
        return false;
    };
    if owner.bare && shadowed(node, owner.name, source) {
        return false;
    }
    let Some(variants) = enum_variants(node, owner.name, source) else {
        return false;
    };
    let mut seen = BTreeSet::new();
    arms.len() == variants.len()
        && arms.iter().all(|arm| {
            let Some((path, name, pattern)) = variant_pattern(*arm, source) else {
                return false;
            };
            path == owner
                && seen.insert(name)
                && variants.iter().any(|(variant, payload)| {
                    name == *variant && covers_payload(pattern, payload, source)
                })
        })
}

#[derive(Clone, Copy, PartialEq)]
struct Owner<'src> {
    name: &'src str,
    // `Enum::Variant` rather than `self::Enum::Variant`.
    bare: bool,
}

fn variant_pattern<'tree, 'src>(
    arm: Node<'tree>,
    source: &'src [u8],
) -> Option<(Owner<'src>, &'src str, Node<'tree>)> {
    let pattern = arm.child_by_field_name("pattern")?;
    if pattern.child_by_field_name("condition").is_some()
        || children(arm)
            .any(|node| matches!(node.kind(), "attribute_item" | "inner_attribute_item"))
    {
        return None;
    }
    let variant = arm_pattern(arm, source)?;
    let path = variant.child_by_field_name("type").unwrap_or(variant);
    let (owner, name) = owned_variant_path(path, source)?;
    Some((owner, name, variant))
}

fn owned_variant_path<'src>(
    path: Node<'_>,
    source: &'src [u8],
) -> Option<(Owner<'src>, &'src str)> {
    if !matches!(path.kind(), "scoped_identifier" | "scoped_type_identifier") {
        return None;
    }
    let owner = path.child_by_field_name("path")?;
    let name = path.child_by_field_name("name")?.utf8_text(source).ok()?;
    if owner.kind() == "identifier" {
        let owner = owner.utf8_text(source).ok()?;
        return Some((
            Owner {
                name: owner,
                bare: true,
            },
            name,
        ));
    }
    if owner.kind() != "scoped_identifier" || owner.child_by_field_name("path")?.kind() != "self" {
        return None;
    }
    let owner = owner.child_by_field_name("name")?.utf8_text(source).ok()?;
    Some((
        Owner {
            name: owner,
            bare: false,
        },
        name,
    ))
}

fn variant_path<'src>(path: Node<'_>, source: &'src [u8]) -> Option<(&'src str, &'src str)> {
    owned_variant_path(path, source)
        .filter(|(owner, _)| !owner.bare)
        .map(|(owner, name)| (owner.name, name))
}

/// Whether a block between `node` and its module could give `owner` a
/// meaning other than the module's item: a local item or import naming it,
/// a glob import, or a statement macro that mentions it.
fn shadowed(node: Node<'_>, owner: &str, source: &[u8]) -> bool {
    std::iter::successors(node.parent(), |node| node.parent())
        .take_while(|scope| !matches!(scope.kind(), "source_file" | "mod_item"))
        .filter(|scope| scope.kind() == "block")
        .flat_map(children)
        .any(|item| match item.kind() {
            "use_declaration" => {
                item.utf8_text(source)
                    .map_or(true, |text| text.contains('*'))
                    || mentions(item, owner, source)
            }
            "expression_statement" => children(item).next().is_some_and(|inner| {
                inner.kind() == "macro_invocation" && mentions(inner, owner, source)
            }),
            "let_declaration" | "empty_statement" => false,
            kind if kind.ends_with("_expression") => false,
            _ => mentions(item, owner, source),
        })
}

fn mentions(item: Node<'_>, name: &str, source: &[u8]) -> bool {
    let mut pending = vec![item];
    while let Some(node) = pending.pop() {
        if node.child_count() == 0 {
            if node.utf8_text(source).map_or(true, |text| text == name) {
                return true;
            }
            continue;
        }
        pending.extend(node.children(&mut node.walk()));
    }
    false
}

pub(in crate::lower::rust) fn tuple_constructor_arity(
    path: Node<'_>,
    source: &[u8],
) -> Option<usize> {
    let (owner, name) = variant_path(path, source)?;
    enum_variants(path, owner, source)?
        .into_iter()
        .find_map(|(variant, payload)| {
            if let Payload::Tuple(arity) = payload {
                return (variant == name).then_some(arity);
            }
            None
        })
}

fn enum_variants<'src>(
    node: Node<'_>,
    owner: &str,
    source: &'src [u8],
) -> Option<Vec<(&'src str, Payload<'src>)>> {
    let module = std::iter::successors(node.parent(), |node| node.parent())
        .find(|scope| matches!(scope.kind(), "source_file" | "mod_item"))?;
    if module.end_byte() > source.len() {
        return None;
    }
    let items = module.child_by_field_name("body").unwrap_or(module);
    let mut matching = children(items).filter(|item| {
        item.kind() == "enum_item"
            && item
                .child_by_field_name("name")
                .is_some_and(|name| name.utf8_text(source) == Ok(owner))
    });
    let declaration = matching.next()?;
    if matching.next().is_some()
        || declaration.has_error()
        || has_item_attributes(declaration, source)
    {
        return None;
    }
    children(declaration.child_by_field_name("body")?)
        .map(|variant| variant_decl(variant, source))
        .collect()
}

/// Whether the item carries an attribute that could remove or rewrite it.
/// Derives, documentation, lint levels and `repr` leave the variants as
/// written.
fn has_item_attributes(item: Node<'_>, source: &[u8]) -> bool {
    let mut previous = item.prev_named_sibling();
    while let Some(node) = previous {
        match node.kind() {
            "attribute_item" if !inert_attribute(node, source) => return true,
            "attribute_item" | "line_comment" | "block_comment" => {
                previous = node.prev_named_sibling()
            }
            _ => return false,
        }
    }
    false
}

fn inert_attribute(item: Node<'_>, source: &[u8]) -> bool {
    let Some(attribute) = children(item).find(|node| node.kind() == "attribute") else {
        return false;
    };
    let Some(path) = attribute
        .named_child(0)
        .filter(|path| path.kind() == "identifier")
    else {
        return false;
    };
    matches!(
        path.utf8_text(source),
        Ok("derive" | "doc" | "allow" | "warn" | "deny" | "forbid" | "expect" | "repr")
    )
}

fn variant_decl<'src>(variant: Node<'_>, source: &'src [u8]) -> Option<(&'src str, Payload<'src>)> {
    if variant.kind() != "enum_variant" {
        return None;
    }
    let name = variant
        .child_by_field_name("name")?
        .utf8_text(source)
        .ok()?;
    let payload = match variant.child_by_field_name("body") {
        None => Payload::Unit,
        Some(body) if body.kind() == "field_declaration_list" => Payload::Struct(
            children(body)
                .filter(|field| field.kind() == "field_declaration")
                .map(|field| field.child_by_field_name("name")?.utf8_text(source).ok())
                .collect::<Option<_>>()?,
        ),
        Some(body) if body.kind() == "ordered_field_declaration_list" => {
            if children(body).any(|field| field.kind() == "attribute_item") {
                return None;
            }
            Payload::Tuple(
                body.children_by_field_name("type", &mut body.walk())
                    .count(),
            )
        }
        Some(_) => return None,
    };
    Some((name, payload))
}

fn covers_payload(pattern: Node<'_>, payload: &Payload<'_>, source: &[u8]) -> bool {
    let constructor = pattern.child_by_field_name("type");
    let mut cursor = pattern.walk();
    let parts: Vec<_> = pattern
        .children(&mut cursor)
        .filter(|part| Some(*part) != constructor && !part.is_extra())
        .filter(|part| part.is_named() || part.kind() == "_")
        .collect();
    let rest = |part: &Node<'_>| part.kind() == "remaining_field_pattern";
    let rests = parts.iter().filter(|part| rest(part)).count();
    match (payload, pattern.kind()) {
        (Payload::Unit, "scoped_identifier") => true,
        (Payload::Struct(fields), "struct_pattern") => {
            let mut seen = BTreeSet::new();
            rests <= 1
                && parts.last().is_none_or(|last| rests == 0 || rest(last))
                && parts.iter().filter(|part| !rest(part)).all(|part| {
                    field_binding(*part, source)
                        .is_some_and(|field| fields.contains(&field) && seen.insert(field))
                })
                && (rests == 1 || seen.len() == fields.len())
        }
        (Payload::Tuple(arity), "tuple_struct_pattern") => {
            let named = parts.len() - rests;
            rests <= 1
                && (if rests == 0 {
                    named == *arity
                } else {
                    named <= *arity
                })
                && parts
                    .iter()
                    .filter(|part| !rest(part))
                    .all(|part| irrefutable(*part, source))
        }
        _ => false,
    }
}

/// The field a struct-pattern entry binds without testing its value.
fn field_binding<'src>(field: Node<'_>, source: &'src [u8]) -> Option<&'src str> {
    if field.kind() != "field_pattern" {
        return None;
    }
    let name = field.child_by_field_name("name")?;
    if let Some(pattern) = field.child_by_field_name("pattern") {
        if !irrefutable(pattern, source) {
            return None;
        }
    }
    name.utf8_text(source).ok()
}

/// `_`, `name @ _`, or a snake_case binding with optional `ref`/`mut`. A
/// bare identifier could name a constant, so only snake_case names count.
fn irrefutable(part: Node<'_>, source: &[u8]) -> bool {
    match part.kind() {
        "_" => true,
        "identifier" => part.utf8_text(source).is_ok_and(binding_name),
        "ref_pattern" | "mut_pattern" => super::patterns::pattern_parts(part)
            .find(|child| child.kind() != "mutable_specifier")
            .is_some_and(|child| {
                child.kind() == "identifier" && child.utf8_text(source).is_ok_and(binding_name)
            }),
        "captured_pattern" => part
            .children(&mut part.walk())
            .any(|child| child.kind() == "_"),
        _ => false,
    }
}

fn binding_name(name: &str) -> bool {
    name.starts_with(|first: char| first == '_' || first.is_ascii_lowercase())
        && !name.contains(|letter: char| letter.is_ascii_uppercase())
}
