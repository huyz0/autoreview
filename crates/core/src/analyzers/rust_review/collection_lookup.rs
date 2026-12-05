use autoreview_schema::Severity;
use tree_sitter::Node;

use super::basics::call_path;
use super::syntax::{
    arguments, attributes, children, descendants, is_comment, only_expression, Source,
};
use super::{Review, RustReviewRule};

pub(super) const MAP_SCAN: RustReviewRule = RustReviewRule {
    id: "rust-map-scans-for-exact-key",
    category: "performance",
    severity: Severity::Low,
    semantic: false,
    title: "Map scan implements a point lookup",
    message: "This loop scans entries until a primitive key equals the requested key, then returns its value. Use the map's keyed get operation.",
    reference: "https://doc.rust-lang.org/std/collections/struct.HashMap.html#method.get",
    cwe: None,
};

pub(super) const REBUILT_SET: RustReviewRule = RustReviewRule {
    id: "rust-loop-rebuilds-unchanged-membership-set",
    category: "performance",
    severity: Severity::Low,
    semantic: false,
    title: "Loop rebuilds a membership set from unchanged keys",
    message: "Each iteration builds a HashSet from the same input and only uses it for membership tests. Build the set once outside the loop.",
    reference: "https://doc.rust-lang.org/std/collections/struct.HashSet.html#method.contains",
    cwe: None,
};

pub(super) fn check<'t>(review: &mut Review<'t, '_>, node: Node<'t>) {
    if node.kind() == "for_expression" {
        if let Some((map, condition)) = map_scan(&review.source, node) {
            review.report_related(&MAP_SCAN, node, &[map, condition]);
        }
    } else if node.kind() == "let_declaration" {
        if let Some((build, loop_node, membership)) = rebuilt_set(&review.source, node) {
            review.report_related(&REBUILT_SET, build, &[loop_node, membership]);
        }
    }
}

fn map_scan<'t>(source: &Source<'t, '_>, loop_node: Node<'t>) -> Option<(Node<'t>, Node<'t>)> {
    let map = source.declaration(loop_node.child_by_field_name("value")?)?;
    let ty = shared_reference(map.child_by_field_name("type")?)?;
    let (path, key_type) = collection_type(source, ty, 2)?;
    if !matches!(
        path.as_str(),
        "std::collections::HashMap" | "std::collections::BTreeMap" | "alloc::collections::BTreeMap"
    ) || attributed(map)
    {
        return None;
    }
    let key_type = integral_type(source, key_type)?;

    let (key, value) = map_entry_pattern(loop_node.child_by_field_name("pattern")?)?;
    let lookup = only_expression(loop_node.child_by_field_name("body")?)?;
    if lookup.kind() != "if_expression" || lookup.child_by_field_name("alternative").is_some() {
        return None;
    }
    let (condition, needle) = compared_map_key(source, lookup, key, value)?;
    if integral_type(source, needle.child_by_field_name("type")?)? != key_type || attributed(needle)
    {
        return None;
    }
    returns_entry_value(source, lookup, value)?;
    Some((map, condition))
}

fn map_entry_pattern(pattern: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    if pattern.kind() != "tuple_pattern" {
        return None;
    }
    let mut entries = children(pattern).filter(|node| !is_comment(*node));
    let key = entries.next()?;
    let value = entries.next()?;
    if key.kind() != "identifier" || value.kind() != "identifier" || entries.next().is_some() {
        return None;
    }
    Some((key, value))
}

fn compared_map_key<'t>(
    source: &Source<'t, '_>,
    lookup: Node<'t>,
    key: Node<'t>,
    value: Node<'t>,
) -> Option<(Node<'t>, Node<'t>)> {
    let condition = lookup.child_by_field_name("condition")?;
    if condition.kind() != "binary_expression"
        || condition.child_by_field_name("operator")?.kind() != "=="
    {
        return None;
    }
    let mut candidate = condition.child_by_field_name("left")?;
    let mut needle = condition.child_by_field_name("right")?;
    if candidate.kind() != "unary_expression" {
        std::mem::swap(&mut candidate, &mut needle);
    }
    if candidate.kind() != "unary_expression" || candidate.child(0)?.kind() != "*" {
        return None;
    }
    let deref = candidate.named_child(0)?;
    if deref.kind() != "identifier"
        || source.text(deref) != source.text(key)
        || needle.kind() != "identifier"
        || source.text(needle) == source.text(key)
        || source.text(needle) == source.text(value)
    {
        return None;
    }
    Some((condition, source.declaration(needle)?))
}

fn returns_entry_value<'t>(
    source: &Source<'t, '_>,
    lookup: Node<'t>,
    value: Node<'t>,
) -> Option<()> {
    let body = lookup.child_by_field_name("consequence")?;
    let mut statements = children(body).filter(|node| !is_comment(*node));
    let statement = statements.next()?;
    if statements.next().is_some() {
        return None;
    }
    let returned = if statement.kind() == "expression_statement" {
        statement.named_child(0)?
    } else {
        statement
    };
    if returned.kind() != "return_expression" {
        return None;
    }
    let found = only_expression(body)?;
    let constructor = found.child_by_field_name("function")?;
    if !(source.unshadowed_prelude(constructor, "Some")
        && source.declaration(constructor).is_none())
        && !matches!(
            call_path(source, found).as_deref(),
            Some("std::option::Option::Some" | "core::option::Option::Some")
        )
    {
        return None;
    }
    let result = arguments(found).next()?;
    (result.kind() == "identifier" && source.text(result) == source.text(value)).then_some(())
}

fn rebuilt_set<'t>(
    source: &Source<'t, '_>,
    binding: Node<'t>,
) -> Option<(Node<'t>, Node<'t>, Node<'t>)> {
    let body = binding.parent()?;
    let loop_node = body.parent()?;
    if !matches!(
        loop_node.kind(),
        "for_expression" | "while_expression" | "loop_expression"
    ) || loop_node.child_by_field_name("body")? != body
        || attributes(binding).next().is_some()
    {
        return None;
    }
    let index = binding.child_by_field_name("pattern")?;
    if index.kind() != "identifier" {
        return None;
    }
    let (path, key_type) = collection_type(source, binding.child_by_field_name("type")?, 1)?;
    if path != "std::collections::HashSet" {
        return None;
    }
    let key_type = integral_type(source, key_type)?;
    let build = binding.child_by_field_name("value")?;
    if !matches!(
        call_path(source, build).as_deref(),
        Some("std::iter::FromIterator::from_iter" | "core::iter::FromIterator::from_iter")
    ) || !stable_keys(source, arguments(build).next()?, key_type)
    {
        return None;
    }
    // Macro expansions and format captures can observe a binding without
    // exposing its identifier in this syntax tree.
    if descendants(body).any(|node| node.kind() == "macro_invocation") {
        return None;
    }
    let mut uses = descendants(body).filter(|node| {
        node.kind() == "identifier" && *node != index && source.text(*node) == source.text(index)
    });
    let used = uses.next()?;
    if uses.next().is_some() || source.local_binding(used) != Some(binding) {
        return None;
    }
    let borrow = used.parent()?;
    if borrow.kind() != "reference_expression"
        || borrow.child_by_field_name("value")? != used
        || children(borrow).any(|child| child.kind() == "mutable_specifier")
    {
        return None;
    }
    let call = borrow.parent()?.parent()?;
    if call_path(source, call).as_deref() != Some("std::collections::HashSet::contains")
        || arguments(call).next()? != borrow
        || !primitive_query(source, loop_node, arguments(call).nth(1)?, key_type)
    {
        return None;
    }
    Some((build, loop_node, call))
}

fn stable_keys<'t>(source: &Source<'t, '_>, keys: Node<'t>, key_type: &str) -> bool {
    if keys.kind() == "array_expression" {
        let mut items = children(keys).filter(|node| !is_comment(*node));
        return keys.child_by_field_name("length").is_none()
            && items
                .next()
                .is_some_and(|item| item.kind() == "integer_literal")
            && items.all(|item| item.kind() == "integer_literal");
    }
    borrowed_key_slice(source, keys)
        .and_then(|ty| integral_type(source, ty))
        .is_some_and(|ty| ty == key_type)
}

fn borrowed_key_slice<'t>(source: &Source<'t, '_>, copied: Node<'t>) -> Option<Node<'t>> {
    if !matches!(
        call_path(source, copied).as_deref(),
        Some("std::iter::Iterator::copied" | "core::iter::Iterator::copied")
    ) {
        return None;
    }
    let iter = arguments(copied).next()?;
    if !matches!(
        call_path(source, iter).as_deref(),
        Some("std::iter::IntoIterator::into_iter" | "core::iter::IntoIterator::into_iter")
    ) {
        return None;
    }
    shared_slice_element(source, arguments(iter).next()?)
}

fn primitive_query<'t>(
    source: &Source<'t, '_>,
    loop_node: Node<'t>,
    query: Node<'t>,
    key_type: &str,
) -> bool {
    if query.kind() == "reference_expression"
        && !children(query).any(|child| child.kind() == "mutable_specifier")
    {
        return query
            .child_by_field_name("value")
            .and_then(|value| source.declaration(value))
            .filter(|binding| !attributed(*binding))
            .and_then(|binding| binding.child_by_field_name("type"))
            .and_then(|ty| integral_type(source, ty))
            == Some(key_type);
    }
    if !source.references_iteration_binding(query, loop_node) {
        return false;
    }
    loop_node
        .child_by_field_name("value")
        .and_then(|candidate| shared_slice_element(source, candidate))
        .and_then(|ty| integral_type(source, ty))
        == Some(key_type)
}

fn shared_slice_element<'t>(source: &Source<'t, '_>, slice: Node<'t>) -> Option<Node<'t>> {
    let binding = source.declaration(slice)?;
    if binding.kind() != "parameter"
        || attributed(binding)
        || children(binding).any(|node| node.kind() == "mutable_specifier")
    {
        return None;
    }
    let slice = shared_reference(binding.child_by_field_name("type")?)?;
    if slice.kind() != "array_type" || slice.child_by_field_name("length").is_some() {
        return None;
    }
    slice.child_by_field_name("element")
}

fn attributed(binding: Node<'_>) -> bool {
    attributes(binding).next().is_some()
        || children(binding).any(|node| node.kind() == "attribute_item")
}

fn shared_reference(ty: Node<'_>) -> Option<Node<'_>> {
    if ty.kind() != "reference_type" || children(ty).any(|part| part.kind() == "mutable_specifier")
    {
        return None;
    }
    ty.child_by_field_name("type")
}

fn collection_type<'t>(
    source: &Source<'t, '_>,
    ty: Node<'t>,
    arity: usize,
) -> Option<(String, Node<'t>)> {
    if ty.kind() != "generic_type" {
        return None;
    }
    let path = source.external_path(ty.child_by_field_name("type")?)?;
    let mut args =
        children(ty.child_by_field_name("type_arguments")?).filter(|node| !is_comment(*node));
    let key = args.next()?;
    (args.count() + 1 == arity).then_some((path, key))
}

pub(super) fn integral_type<'t>(source: &Source<'t, '_>, ty: Node<'t>) -> Option<&'static str> {
    const TYPES: &[&str] = &[
        "u8", "u16", "u32", "u64", "u128", "usize", "i8", "i16", "i32", "i64", "i128", "isize",
    ];
    let resolved = source.external_path(ty);
    let primitive = resolved.as_deref().and_then(|path| {
        path.strip_prefix("std::primitive::")
            .or_else(|| path.strip_prefix("core::primitive::"))
    });
    TYPES
        .iter()
        .copied()
        .find(|name| primitive == Some(*name) || source.unshadowed_primitive(ty, name))
}

#[cfg(test)]
mod tests {
    use super::{MAP_SCAN, REBUILT_SET};
    use crate::analyzers::rust_review::test_support::count_rule as hits;

    #[test]
    fn checks_exact_primitive_key_and_a_value_only_return() {
        let source = r#"
            use std::collections::HashMap as Index;
            pub fn fetch(map: &Index<u64, u64>, needle: u64) -> Option<&u64> {
                for (key, value) in map {
                    if *key == needle {
                        return Some(value);
                    }
                }
                None
            }
        "#;
        assert_eq!(hits(source, MAP_SCAN.id), 1);
        assert_eq!(hits(&source.replace("HashMap", "BTreeMap"), MAP_SCAN.id), 1);
        assert_eq!(
            hits(
                &source.replace("*key == needle", "needle == *key"),
                MAP_SCAN.id
            ),
            1
        );
        for control in [
            source.replace("*key == needle", "*value == needle"),
            source.replace("*key == needle", "*key >= needle"),
            source.replace("return Some(value);", "return Some(key);"),
            source.replace("return Some(value);", "log(value); return Some(value);"),
            source.replace("std::collections", "custom"),
            format!("type u64 = Custom;\n{source}"),
        ] {
            assert_eq!(hits(&control, MAP_SCAN.id), 0, "{control}");
        }
    }

    #[test]
    fn checks_a_loop_set_with_stable_keys_and_only_one_membership_use() {
        let source = r#"
            use std::collections::HashSet as Index;
            use std::iter::{FromIterator, IntoIterator, Iterator};
            pub fn count(keys: &[u64], queries: &[u64]) -> usize {
                let mut count = 0;
                for query in queries {
                    let lookup: Index<u64> = FromIterator::from_iter(
                        Iterator::copied(IntoIterator::into_iter(keys))
                    );
                    if Index::contains(&lookup, query) {
                        count += 1;
                    }
                }
                count
            }
        "#;
        assert_eq!(hits(source, REBUILT_SET.id), 1);
        assert_eq!(
            hits(
                &source.replace(
                    "Iterator::copied(IntoIterator::into_iter(keys))",
                    "[1, 2, 3]"
                ),
                REBUILT_SET.id
            ),
            1,
        );
        assert_eq!(
            hits(
                &source.replace("into_iter(keys)", "into_iter(queries)"),
                REBUILT_SET.id
            ),
            1,
        );
        for control in [
            source.replace("keys: &[u64]", "mut keys: &[u64]"),
            source.replace("keys: &[u64]", "keys: &mut [u64]"),
            source.replace(
                "Index::contains(&lookup, query)",
                "custom::contains(&lookup, query)",
            ),
            source.replace("count += 1;", "count += lookup.len();"),
            source.replace("count += 1;", r#"println!("{lookup:?}"); count += 1;"#),
            source.replace("for query in queries", "let query = &queries[0];"),
            source.replace("Index<u64>", "Index<u64, CustomHasher>"),
            source.replace("queries: &[u64]", "queries: &[CustomKey]"),
        ] {
            assert_eq!(hits(&control, REBUILT_SET.id), 0, "{control}");
        }
    }
}
