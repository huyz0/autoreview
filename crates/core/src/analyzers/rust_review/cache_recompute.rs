use autoreview_schema::Severity;
use tree_sitter::Node;

use super::basics::call_path;
use super::syntax::{arguments, attributes, children, is_comment, only_expression, Source};
use super::{Review, RustReviewRule};

pub(super) const RULE: RustReviewRule = RustReviewRule {
    id: "rust-cache-hit-recounts-string-characters",
    category: "performance",
    severity: Severity::Low,
    semantic: false,
    title: "Cache hit repeats the character count used on a miss",
    message: "A lookup in the character-count map succeeds, but the branch traverses the input again and returns the same calculation as a miss. Return the cached count if it is authoritative, or remove the unused lookup if counts must be recomputed.",
    reference: "https://doc.rust-lang.org/std/collections/struct.BTreeMap.html#method.get",
    cwe: None,
};

pub(super) fn check<'t>(review: &mut Review<'t, '_>, node: Node<'t>) {
    if node.kind() != "if_expression" {
        return;
    }
    if let Some((hit, get, miss)) = repeated_count(&review.source, node) {
        review.report_related(&RULE, hit, &[get, miss]);
    }
}

fn repeated_count<'t>(
    source: &Source<'t, '_>,
    branch: Node<'t>,
) -> Option<(Node<'t>, Node<'t>, Node<'t>)> {
    let expression = branch.parent()?;
    let body = expression.parent()?;
    let function = body.parent()?;
    if expression.kind() != "expression_statement"
        || body.kind() != "block"
        || function.kind() != "function_item"
        || function.child_by_field_name("body")? != body
        || branch.child_by_field_name("alternative").is_some()
        || attributes(expression).next().is_some()
    {
        return None;
    }

    let condition = branch.child_by_field_name("condition")?;
    let pattern = condition.child_by_field_name("pattern")?;
    let variant = pattern.child_by_field_name("type")?;
    if condition.kind() != "let_condition"
        || pattern.kind() != "tuple_struct_pattern"
        || !(matches!(
            source.external_path(variant).as_deref(),
            Some("std::option::Option::Some" | "core::option::Option::Some")
        ) || source.unshadowed_prelude(variant, "Some"))
    {
        return None;
    }

    let get = condition.child_by_field_name("value")?;
    if call_path(source, get).as_deref() != Some("std::collections::BTreeMap::get") {
        return None;
    }
    let mut get_args = arguments(get);
    let map = source.declaration(get_args.next()?)?;
    let key = source.declaration(get_args.next()?)?;
    if !is_count_map(source, map)
        || key.kind() != "parameter"
        || !is_str_ref(source, key.child_by_field_name("type")?)
        || attributes(key).next().is_some()
    {
        return None;
    }

    let consequence = branch.child_by_field_name("consequence")?;
    let statement = children(consequence).find(|node| !is_comment(*node))?;
    if statement.kind() != "expression_statement"
        || statement.named_child(0)?.kind() != "return_expression"
    {
        return None;
    }
    let hit = only_expression(consequence)?;
    let mut following = std::iter::successors(expression.next_named_sibling(), |node| {
        node.next_named_sibling()
    })
    .filter(|node| !is_comment(*node));
    let miss = following.next()?;
    (following.next().is_none()
        && counts_chars(source, hit, key)
        && counts_chars(source, miss, key))
    .then_some((hit, get, miss))
}

fn is_count_map(source: &Source<'_, '_>, binding: Node<'_>) -> bool {
    (|| {
        if binding.kind() != "parameter" || attributes(binding).next().is_some() {
            return None;
        }
        let reference = binding.child_by_field_name("type")?;
        let generic = reference.child_by_field_name("type")?;
        if reference.kind() != "reference_type"
            || generic.kind() != "generic_type"
            || source
                .external_path(generic.child_by_field_name("type")?)
                .as_deref()
                != Some("std::collections::BTreeMap")
        {
            return None;
        }
        let args = generic.child_by_field_name("type_arguments")?;
        let mut types = children(args).filter(|node| !is_comment(*node));
        Some(
            is_str_ref(source, types.next()?)
                && source.unshadowed_primitive(types.next()?, "usize")
                && types.next().is_none(),
        )
    })()
    .unwrap_or(false)
}

fn is_str_ref(source: &Source<'_, '_>, ty: Node<'_>) -> bool {
    ty.kind() == "reference_type"
        && !children(ty).any(|node| node.kind() == "mutable_specifier")
        && ty
            .child_by_field_name("type")
            .is_some_and(|inner| source.unshadowed_primitive(inner, "str"))
}

fn counts_chars<'t>(source: &Source<'t, '_>, count: Node<'t>, key: Node<'t>) -> bool {
    (|| {
        if !matches!(
            call_path(source, count).as_deref(),
            Some("std::iter::Iterator::count" | "core::iter::Iterator::count")
        ) {
            return None;
        }
        let chars = arguments(count).next()?;
        let function = chars.child_by_field_name("function")?;
        let name = function.child_by_field_name("name")?;
        let ty = function.child_by_field_name("path")?;
        let primitive = source.unshadowed_primitive(ty, "str")
            || matches!(
                source.external_path(ty).as_deref(),
                Some("std::primitive::str" | "core::primitive::str")
            );
        Some(
            chars.kind() == "call_expression"
                && primitive
                && source.text(name) == "chars"
                && source.declaration(arguments(chars).next()?)? == key,
        )
    })()
    .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::RULE;
    use crate::analyzers::rust_review::analyze_file;

    const EXAMPLE: &str = r#"
        use std::{collections::BTreeMap, iter::Iterator, primitive::str as PrimitiveStr};
        fn count(cache: &BTreeMap<&str, usize>, key: &str, other: &str) -> usize {
            if let Some(_cached) = BTreeMap::get(cache, key) {
                return Iterator::count(PrimitiveStr::chars(key));
            }
            Iterator::count(PrimitiveStr::chars(key))
        }
    "#;

    fn hits(source: &str) -> usize {
        analyze_file("src/lib.rs", source)
            .iter()
            .filter(|finding| finding.source.rule_id.as_deref() == Some(RULE.id))
            .count()
    }

    #[test]
    fn proves_the_same_pure_count_on_both_paths_for_a_typed_cache() {
        assert_eq!(hits(EXAMPLE), 1);
        for control in [
            EXAMPLE.replace(
                "return Iterator::count(PrimitiveStr::chars(key));",
                "return *_cached;",
            ),
            EXAMPLE.replace(
                "return Iterator::count(PrimitiveStr::chars(key));",
                "return Iterator::count(PrimitiveStr::chars(other));",
            ),
            EXAMPLE.replace(
                "return Iterator::count",
                "record_cache_hit(); return Iterator::count",
            ),
            EXAMPLE.replace("BTreeMap::get", "custom::get"),
            EXAMPLE.replace("Some(_cached)", "Other(_cached)"),
            EXAMPLE.replace(
                "cache: &BTreeMap<&str, usize>",
                "cache: &BTreeMap<&str, u16>",
            ),
        ] {
            assert_eq!(hits(&control), 0, "{control}");
        }
    }
}
