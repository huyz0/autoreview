use autoreview_schema::Severity;
use tree_sitter::Node;

use super::basics::call_path;
use super::syntax::{
    arguments, attributes, borrowed_binding, children, is_comment, only_expression, preceding,
    Source,
};
use super::{Review, RustReviewRule};

const MINIMUM_DENSE_SLOTS: u64 = 16 * 1024;
const MINIMUM_SLOTS_PER_ID: u64 = 128;

pub(super) const RULE: RustReviewRule = RustReviewRule {
    id: "rust-sparse-ids-size-dense-byte-vector",
    category: "performance",
    severity: Severity::Low,
    semantic: false,
    title: "Sparse IDs size a dense vector of byte flags",
    message: "This vector allocates a slot for every possible ID through the maximum, but the marking loop uses only the IDs in the input array. Use a compact index or a collection keyed by the original IDs where the caller permits it.",
    reference: "https://doc.rust-lang.org/std/vec/struct.Vec.html#method.resize",
    cwe: None,
};

pub(super) fn check<'t>(review: &mut Review<'t, '_>, node: Node<'t>) {
    if node.kind() != "for_expression" {
        return;
    }
    if let Some((resize, ids, maximum)) = sparse_byte_flags(&review.source, node) {
        review.report_related(&RULE, resize, &[ids, maximum, node]);
    }
}

fn sparse_byte_flags<'t>(
    source: &Source<'t, '_>,
    marking: Node<'t>,
) -> Option<(Node<'t>, Node<'t>, Node<'t>)> {
    let ids = source.local_binding(marking.child_by_field_name("value")?)?;
    let id_count = sparse_literal_count(source, ids)?;

    let assignment = only_expression(marking.child_by_field_name("body")?)?;
    if assignment.kind() != "assignment_expression" {
        return None;
    }
    let index = assignment.child_by_field_name("left")?;
    if index.kind() != "index_expression" {
        return None;
    }
    let mut operands = children(index).filter(|node| !is_comment(*node));
    let flags = source.local_binding(operands.next()?)?;
    let current_id = operands.next()?;
    (source.references_iteration_binding(current_id, marking)
        && decimal(source, assignment.child_by_field_name("right")?, "u8")? == 1)
        .then_some(())?;

    let loop_statement = marking.parent()?;
    let resize_statement = preceding(loop_statement)?;
    if loop_statement.kind() != "expression_statement"
        || resize_statement.kind() != "expression_statement"
        || preceding(resize_statement)? != flags
        || attributes(flags).next().is_some()
    {
        return None;
    }
    let constructor = flags.child_by_field_name("value")?;
    if !matches!(
        call_path(source, constructor).as_deref(),
        Some("std::vec::Vec::new" | "alloc::vec::Vec::new")
    ) {
        return None;
    }
    let flag_type = flags.child_by_field_name("type")?;
    let collection = flag_type.child_by_field_name("type")?;
    let element = children(flag_type.child_by_field_name("type_arguments")?)
        .find(|node| !is_comment(*node))?;
    if flag_type.kind() != "generic_type"
        || !matches!(
            source.external_path(collection).as_deref(),
            Some("std::vec::Vec" | "alloc::vec::Vec")
        ) && !source.unshadowed_prelude(collection, "Vec")
        || !source.unshadowed_primitive(element, "u8")
    {
        return None;
    }

    let resize = resize_statement.named_child(0)?;
    if !matches!(
        call_path(source, resize).as_deref(),
        Some("std::vec::Vec::resize" | "alloc::vec::Vec::resize")
    ) {
        return None;
    }
    let mut args = arguments(resize);
    if borrowed_binding(source, args.next()?, true)? != flags {
        return None;
    }
    let size = args.next()?;
    if size.kind() != "binary_expression"
        || size.child_by_field_name("operator")?.kind() != "+"
        || decimal(source, size.child_by_field_name("right")?, "usize")? != 1
        || decimal(source, args.next()?, "u8")? != 0
    {
        return None;
    }

    let maximum = source.local_binding(size.child_by_field_name("left")?)?;
    if preceding(flags)? != maximum
        || preceding(maximum)? != ids
        || attributes(maximum).next().is_some()
    {
        return None;
    }
    let get_max = maximum.child_by_field_name("value")?;
    let (max, unwrap) = super::syntax::method_call(get_max)?;
    if source.text(unwrap) != "unwrap"
        || !matches!(
            call_path(source, max).as_deref(),
            Some("std::iter::Iterator::max" | "core::iter::Iterator::max")
        )
    {
        return None;
    }
    let iterator = arguments(max).next()?;
    if !matches!(
        call_path(source, iterator).as_deref(),
        Some("std::iter::IntoIterator::into_iter" | "core::iter::IntoIterator::into_iter")
    ) || source.local_binding(arguments(iterator).next()?)? != ids
    {
        return None;
    }
    // The ID array is immutable and has a witnessed high-water mark.
    // The intermediate statements can't change it or override the maximum.
    (id_count >= 2).then_some((resize, ids, maximum))
}

fn sparse_literal_count(source: &Source<'_, '_>, ids: Node<'_>) -> Option<u64> {
    let ty = ids.child_by_field_name("type")?;
    let array = ids.child_by_field_name("value")?;
    if ty.kind() != "array_type"
        || !source.unshadowed_primitive(ty.child_by_field_name("element")?, "usize")
        || array.kind() != "array_expression"
        || array.child_by_field_name("length").is_some()
        || attributes(ids).next().is_some()
        || children(ids).any(|node| node.kind() == "mutable_specifier")
    {
        return None;
    }
    let ids = children(array)
        .filter(|value| !is_comment(*value))
        .map(|element| decimal(source, element, "usize"))
        .collect::<Option<Vec<_>>>()?;
    let maximum = *ids.iter().max()?;
    let slots = maximum.checked_add(1)?;
    let count = ids.len() as u64;
    (maximum < u64::from(u32::MAX)
        && slots >= MINIMUM_DENSE_SLOTS
        && slots / count >= MINIMUM_SLOTS_PER_ID)
        .then_some(count)
}

fn decimal(source: &Source<'_, '_>, node: Node<'_>, suffix: &str) -> Option<u64> {
    if node.kind() != "integer_literal" {
        return None;
    }
    let text = source.text(node);
    text.strip_suffix(suffix)
        .unwrap_or(text)
        .replace('_', "")
        .parse()
        .ok()
}

#[cfg(test)]
mod tests {
    use super::RULE;
    use crate::analyzers::rust_review::analyze_file;

    const EXAMPLE: &str = r#"
        use std::{iter::{IntoIterator, Iterator}, vec::Vec};
        fn bitmap() -> Vec<u8> {
            let ids: [usize; 3] = [4, 8, 32768];
            let maximum = Iterator::max(IntoIterator::into_iter(ids)).unwrap();
            let mut flags: Vec<u8> = Vec::new();
            Vec::resize(&mut flags, maximum + 1, 0);
            for id in ids {
                flags[id] = 1;
            }
            flags
        }
    "#;

    fn hits(text: &str) -> usize {
        analyze_file("src/lib.rs", text)
            .iter()
            .filter(|finding| finding.source.rule_id.as_deref() == Some(RULE.id))
            .count()
    }

    #[test]
    fn checks_literal_sparsity_and_links_the_exact_array_to_the_marking_loop() {
        assert_eq!(hits(EXAMPLE), 1);
        for control in [
            EXAMPLE.replace("32768", "23"),
            EXAMPLE.replace("32768", "max_from_config()"),
            EXAMPLE.replace("maximum + 1", "128"),
            EXAMPLE.replace("flags[id]", "some_other_flags[id]"),
            EXAMPLE.replace("flags[id]", "flags[4]"),
            EXAMPLE.replace("Vec::resize", "custom::resize"),
            EXAMPLE.replace("Iterator::max", "custom::max"),
            EXAMPLE.replace("let ids", "let mut ids"),
        ] {
            assert_eq!(hits(&control), 0, "{control}");
        }
    }
}
