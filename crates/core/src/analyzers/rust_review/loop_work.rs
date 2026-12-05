use autoreview_schema::Severity;
use tree_sitter::Node;

use super::basics::call_path;
use super::collection_lookup::integral_type;
use super::syntax::{
    arguments, attributes, borrowed_binding, children, descendants, is_comment, method_call,
    preceding, try_operand, Source,
};
use super::{Review, RustReviewRule};

pub(super) const SORT_EXTREMUM: RustReviewRule = RustReviewRule {
    id: "rust-loop-sorts-for-one-extremum",
    category: "performance",
    severity: Severity::Low,
    semantic: false,
    title: "Loop sorts a vector to retrieve one extremum",
    message: "This iteration sorts a local integer vector and only observes its copied first or last element. Use the iterator's min or max operation.",
    reference: "https://doc.rust-lang.org/std/iter/trait.Iterator.html#method.min",
    cwe: None,
};

pub(super) const SCRATCH: RustReviewRule = RustReviewRule {
    id: "rust-loop-reallocates-write-scratch-buffer",
    category: "performance",
    severity: Severity::Low,
    semantic: false,
    title: "Loop allocates fresh scratch space for each write",
    message: "Each iteration allocates a vector, copies bytes into it, and only borrows it for one write. Reuse a cleared scratch buffer or write the borrowed input directly.",
    reference: "https://doc.rust-lang.org/std/vec/struct.Vec.html#method.clear",
    cwe: None,
};

pub(super) fn check<'t>(review: &mut Review<'t, '_>, node: Node<'t>) {
    let source = &review.source;
    if node.kind() == "let_declaration" {
        if let Some((sort, proof)) = sort_for_extremum(source, node) {
            review.report_related(&SORT_EXTREMUM, sort, &proof);
        }
    } else if node.kind() == "expression_statement" {
        if let Some((allocation, proof)) = write_scratch(source, node) {
            review.report_related(&SCRATCH, allocation, &proof);
        }
    }
}

fn sort_for_extremum<'t>(
    source: &Source<'t, '_>,
    selected: Node<'t>,
) -> Option<(Node<'t>, [Node<'t>; 3])> {
    let loop_node = body_loop(selected)?;
    let copy = selected.child_by_field_name("value")?;
    let (end, copied) = method_call(copy)?;
    if source.text(copied) != "copied" || arguments(copy).next().is_some() {
        return None;
    }
    let (end_method, key_type) = slice_method(source, end)?;
    if !matches!(end_method, "first" | "last") {
        return None;
    }
    let end_borrow = arguments(end).next()?;
    let vector = borrowed_binding(source, end_borrow, false)?;
    let sort = preceding(selected)?;
    if sort.kind() != "expression_statement" || preceding(sort)? != vector {
        return None;
    }
    let vector_name = vector.child_by_field_name("pattern")?;
    let ty = vector.child_by_field_name("type")?;
    let constructor = ty.child_by_field_name("type")?;
    if ty.kind() != "generic_type"
        || !(matches!(
            source.external_path(constructor).as_deref(),
            Some("std::vec::Vec" | "alloc::vec::Vec")
        ) || source.unshadowed_prelude(constructor, "Vec"))
        || integral_type(
            source,
            children(ty.child_by_field_name("type_arguments")?).next()?,
        )? != key_type
        || attributes(vector).next().is_some()
    {
        return None;
    }

    let sort_call = sort.named_child(0)?;
    let (sort_method, sort_type) = slice_method(source, sort_call)?;
    if !matches!(sort_method, "sort" | "sort_unstable") || sort_type != key_type {
        return None;
    }
    let sort_borrow = arguments(sort_call).next()?;
    if borrowed_binding(source, sort_borrow, true)? != vector {
        return None;
    }

    // A macro can implicitly capture the vector, for example in a format
    // string. Require the two explicit borrows to be its whole use here.
    let body = selected.parent()?;
    let end_use = end_borrow.child_by_field_name("value")?;
    let sort_use = sort_borrow.child_by_field_name("value")?;
    let has_extra_use = descendants(body).any(|node| {
        node.kind() == "macro_invocation"
            || node.kind() == "identifier"
                && ![vector_name, end_use, sort_use].contains(&node)
                && source.text(node) == source.text(vector_name)
    });
    (!has_extra_use).then_some((sort_call, [loop_node, vector, selected]))
}

fn slice_method<'t>(
    source: &Source<'t, '_>,
    call: Node<'t>,
) -> Option<(&'static str, &'static str)> {
    if call.kind() != "call_expression" {
        return None;
    }
    let function = call.child_by_field_name("function")?;
    let path = function.child_by_field_name("path")?;
    if path.kind() != "bracketed_type" {
        return None;
    }
    let slice = path.named_child(0)?;
    if slice.kind() != "array_type" || slice.child_by_field_name("length").is_some() {
        return None;
    }
    let key_type = integral_type(source, slice.child_by_field_name("element")?)?;
    let method = function.child_by_field_name("name")?;
    let method = ["sort", "sort_unstable", "first", "last"]
        .into_iter()
        .find(|name| source.text(method) == *name)?;
    Some((method, key_type))
}

fn write_scratch<'t>(
    source: &Source<'t, '_>,
    written: Node<'t>,
) -> Option<(Node<'t>, [Node<'t>; 2])> {
    let loop_node = body_loop(written)?;
    let write = try_operand(written.named_child(0)?)?;
    if call_path(source, write).as_deref() != Some("std::io::Write::write_all") {
        return None;
    }
    let mut args = arguments(write);
    let sink = args.next()?;
    if sink.kind() != "identifier" && borrowed_binding(source, sink, true).is_none() {
        return None;
    }
    let scratch = borrowed_binding(source, args.next()?, false)?;
    let filled = preceding(written)?;
    if filled.kind() != "expression_statement"
        || preceding(filled)? != scratch
        || attributes(scratch).next().is_some()
    {
        return None;
    }
    let fill = filled.named_child(0)?;
    let fill_path = call_path(source, fill)?;
    if !matches!(
        fill_path.as_str(),
        "std::vec::Vec::extend_from_slice" | "alloc::vec::Vec::extend_from_slice"
    ) {
        return None;
    }
    let mut args = arguments(fill);
    if borrowed_binding(source, args.next()?, true)? != scratch {
        return None;
    }
    let bytes = args.next()?;
    if !matches!(bytes.kind(), "identifier" | "string_literal") {
        return None;
    }
    let allocation = scratch.child_by_field_name("value")?;
    if !matches!(
        call_path(source, allocation).as_deref(),
        Some("std::vec::Vec::with_capacity" | "alloc::vec::Vec::with_capacity")
    ) {
        return None;
    }
    let capacity = arguments(allocation).next()?;
    if capacity.kind() != "integer_literal" {
        return None;
    }
    let text = source.text(capacity);
    if text
        .strip_suffix("usize")
        .unwrap_or(text)
        .replace('_', "")
        .parse::<u16>()
        .ok()?
        == 0
    {
        return None;
    }

    // All operations in the scratch buffer's scope are the allocation, the
    // copy and the write. No later use or implicit capture can retain it.
    let count = children(written.parent()?)
        .filter(|node| !is_comment(*node))
        .count();
    (count == 3).then_some((allocation, [loop_node, written]))
}

fn body_loop(node: Node<'_>) -> Option<Node<'_>> {
    let body = node.parent()?;
    let owner = body.parent()?;
    (body.kind() == "block"
        && matches!(
            owner.kind(),
            "for_expression" | "while_expression" | "loop_expression"
        )
        && owner.child_by_field_name("body") == Some(body))
    .then_some(owner)
}

#[cfg(test)]
mod tests {
    use super::{SCRATCH, SORT_EXTREMUM};
    use crate::analyzers::rust_review::analyze_file;

    fn hits(source: &str, id: &str) -> usize {
        analyze_file("src/lib.rs", source)
            .iter()
            .filter(|finding| finding.source.rule_id.as_deref() == Some(id))
            .count()
    }

    #[test]
    fn proves_only_a_copied_extremum_is_observed() {
        let source = r#"
            use std::vec::Vec as Values;
            pub fn minima(groups: &[Vec<u64>]) -> Vec<Option<u64>> {
                let mut output = Vec::new();
                for group in groups {
                    let mut samples: Values<u64> = group.clone();
                    <[u64]>::sort_unstable(&mut samples);
                    let value = <[u64]>::first(&samples).copied();
                    output.push(value);
                }
                output
            }
        "#;
        assert_eq!(hits(source, SORT_EXTREMUM.id), 1);
        assert_eq!(
            hits(&source.replace("::first", "::last"), SORT_EXTREMUM.id),
            1
        );
        for control in [
            source.replace("::first(&samples).copied()", "::get(&samples, 1).copied()"),
            source.replace(
                "output.push(value);",
                "output.push(value); observe(samples);",
            ),
            source.replace(
                "output.push(value);",
                r#"dbg!("{samples:?}"); output.push(value);"#,
            ),
            source.replace("::sort_unstable", "::sort_unstable_by"),
            source.replace("Values<u64>", "CustomVec<u64>"),
            source.replace(".copied()", ""),
            source.replace("for group in groups", "let group = &groups[0];"),
        ] {
            assert_eq!(hits(&control, SORT_EXTREMUM.id), 0, "{control}");
        }
    }

    #[test]
    fn checks_fresh_nonempty_capacity_used_only_for_one_borrowed_write() {
        let source = r#"
            use std::io::{Result, Write};
            use std::vec::Vec as Buffer;
            pub fn send(mut sink: impl Write, chunks: &[&[u8]]) -> Result<()> {
                for chunk in chunks {
                    let mut scratch = Buffer::with_capacity(1024);
                    Buffer::extend_from_slice(&mut scratch, chunk);
                    Write::write_all(&mut sink, &scratch)?;
                }
                Ok(())
            }
        "#;
        assert_eq!(hits(source, SCRATCH.id), 1);
        for control in [
            source.replace("with_capacity(1024)", "with_capacity(0)"),
            source.replace("&scratch)?", "chunk)?"),
            source.replace("Buffer::extend_from_slice", "custom::extend"),
            source.replace("Write::write_all", "custom::write_all"),
            source.replace(
                "Write::write_all(&mut sink, &scratch)?;",
                "Write::write_all(&mut sink, &scratch)?; observe(scratch);",
            ),
            source.replace("for chunk in chunks", "let chunk = chunks[0];"),
        ] {
            assert_eq!(hits(&control, SCRATCH.id), 0, "{control}");
        }
    }
}
