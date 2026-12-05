use autoreview_schema::Severity;
use tree_sitter::Node;

use super::basics::call_path;
use super::collection_lookup::integral_type;
use super::syntax::{arguments, attributes, children, is_comment, Source};
use super::{Review, RustReviewRule};

pub(super) const CACHE_CLONE: RustReviewRule = RustReviewRule {
    id: "rust-cache-hit-clones-string-for-read",
    category: "performance",
    severity: Severity::Low,
    semantic: false,
    title: "Cache hit clones a String for a read-only query",
    message: "The cache already lends the String. The clone is only used to read its length or emptiness. Query the cached reference directly.",
    reference: "https://doc.rust-lang.org/std/collections/struct.HashMap.html#method.get",
    cwe: None,
};

pub(super) const FORMAT_WRITE: RustReviewRule = RustReviewRule {
    id: "rust-format-allocates-before-string-write",
    category: "performance",
    severity: Severity::Low,
    semantic: false,
    title: "Formatting allocates before writing into a String",
    message: "This temporary formatted String only supplies a borrowed argument to write_str. Use Write::write_fmt with format_args! to append the same text directly.",
    reference: "https://doc.rust-lang.org/std/fmt/trait.Write.html#method.write_fmt",
    cwe: None,
};

pub(super) fn check<'t>(review: &mut Review<'t, '_>, node: Node<'t>) {
    if node.kind() == "if_expression" {
        if let Some((clone, proof)) = cached_clone(&review.source, node) {
            review.report_related(&CACHE_CLONE, clone, &proof);
        }
    } else if node.kind() == "call_expression" {
        if let Some((format, writer)) = allocated_format(&review.source, node) {
            review.report_related(&FORMAT_WRITE, format, &[node, writer]);
        }
    }
}

fn cached_clone<'t>(
    source: &Source<'t, '_>,
    branch: Node<'t>,
) -> Option<(Node<'t>, [Node<'t>; 2])> {
    let condition = branch.child_by_field_name("condition")?;
    if condition.kind() != "let_condition" {
        return None;
    }
    let pattern = condition.child_by_field_name("pattern")?;
    if pattern.kind() != "tuple_struct_pattern" {
        return None;
    }
    let variant = pattern.child_by_field_name("type")?;
    if !source.unshadowed_prelude(variant, "Some")
        && !matches!(
            source.external_path(variant).as_deref(),
            Some("std::option::Option::Some" | "core::option::Option::Some")
        )
    {
        return None;
    }
    let mut payloads = children(pattern).filter(|node| *node != variant && !is_comment(*node));
    let hit = payloads.next()?;
    if hit.kind() != "identifier" || payloads.next().is_some() {
        return None;
    }

    let get = condition.child_by_field_name("value")?;
    if !gets_standard_string(source, get)? {
        return None;
    }
    let consequence = branch.child_by_field_name("consequence")?;
    let mut body = children(consequence).filter(|node| !is_comment(*node));
    let first = body.next()?;
    let (consumer, binding) = if first.kind() == "let_declaration" {
        let consumer = body.next()?;
        (consumer, Some(first))
    } else {
        (first, None)
    };
    if body.next().is_some() {
        return None;
    }
    let read = result_expression(consumer)?;
    if !matches!(
        call_path(source, read).as_deref(),
        Some(
            "std::string::String::len"
                | "std::string::String::is_empty"
                | "alloc::string::String::len"
                | "alloc::string::String::is_empty"
        )
    ) {
        return None;
    }
    let value = shared_operand(arguments(read).next()?)?;
    let clone = if let Some(binding) = binding {
        if source.local_binding(value)? != binding {
            return None;
        }
        binding.child_by_field_name("value")?
    } else {
        value
    };
    if !matches!(
        call_path(source, clone).as_deref(),
        Some("std::clone::Clone::clone" | "core::clone::Clone::clone")
    ) {
        return None;
    }
    let argument = arguments(clone).next()?;
    (argument.kind() == "identifier" && source.text(argument) == source.text(hit))
        .then_some((clone, [get, read]))
}

fn gets_standard_string<'t>(source: &Source<'t, '_>, get: Node<'t>) -> Option<bool> {
    let path = call_path(source, get)?;
    let map_path = path.strip_suffix("::get")?;
    if !matches!(
        map_path,
        "std::collections::HashMap" | "std::collections::BTreeMap" | "alloc::collections::BTreeMap"
    ) {
        return None;
    }
    let receiver = arguments(get).next()?;
    let map = checked_binding(source, shared_operand(receiver).unwrap_or(receiver))?;
    let mut ty = map.child_by_field_name("type")?;
    if ty.kind() == "reference_type" {
        ty = ty.child_by_field_name("type")?;
    }
    if ty.kind() != "generic_type"
        || source
            .external_path(ty.child_by_field_name("type")?)
            .as_deref()
            != Some(map_path)
    {
        return None;
    }
    let value_type = children(ty.child_by_field_name("type_arguments")?)
        .filter(|node| !is_comment(*node))
        .nth(1)?;
    Some(source.is_owned_string_type(value_type))
}

fn allocated_format<'t>(source: &Source<'t, '_>, write: Node<'t>) -> Option<(Node<'t>, Node<'t>)> {
    if !matches!(
        call_path(source, write).as_deref(),
        Some("std::fmt::Write::write_str" | "core::fmt::Write::write_str")
    ) {
        return None;
    }
    let mut args = arguments(write);
    let writer = string_writer(source, args.next()?)?;
    let formatted = shared_operand(args.next()?)?;
    if formatted.kind() != "macro_invocation"
        || !source.standard_macro(formatted.child_by_field_name("macro")?, &["format"])
    {
        return None;
    }
    let token_tree = children(formatted).find(|node| node.kind() == "token_tree")?;
    let mut tokens = children(token_tree).filter(|node| !is_comment(*node));
    let literal = tokens.next()?;
    let value = tokens.next()?;
    if tokens.next().is_some() || literal.kind() != "string_literal" {
        return None;
    }
    let text = source.text(literal).strip_prefix('"')?.strip_suffix('"')?;
    let (prefix, suffix) = text.split_once("{}")?;
    if prefix.contains(['{', '}']) || suffix.contains(['{', '}']) {
        return None;
    }
    let primitive = value.kind() == "integer_literal"
        || checked_binding(source, value)
            .and_then(|binding| binding.child_by_field_name("type"))
            .and_then(|ty| integral_type(source, ty))
            .is_some();
    primitive.then_some((formatted, writer))
}

fn string_writer<'t>(source: &Source<'t, '_>, receiver: Node<'t>) -> Option<Node<'t>> {
    let (binding, ty) = if receiver.kind() == "reference_expression" {
        if !has_mut(receiver) {
            return None;
        }
        let binding = checked_binding(source, receiver.child_by_field_name("value")?)?;
        (binding, binding.child_by_field_name("type")?)
    } else {
        let binding = checked_binding(source, receiver)?;
        let reference = binding.child_by_field_name("type")?;
        if reference.kind() != "reference_type" || !has_mut(reference) {
            return None;
        }
        (binding, reference.child_by_field_name("type")?)
    };
    source.is_owned_string_type(ty).then_some(binding)
}

fn checked_binding<'t>(source: &Source<'t, '_>, name: Node<'t>) -> Option<Node<'t>> {
    source.declaration(name).filter(|binding| {
        attributes(*binding).next().is_none()
            && !children(*binding).any(|node| node.kind() == "attribute_item")
    })
}

fn shared_operand(node: Node<'_>) -> Option<Node<'_>> {
    if node.kind() != "reference_expression" || has_mut(node) {
        return None;
    }
    node.child_by_field_name("value")
}

fn has_mut(node: Node<'_>) -> bool {
    children(node).any(|part| part.kind() == "mutable_specifier")
}

fn result_expression(mut node: Node<'_>) -> Option<Node<'_>> {
    if node.kind() == "expression_statement" {
        node = node.named_child(0)?;
    }
    if node.kind() == "return_expression" {
        node = children(node).find(|part| !is_comment(*part))?;
    }
    Some(node)
}

#[cfg(test)]
mod tests {
    use super::{CACHE_CLONE, FORMAT_WRITE};
    use crate::analyzers::rust_review::analyze_file;

    fn hits(text: &str, id: &str) -> usize {
        analyze_file("src/lib.rs", text)
            .iter()
            .filter(|finding| finding.source.rule_id.as_deref() == Some(id))
            .count()
    }

    #[test]
    fn proves_a_borrow_only_query_on_a_standard_string_cache_hit() {
        let source = r#"
            use std::{clone::Clone as CopyValue, collections::HashMap as Cache, string::String as Text};
            pub fn length(cache: &Cache<u64, Text>, id: u64) -> usize {
                if let Some(hit) = Cache::get(cache, &id) {
                    let cloned = CopyValue::clone(hit);
                    return Text::len(&cloned);
                }
                0
            }
        "#;
        assert_eq!(hits(source, CACHE_CLONE.id), 1);
        assert_eq!(
            hits(&source.replace(
                "let cloned = CopyValue::clone(hit);\n                    return Text::len(&cloned);",
                "return Text::len(&CopyValue::clone(hit));"
            ), CACHE_CLONE.id),
            1,
        );
        for control in [
            source.replace("Text::len(&cloned)", "Text::len(hit)"),
            source.replace("return Text::len(&cloned);", "store(cloned); return 1;"),
            source.replace("Cache::get", "custom::get"),
            source.replace("Cache<u64, Text>", "Cache<u64, Custom>"),
            source.replace("CopyValue::clone", "custom::clone"),
            source.replace(
                "return Text::len(&cloned);",
                "observe(&cloned); return Text::len(&cloned);",
            ),
        ] {
            assert_eq!(hits(&control, CACHE_CLONE.id), 0, "{control}");
        }
    }

    #[test]
    fn verifies_the_reused_string_sink_and_primitive_formatting() {
        let source = r#"
            use std::{fmt::{Result, Write}, string::String as Text};
            pub fn append(writer: &mut Text, id: u64) -> Result {
                Write::write_str(writer, &format!("id={}", id))
            }
        "#;
        assert_eq!(hits(source, FORMAT_WRITE.id), 1);
        assert_eq!(
            hits(&source.replace(", id))", ", 12_u64))"), FORMAT_WRITE.id),
            1,
        );
        for control in [
            source.replace("Write::write_str", "custom::write_str"),
            source.replace("writer: &mut Text", "writer: &mut impl Write"),
            source.replace("id: u64", "id: Custom"),
            source.replace("id={}", "id={{}}"),
            source.replace("id={}", "id={:?}"),
            source.replace("format!", "custom::format!"),
            source.replace("&format!(\"id={}\", id)", "already_borrowed"),
        ] {
            assert_eq!(hits(&control, FORMAT_WRITE.id), 0, "{control}");
        }
    }
}
