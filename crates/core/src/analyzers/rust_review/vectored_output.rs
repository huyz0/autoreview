use autoreview_schema::Severity;
use tree_sitter::Node;

use super::basics::call_path;
use super::syntax::{
    ancestors, arguments, attributes, children, is_comment, is_execution_boundary, Source,
};
use super::{Review, RustReviewRule};

pub(super) const RULE: RustReviewRule = RustReviewRule {
    id: "rust-loop-flattens-byte-slices-before-tcp-write",
    category: "performance",
    severity: Severity::Low,
    semantic: false,
    title: "Loop flattens byte slices before a TCP write",
    message: "This write copies the slices into an owned buffer on each nonempty batch. The Linux TCP stream supports vectored writes with borrowed slices. Preserve ordering and account for short writes if using write_vectored.",
    reference: "https://doc.rust-lang.org/std/io/trait.Write.html#method.write_vectored",
    cwe: None,
};

pub(super) fn check<'t>(review: &mut Review<'t, '_>, node: Node<'t>) {
    if node.kind() != "call_expression" {
        return;
    }
    if let Some((concat, repeat, target)) = flatten_before_write(&review.source, node) {
        review.report_related(&RULE, concat, &[node, repeat, target]);
    }
}

fn flatten_before_write<'t>(
    source: &Source<'t, '_>,
    call: Node<'t>,
) -> Option<(Node<'t>, Node<'t>, Node<'t>)> {
    if call_path(source, call).as_deref() != Some("std::io::Write::write_all") {
        return None;
    }
    let repeat = ancestors(call)
        .find(|node| is_execution_boundary(*node) || node.kind() == "for_expression")?;
    if repeat.kind() != "for_expression"
        || !repeat
            .child_by_field_name("body")?
            .byte_range()
            .contains(&call.start_byte())
    {
        return None;
    }
    let target = ancestors(repeat).flat_map(attributes).find(|attribute| {
        source
            .text(*attribute)
            .strip_prefix("cfg(")
            .and_then(|condition| condition.strip_suffix(')'))
            .and_then(|condition| condition.split_once('='))
            .is_some_and(|(key, value)| key.trim() == "target_os" && value.trim() == "\"linux\"")
    })?;

    let mut args = arguments(call);
    let stream = source.declaration(args.next()?)?;
    let reference = stream.child_by_field_name("type")?;
    if stream.kind() != "parameter"
        || attributes(stream).next().is_some()
        || reference.kind() != "reference_type"
        || !children(reference).any(|node| node.kind() == "mutable_specifier")
        || source
            .external_path(reference.child_by_field_name("type")?)
            .as_deref()
            != Some("std::net::TcpStream")
    {
        return None;
    }
    let borrowed = args.next()?;
    if borrowed.kind() != "reference_expression" {
        return None;
    }
    let concat = borrowed.child_by_field_name("value")?;
    let function = concat.child_by_field_name("function")?;
    let path = function.child_by_field_name("path")?;
    let slice = path.named_child(0)?;
    let inner = slice.child_by_field_name("element")?;
    if path.kind() != "bracketed_type"
        || slice.kind() != "array_type"
        || slice.child_by_field_name("length").is_some()
        || source.text(function.child_by_field_name("name")?) != "concat"
        || !is_shared_byte_slice(source, inner)
    {
        return None;
    }
    let mut concat_arguments = arguments(concat);
    let array_ref = concat_arguments.next()?;
    let array = array_ref.child_by_field_name("value")?;
    if concat_arguments.next().is_some()
        || array_ref.kind() != "reference_expression"
        || array.kind() != "array_expression"
        || array.child_by_field_name("length").is_some()
    {
        return None;
    }
    let slices = children(array)
        .filter(|node| !is_comment(*node))
        .collect::<Vec<_>>();
    (slices.len() >= 2
        && slices.into_iter().all(|slice| {
            let Some(parameter) = source.declaration(slice) else {
                return false;
            };
            parameter.kind() == "parameter"
                && attributes(parameter).next().is_none()
                && parameter
                    .child_by_field_name("type")
                    .is_some_and(|ty| is_shared_byte_slice(source, ty))
        }))
    .then_some((concat, repeat, target))
}

fn is_shared_byte_slice(source: &Source<'_, '_>, reference: Node<'_>) -> bool {
    let Some(ty) = reference.child_by_field_name("type") else {
        return false;
    };
    reference.kind() == "reference_type"
        && !children(reference).any(|node| node.kind() == "mutable_specifier")
        && ty.kind() == "array_type"
        && ty.child_by_field_name("length").is_none()
        && ty
            .child_by_field_name("element")
            .is_some_and(|element| source.unshadowed_primitive(element, "u8"))
}

#[cfg(test)]
mod tests {
    use super::RULE;
    use crate::analyzers::rust_review::analyze_file;

    fn hits(text: &str) -> usize {
        analyze_file("src/lib.rs", text)
            .iter()
            .filter(|finding| finding.source.rule_id.as_deref() == Some(RULE.id))
            .count()
    }

    #[test]
    fn matches_only_typed_slice_concat_in_a_linux_tcp_loop() {
        let source = r#"
            use std::{io::{self, Write}, net::TcpStream};
            #[cfg(target_os = "linux")]
            fn send(stream: &mut TcpStream, header: &[u8], body: &[u8], times: usize) -> io::Result<()> {
                for _ in 0..times {
                    Write::write_all(stream, &<[&[u8]]>::concat(&[header, body]))?;
                }
                Ok(())
            }
        "#;
        assert_eq!(hits(source), 1);
        for control in [
            source.replace("&<[&[u8]]>::concat(&[header, body])", "body"),
            source.replace("[header, body]", "[header; 2]"),
            source.replace("TcpStream", "OtherStream"),
            source.replace("Write::write_all", "custom::write_all"),
            source.replace("target_os = \"linux\"", "unix"),
            source.replace("for _ in 0..times", ""),
            source.replace("linux", "li nux"),
            source.replace(
                "&<[&[u8]]>::concat(&[header, body])",
                "&[header, body].concat()",
            ),
            source.replace(
                "&<[&[u8]]>::concat(&[header, body])",
                "&<[&[u8]]>::concat(&[header, make_body()])",
            ),
        ] {
            assert_eq!(hits(&control), 0, "{control}");
        }
    }
}
