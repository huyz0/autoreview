use autoreview_schema::Severity;
use tree_sitter::Node;

use super::basics::call_path;
use super::syntax::{
    arguments, attributes, byte_slice_method, children, is_comment, only_expression, preceding,
    Source,
};
use super::{Review, RustReviewRule};

pub(super) const RULE: RustReviewRule = RustReviewRule {
    id: "rust-read-converts-retryable-error-to-eof",
    category: "correctness",
    severity: Severity::Medium,
    semantic: false,
    title: "Read maps a retryable I/O error to zero bytes",
    message: "For this nonempty read, the zero-byte success can be interpreted as EOF. Preserve the WouldBlock or Interrupted error, or retry according to the reader's I/O contract.",
    reference: "https://doc.rust-lang.org/std/io/trait.Read.html#tymethod.read",
    cwe: None,
};

pub(super) fn check<'t>(review: &mut Review<'t, '_>, node: Node<'t>) {
    if node.kind() != "match_expression" {
        return;
    }
    let Some((read, empty)) = checked_read(&review.source, node) else {
        return;
    };
    let Some(arms) = node.child_by_field_name("body") else {
        return;
    };
    for arm in children(arms).filter(|node| node.kind() == "match_arm") {
        if let Some((zero, condition)) = eof_arm(&review.source, arm) {
            review.report_related(&RULE, zero, &[condition, read, empty]);
        }
    }
}

fn checked_read<'t>(source: &Source<'t, '_>, matcher: Node<'t>) -> Option<(Node<'t>, Node<'t>)> {
    let statement = matcher
        .parent()
        .filter(|node| node.kind() == "expression_statement")
        .unwrap_or(matcher);
    if source.text(statement).trim_end().ends_with(';')
        || std::iter::successors(statement.next_named_sibling(), |node| {
            node.next_named_sibling()
        })
        .any(|node| !is_comment(node))
    {
        return None;
    }
    let block = statement.parent()?;
    let function = block.parent()?;
    let implementation = function.parent()?.parent()?;
    if function.kind() != "function_item"
        || function.child_by_field_name("body")? != block
        || source.text(function.child_by_field_name("name")?) != "read"
        || implementation.kind() != "impl_item"
        || source
            .external_path(implementation.child_by_field_name("trait")?)
            .as_deref()
            != Some("std::io::Read")
    {
        return None;
    }
    let read = matcher.child_by_field_name("value")?;
    if call_path(source, read).as_deref() != Some("std::io::Read::read") {
        return None;
    }
    let buffer = source.declaration(arguments(read).nth(1)?)?;
    if buffer.kind() != "parameter"
        || attributes(buffer).next().is_some()
        || children(buffer)
            .any(|node| matches!(node.kind(), "attribute_item" | "mutable_specifier"))
    {
        return None;
    }
    let earlier = preceding(statement)?;
    if attributes(earlier).next().is_some()
        || children(earlier).any(|node| node.kind() == "attribute_item")
    {
        return None;
    }
    let guard = if earlier.kind() == "expression_statement" {
        earlier.named_child(0)?
    } else {
        earlier
    };
    if guard.kind() != "if_expression" || guard.child_by_field_name("alternative").is_some() {
        return None;
    }
    let empty_test = guard.child_by_field_name("condition")?;
    if !byte_slice_method(source, empty_test, "is_empty")
        || source.declaration(arguments(empty_test).next()?)? != buffer
    {
        return None;
    }
    let consequence = guard.child_by_field_name("consequence")?;
    let first = children(consequence).find(|node| !is_comment(*node))?;
    let first = if first.kind() == "expression_statement" {
        first.named_child(0)?
    } else {
        first
    };
    let zero = only_expression(consequence)?;
    (first.kind() == "return_expression" && is_zero_success(source, zero)).then_some((read, guard))
}

fn eof_arm<'t>(source: &Source<'t, '_>, arm: Node<'t>) -> Option<(Node<'t>, Node<'t>)> {
    let pattern = arm.child_by_field_name("pattern")?;
    let condition = pattern.child_by_field_name("condition")?;
    if condition.kind() != "binary_expression"
        || condition.child_by_field_name("operator")?.kind() != "=="
    {
        return None;
    }
    let error = children(pattern).find(|node| node.kind() == "tuple_struct_pattern")?;
    let variant = error.child_by_field_name("type")?;
    if !standard_result_variant(source, variant, "Err") {
        return None;
    }
    let mut bindings = children(error).filter(|node| *node != variant && !is_comment(*node));
    let binding = bindings.next()?;
    if binding.kind() != "identifier" || bindings.next().is_some() {
        return None;
    }
    let mut kind = condition.child_by_field_name("left")?;
    let mut expected = condition.child_by_field_name("right")?;
    if kind.kind() != "call_expression" {
        std::mem::swap(&mut kind, &mut expected);
    }
    if call_path(source, kind).as_deref() != Some("std::io::Error::kind")
        || !matches!(
            source.external_path(expected).as_deref(),
            Some("std::io::ErrorKind::WouldBlock" | "std::io::ErrorKind::Interrupted")
        )
    {
        return None;
    }
    let borrow = arguments(kind).next()?;
    let operand = borrow.child_by_field_name("value")?;
    if borrow.kind() != "reference_expression"
        || operand.kind() != "identifier"
        || source.text(operand) != source.text(binding)
    {
        return None;
    }
    let result = arm.child_by_field_name("value")?;
    is_zero_success(source, result).then_some((result, condition))
}

fn is_zero_success<'t>(source: &Source<'t, '_>, value: Node<'t>) -> bool {
    if value.kind() != "call_expression" {
        return false;
    }
    value
        .child_by_field_name("function")
        .is_some_and(|constructor| standard_result_variant(source, constructor, "Ok"))
        && arguments(value).next().is_some_and(|size| {
            size.kind() == "integer_literal"
                && matches!(source.text(size), "0" | "0usize" | "0_usize")
        })
}

fn standard_result_variant<'t>(source: &Source<'t, '_>, node: Node<'t>, variant: &str) -> bool {
    if source.unshadowed_prelude(node, variant) && source.declaration(node).is_none() {
        return true;
    }
    let path = source.external_path(node);
    path.as_deref().is_some_and(|path| {
        path.strip_prefix("std::result::Result::")
            .or_else(|| path.strip_prefix("core::result::Result::"))
            == Some(variant)
    })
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
    fn proves_a_nonempty_read_converts_retryable_errors_to_zero() {
        let source = r#"
            use std::io::{Result, Error, ErrorKind, Read as Reader};
            struct Wrapped<T>(T);
            impl<T: Reader> Reader for Wrapped<T> {
                fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
                    if <[u8]>::is_empty(buf) { return Ok(0); }
                    match Reader::read(&mut self.0, buf) {
                        Err(err) if Error::kind(&err) == ErrorKind::WouldBlock => Ok(0),
                        result => result,
                    }
                }
            }
        "#;
        assert_eq!(hits(source), 1);
        assert_eq!(hits(&source.replace("WouldBlock", "Interrupted")), 1);
        for control in [
            source.replace("=> Ok(0)", "=> Err(err)"),
            source.replace("=> Ok(0)", "=> Ok(1)"),
            source.replace("result => result,\n                    }", "result => result,\n                    }; Ok(1)"),
            source.replace("WouldBlock", "UnexpectedEof"),
            source.replace("buf: &mut [u8]", "mut buf: &mut [u8]"),
            source.replace("if <[u8]>", "#[cfg(any())] if <[u8]>"),
            source.replace("if <[u8]>::is_empty(buf) { return Ok(0); }", ""),
            source.replace(
                "Reader::read(&mut self.0, buf)",
                "Reader::read(&mut self.0, other)",
            ),
            source.replace("Error::kind", "custom::kind"),
            source.replace("Reader for Wrapped", "custom::Reader for Wrapped"),
            source.replace(
                "if <[u8]>::is_empty(buf) { return Ok(0); }",
                "let Ok = |_: usize| std::result::Result::Ok(1); if <[u8]>::is_empty(buf) { return std::result::Result::Ok(0); }",
            ),
        ] {
            assert_eq!(hits(&control), 0, "{control}");
        }
    }
}
