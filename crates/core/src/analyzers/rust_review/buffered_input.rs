use autoreview_schema::Severity;
use tree_sitter::Node;

use super::syntax::{
    arguments, attributes, children, direct_result_call, is_comment, method_call, only_expression,
    Source,
};
use super::{Review, RustReviewRule};

pub(super) const DISCARD: RustReviewRule = RustReviewRule {
    id: "rust-bufreader-discards-buffered-input",
    category: "correctness",
    severity: Severity::High,
    semantic: false,
    title: "BufReader handoff discards unread input",
    message: "This branch proves the reader has unread buffered bytes. into_inner discards those bytes. Continue reading through the BufReader or explicitly preserve its unread bytes during the handoff.",
    reference: "https://doc.rust-lang.org/std/io/struct.BufReader.html#method.into_inner",
    cwe: None,
};

pub(super) const BYPASS: RustReviewRule = RustReviewRule {
    id: "rust-bufreader-raw-read-bypasses-buffer",
    category: "correctness",
    severity: Severity::High,
    semantic: false,
    title: "Raw stream read bypasses unread BufReader input",
    message: "This branch proves the BufReader has unread bytes. Reading its inner stream directly skips those bytes. Read through the BufReader instead.",
    reference: "https://doc.rust-lang.org/std/io/struct.BufReader.html#method.get_mut",
    cwe: None,
};

pub(super) const OVERCONSUME: RustReviewRule = RustReviewRule {
    id: "rust-bufread-consumes-beyond-buffer",
    category: "correctness",
    severity: Severity::Medium,
    semantic: false,
    title: "BufRead consume exceeds the available input",
    message: "This branch bounds the bytes returned by fill_buf below the count passed to consume. Consume only the bytes processed from that buffer.",
    reference: "https://doc.rust-lang.org/std/io/trait.BufRead.html#tymethod.consume",
    cwe: None,
};

pub(super) fn check<'t>(review: &mut Review<'t, '_>, node: Node<'t>) {
    if node.kind() != "if_expression" {
        return;
    }
    let Some(condition) = node.child_by_field_name("condition") else {
        return;
    };
    let Some(body) = node.child_by_field_name("consequence") else {
        return;
    };
    let Some(action) = only_expression(body) else {
        return;
    };

    if let Some(binding) = fresh_nonempty_reader(&review.source, node, condition) {
        if let Some(anchor) = discard(&review.source, binding, action) {
            review.report_related(&DISCARD, anchor, &[condition, binding]);
        }
        if let Some(anchor) = bypass(&review.source, binding, action) {
            review.report_related(&BYPASS, anchor, &[condition, binding]);
        }
    }
    if let Some(anchor) = overconsume(&review.source, condition, action) {
        review.report_related(&OVERCONSUME, anchor, &[condition]);
    }
}

fn fresh_nonempty_reader<'t>(
    source: &Source<'t, '_>,
    branch: Node<'t>,
    condition: Node<'t>,
) -> Option<Node<'t>> {
    if condition.kind() != "unary_expression" || condition.child(0)?.kind() != "!" {
        return None;
    }
    let (fill, test) = method_call(condition.named_child(0)?)?;
    if source.text(test) != "is_empty" {
        return None;
    }
    let binding = fill_binding(source, fill)?;

    let statement = branch
        .parent()
        .filter(|parent| parent.kind() == "expression_statement")
        .unwrap_or(branch);
    // Require a freshly constructed local so intervening code cannot change
    // which object is in the binding or install an alias to it.
    let preceding = std::iter::successors(statement.prev_named_sibling(), |node| {
        node.prev_named_sibling()
    })
    .find(|node| !is_comment(*node))?;
    if preceding != binding || attributes(binding).next().is_some() {
        return None;
    }
    let initializer = binding.child_by_field_name("value")?;
    let constructor = initializer.child_by_field_name("function")?;
    matches!(
        source.external_path(constructor).as_deref(),
        Some("std::io::BufReader::new" | "std::io::BufReader::with_capacity")
    )
    .then_some(binding)
}

fn discard<'t>(
    source: &Source<'t, '_>,
    binding: Node<'t>,
    mut action: Node<'t>,
) -> Option<Node<'t>> {
    if action
        .child_by_field_name("function")
        .is_some_and(|function| function.kind() == "identifier" && source.text(function) == "Ok")
    {
        let mut args = arguments(action);
        action = args.next()?;
        if args.next().is_some() {
            return None;
        }
    }
    let (receiver, method) = method_call(action)?;
    (source.text(method) == "into_inner"
        && arguments(action).next().is_none()
        && source.local_binding(receiver) == Some(binding))
    .then_some(action)
}

fn bypass<'t>(source: &Source<'t, '_>, binding: Node<'t>, action: Node<'t>) -> Option<Node<'t>> {
    let read = direct_result_call(source, action).unwrap_or(action);
    let function = read.child_by_field_name("function")?;
    if !matches!(
        source.external_path(function).as_deref(),
        Some("std::io::Read::read_to_end" | "std::io::Read::read_to_string")
    ) {
        return None;
    }
    let inner = arguments(read).next()?;
    let (reader, get_mut) = method_call(inner)?;
    (source.text(get_mut) == "get_mut"
        && arguments(inner).next().is_none()
        && source.local_binding(reader) == Some(binding))
    .then_some(read)
}

fn overconsume<'t>(
    source: &Source<'t, '_>,
    condition: Node<'t>,
    action: Node<'t>,
) -> Option<Node<'t>> {
    if condition.kind() != "binary_expression" {
        return None;
    }
    let left = condition.child_by_field_name("left")?;
    let right = condition.child_by_field_name("right")?;
    let operator = condition.child_by_field_name("operator")?;
    let (fill, method) = method_call(left)?;
    if source.text(method) != "len" {
        return None;
    }
    // For < N the largest possible slice is N - 1. For <= N and
    // == N it is N. A zero-exclusive bound has no reachable branch.
    let bound = decimal(source, right)?;
    let max = match source.text(operator) {
        "<" => bound.checked_sub(1)?,
        "<=" | "==" => bound,
        _ => return None,
    };
    let binding = fill_binding(source, fill)?;
    let function = action.child_by_field_name("function")?;
    if source.external_path(function).as_deref() != Some("std::io::BufRead::consume") {
        return None;
    }
    let mut args = arguments(action);
    if mut_ref_binding(source, args.next()?) != Some(binding) {
        return None;
    }
    (decimal(source, args.next()?)? > max && args.next().is_none()).then_some(action)
}

fn decimal(source: &Source<'_, '_>, node: Node<'_>) -> Option<u64> {
    if node.kind() != "integer_literal" {
        return None;
    }
    let text = source
        .text(node)
        .strip_suffix("usize")
        .unwrap_or(source.text(node));
    // Keep the proof portable even for embedded targets with 16-bit usize.
    text.replace('_', "").parse::<u16>().ok().map(u64::from)
}

fn fill_binding<'t>(source: &Source<'t, '_>, result: Node<'t>) -> Option<Node<'t>> {
    let fill = direct_result_call(source, result)?;
    let function = fill.child_by_field_name("function")?;
    if source.external_path(function).as_deref() != Some("std::io::BufRead::fill_buf") {
        return None;
    }
    let mut args = arguments(fill);
    let binding = mut_ref_binding(source, args.next()?)?;
    args.next().is_none().then_some(binding)
}

fn mut_ref_binding<'t>(source: &Source<'t, '_>, reference: Node<'t>) -> Option<Node<'t>> {
    if reference.kind() != "reference_expression"
        || !children(reference).any(|part| part.kind() == "mutable_specifier")
    {
        return None;
    }
    source.local_binding(reference.child_by_field_name("value")?)
}

#[cfg(test)]
mod tests {
    use super::{BYPASS, DISCARD, OVERCONSUME};
    use crate::analyzers::rust_review::analyze_file;

    fn hits(text: &str, id: &str) -> usize {
        analyze_file("src/lib.rs", text)
            .iter()
            .filter(|finding| finding.source.rule_id.as_deref() == Some(id))
            .count()
    }

    #[test]
    fn discards_a_fresh_readers_confirmed_unread_bytes() {
        let source = r#"
            use std::io::{BufRead as ReadBuffer, BufReader as Reader, Read, Result};
            fn handoff(input: impl Read) -> Result<impl Read> {
                let mut reader = Reader::with_capacity(32, input);
                if !ReadBuffer::fill_buf(&mut reader)?.is_empty() {
                    return Ok(reader.into_inner());
                }
                Ok(reader.into_inner())
            }
        "#;
        assert_eq!(hits(source, DISCARD.id), 1);
        for control in [
            source.replace("!ReadBuffer", "ReadBuffer"),
            source.replace(
                "return Ok(reader.into_inner());",
                "std::io::copy(&mut reader, &mut std::io::sink())?; return Ok(reader.into_inner());",
            ),
            source.replace("if !ReadBuffer", "let _ = reader.buffer(); if !ReadBuffer"),
            source.replace(
                "return Ok(reader.into_inner());",
                "ReadBuffer::consume(&mut reader, 1); return Ok(reader.into_inner());",
            ),
            source.replace("std::io::{", "crate::custom::{"),
        ] {
            assert_eq!(hits(&control, DISCARD.id), 0, "{control}");
        }
    }

    #[test]
    fn ignores_a_conditionally_compiled_reader_binding() {
        let source = r#"
            use std::io::{BufRead, BufReader, Cursor, Result};
            fn handoff(input: &[u8]) -> Result<&[u8]> {
                let mut reader = Cursor::new(input);
                #[cfg(any())]
                let mut reader = BufReader::new(input);

                if !BufRead::fill_buf(&mut reader)?.is_empty() {
                    return Ok(reader.into_inner());
                }
                Ok(reader.into_inner())
            }
        "#;
        assert_eq!(hits(source, DISCARD.id), 0);
    }

    #[test]
    fn raw_remainder_read_bypasses_confirmed_unread_bytes() {
        let source = r#"
            use std::io::{BufRead, BufReader, Read, Result};
            fn remainder(input: impl Read, out: &mut Vec<u8>) -> Result<()> {
                let mut reader = BufReader::new(input);
                if !BufRead::fill_buf(&mut reader)?.is_empty() {
                    Read::read_to_end(reader.get_mut(), out)?;
                }
                Ok(())
            }
        "#;
        assert_eq!(hits(source, BYPASS.id), 1);
        for control in [
            source.replace("reader.get_mut()", "&mut reader"),
            source.replace("!BufRead", "BufRead"),
            source.replace("Read::read_to_end", "custom::read_to_end"),
            source.replace(
                "Read::read_to_end",
                "BufRead::consume(&mut reader, 1); Read::read_to_end",
            ),
        ] {
            assert_eq!(hits(&control, BYPASS.id), 0, "{control}");
        }
    }

    #[test]
    fn matches_consume_only_when_its_reader_has_a_proven_smaller_buffer() {
        let source = r#"
            use std::io::{BufRead, BufReader, Read, Result};
            fn skip(input: impl Read) -> Result<()> {
                let mut reader = BufReader::new(input);
                let mut other = BufReader::new(&b"x"[..]);
                if BufRead::fill_buf(&mut reader)?.len() <= 1 {
                    BufRead::consume(&mut reader, 2);
                }
                Ok(())
            }
        "#;
        assert_eq!(hits(source, OVERCONSUME.id), 1);
        assert_eq!(hits(&source.replace("<= 1", "< 2"), OVERCONSUME.id), 1);
        assert_eq!(hits(&source.replace("<= 1", "== 1"), OVERCONSUME.id), 1);
        for control in [
            source.replace("<= 1", ">= 1"),
            source.replace("<= 1", "< 0"),
            source.replace("reader, 2", "reader, 1"),
            source.replace("reader, 2", "other, 2"),
            source.replace("std::io::{", "crate::custom::{"),
            source.replace(
                "BufRead::consume",
                "let _ = BufRead::fill_buf(&mut reader)?; BufRead::consume",
            ),
        ] {
            assert_eq!(hits(&control, OVERCONSUME.id), 0, "{control}");
        }
    }
}
