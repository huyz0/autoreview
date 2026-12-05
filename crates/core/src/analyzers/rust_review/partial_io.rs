use autoreview_schema::Severity;
use tree_sitter::Node;

use super::basics::call_path;
use super::syntax::{
    arguments, attributes, borrowed_binding, byte_slice_method, children, is_comment,
    only_expression, preceding, try_operand, Source,
};
use super::{Review, RustReviewRule};

pub(super) const REPEATED_PREFIX: RustReviewRule = RustReviewRule {
    id: "rust-short-write-retries-written-prefix",
    category: "correctness",
    severity: Severity::Medium,
    semantic: false,
    title: "Short-write retry sends the already written prefix",
    message: "This branch proves that the writer accepted a nonempty prefix. The retry sends the entire slice to the same writer. Resume at the number of bytes already written.",
    reference: "https://doc.rust-lang.org/std/io/trait.Write.html#tymethod.write",
    cwe: None,
};

pub(super) const FULL_BUFFER: RustReviewRule = RustReviewRule {
    id: "rust-full-input-buffer-retries-empty-read",
    category: "correctness",
    severity: Severity::Medium,
    semantic: false,
    title: "Full input buffer retries a read with no space",
    message: "The read targeted an empty suffix of the full buffer. Continuing leaves the same buffer and offset for the next iteration. Consume buffered bytes, grow the buffer, or reject an oversized frame.",
    reference: "https://doc.rust-lang.org/std/io/trait.Read.html#tymethod.read",
    cwe: None,
};

pub(super) const PARTIAL_FRAME: RustReviewRule = RustReviewRule {
    id: "rust-partial-input-frame-reports-clean-eof",
    category: "correctness",
    severity: Severity::Medium,
    semantic: false,
    title: "EOF discards a partially filled input frame",
    message: "The normal frame path returns a filled buffer, but this EOF branch has already accumulated part of a frame and returns clean completion. Preserve the partial bytes or return a truncation error.",
    reference: "https://doc.rust-lang.org/std/io/trait.Read.html#method.read_exact",
    cwe: None,
};

pub(super) fn check<'t>(review: &mut Review<'t, '_>, branch: Node<'t>) {
    if branch.kind() != "if_expression" {
        return;
    }
    let Some(io) = guarded_io(branch) else {
        return;
    };
    let source = &review.source;
    let GuardedIo {
        binding,
        call,
        guard,
        action,
    } = io;
    match call_path(source, call).as_deref() {
        Some("std::io::Write::write") => {
            if let Some(retry) = repeated_prefix(source, binding, call, guard, action) {
                review.report_related(&REPEATED_PREFIX, retry, &[call, guard]);
            }
        }
        Some("std::io::Read::read") => {
            if let Some(loop_node) = full_buffer(source, branch, &io) {
                review.report_related(&FULL_BUFFER, action, &[call, guard, loop_node]);
            } else if let Some(done) = partial_frame(source, branch, &io) {
                review.report_related(&PARTIAL_FRAME, action, &[call, guard, done]);
            }
        }
        _ => {}
    }
}

struct GuardedIo<'t> {
    binding: Node<'t>,
    call: Node<'t>,
    guard: Node<'t>,
    action: Node<'t>,
}

fn guarded_io(branch: Node<'_>) -> Option<GuardedIo<'_>> {
    let statement = branch
        .parent()
        .filter(|node| node.kind() == "expression_statement")
        .unwrap_or(branch);
    let binding = preceding(statement)?;
    if binding.kind() != "let_declaration" || attributes(binding).next().is_some() {
        return None;
    }
    let call = try_operand(binding.child_by_field_name("value")?)?;
    let guard = branch.child_by_field_name("condition")?;
    let action = only_expression(branch.child_by_field_name("consequence")?)?;
    Some(GuardedIo {
        binding,
        call,
        guard,
        action,
    })
}

fn repeated_prefix<'t>(
    source: &Source<'t, '_>,
    count: Node<'t>,
    write: Node<'t>,
    guard: Node<'t>,
    action: Node<'t>,
) -> Option<Node<'t>> {
    let mut operands = arguments(write);
    let writer = writer_binding(source, operands.next()?)?;
    let payload = slice_parameter(source, operands.next()?, false)?;
    let (positive, within) = count_checks(source, guard, count, ">")?;
    if !is_zero(source, positive) || slice_length(source, within, "<", count, payload).is_none() {
        return None;
    }

    let retry = try_operand(action).unwrap_or(action);
    if !matches!(
        call_path(source, retry).as_deref(),
        Some("std::io::Write::write_all" | "std::io::Write::write")
    ) {
        return None;
    }
    let mut operands = arguments(retry);
    (writer_binding(source, operands.next()?)? == writer
        && source.declaration(operands.next()?)? == payload)
        .then_some(retry)
}

fn full_buffer<'t>(
    source: &Source<'t, '_>,
    branch: Node<'t>,
    io: &GuardedIo<'t>,
) -> Option<Node<'t>> {
    let GuardedIo {
        binding: count,
        call: read,
        guard,
        action,
    } = *io;
    if action.kind() != "continue_expression" || source.text(action).trim() != "continue" {
        return None;
    }
    let loop_node = read_loop(count, branch)?;
    let (payload, filled) = read_suffix(source, read)?;
    let (empty, at_capacity) = count_checks(source, guard, count, "==")?;
    if !is_zero(source, empty) {
        return None;
    }
    slice_length(source, at_capacity, "==", filled, payload)?;
    Some(loop_node)
}

fn partial_frame<'t>(
    source: &Source<'t, '_>,
    branch: Node<'t>,
    io: &GuardedIo<'t>,
) -> Option<Node<'t>> {
    let GuardedIo {
        binding: count,
        call: read,
        guard,
        action,
    } = *io;
    read_loop(count, branch)?;
    let (payload, filled) = read_suffix(source, read)?;
    let (checks, within) = operands(guard, "&&")?;
    let (zero_read, positive_fill) = operands(checks, "&&")?;
    if !is_zero(source, compared_to(source, zero_read, "==", count)?)
        || !is_zero(source, compared_to(source, positive_fill, ">", filled)?)
        || !option_return(source, branch, action, None)
    {
        return None;
    }
    slice_length(source, within, "<", filled, payload)?;

    let statement = branch
        .parent()
        .filter(|node| node.kind() == "expression_statement")
        .unwrap_or(branch);
    let update = following(statement)?;
    if update.kind() != "expression_statement" {
        return None;
    }
    let update_value = update.named_child(0)?;
    if update_value.kind() != "compound_assignment_expr"
        || update_value.child_by_field_name("operator")?.kind() != "+="
        || source.declaration(update_value.child_by_field_name("left")?)? != filled
        || source.declaration(update_value.child_by_field_name("right")?)? != count
        || attributes(update).next().is_some()
    {
        return None;
    }
    let done = following(update)?;
    let done = if done.kind() == "expression_statement" {
        done.named_child(0)?
    } else {
        done
    };
    if done.kind() != "if_expression" || done.child_by_field_name("alternative").is_some() {
        return None;
    }
    let finish = done.child_by_field_name("condition")?;
    slice_length(source, finish, "==", filled, payload)?;
    let result = only_expression(done.child_by_field_name("consequence")?)?;
    option_return(source, done, result, Some(filled)).then_some(done)
}

fn option_return<'t>(
    source: &Source<'t, '_>,
    branch: Node<'t>,
    result: Node<'t>,
    expected: Option<Node<'t>>,
) -> bool {
    let Some(body) = branch.child_by_field_name("consequence") else {
        return false;
    };
    let Some(statement) = children(body).find(|node| !is_comment(*node)) else {
        return false;
    };
    let statement = if statement.kind() == "expression_statement" {
        statement.named_child(0).unwrap_or(statement)
    } else {
        statement
    };
    if statement.kind() != "return_expression"
        || result.kind() != "call_expression"
        || !result
            .child_by_field_name("function")
            .is_some_and(|func| prelude_value(source, func, "Ok"))
    {
        return false;
    }
    let Some(value) = arguments(result).next() else {
        return false;
    };
    if let Some(binding) = expected {
        value.kind() == "call_expression"
            && value
                .child_by_field_name("function")
                .is_some_and(|func| prelude_value(source, func, "Some"))
            && arguments(value)
                .next()
                .and_then(|value| source.declaration(value))
                == Some(binding)
    } else {
        prelude_value(source, value, "None")
    }
}

fn prelude_value<'t>(source: &Source<'t, '_>, value: Node<'t>, name: &str) -> bool {
    source.unshadowed_prelude(value, name) && source.declaration(value).is_none()
}

fn following(node: Node<'_>) -> Option<Node<'_>> {
    std::iter::successors(node.next_named_sibling(), |node| node.next_named_sibling())
        .find(|node| !is_comment(*node))
}

fn read_loop<'t>(count: Node<'t>, branch: Node<'t>) -> Option<Node<'t>> {
    let body = count.parent()?;
    let owner = body.parent()?;
    (owner.kind() == "loop_expression"
        && owner.child_by_field_name("body")? == body
        && children(body).find(|node| !is_comment(*node))? == count
        && branch.child_by_field_name("alternative").is_none())
    .then_some(owner)
}

fn read_suffix<'t>(source: &Source<'t, '_>, read: Node<'t>) -> Option<(Node<'t>, Node<'t>)> {
    let mut args = arguments(read);
    writer_binding(source, args.next()?)?;
    let buffer = args.next()?;
    if buffer.kind() != "reference_expression"
        || !children(buffer).any(|node| node.kind() == "mutable_specifier")
    {
        return None;
    }
    let index = buffer.child_by_field_name("value")?;
    if index.kind() != "index_expression" {
        return None;
    }
    let mut indexed = children(index).filter(|node| !is_comment(*node));
    let payload = slice_parameter(source, indexed.next()?, true)?;
    let suffix = indexed.next()?;
    let offset = children(suffix).find(|node| !is_comment(*node))?;
    if suffix.kind() != "range_expression"
        || children(suffix).filter(|node| !is_comment(*node)).count() != 1
        || !source.text(suffix).trim_end().ends_with("..")
    {
        return None;
    }
    let filled = source.declaration(offset)?;
    Some((payload, filled))
}

fn count_checks<'t>(
    source: &Source<'t, '_>,
    guard: Node<'t>,
    count: Node<'t>,
    operator: &str,
) -> Option<(Node<'t>, Node<'t>)> {
    let (first, second) = operands(guard, "&&")?;
    if let Some(bound) =
        compared_to(source, first, operator, count).filter(|node| is_zero(source, *node))
    {
        return Some((bound, second));
    }
    let bound = compared_to(source, second, operator, count)?;
    Some((bound, first))
}

fn compared_to<'t>(
    source: &Source<'t, '_>,
    comparison: Node<'t>,
    operator: &str,
    binding: Node<'t>,
) -> Option<Node<'t>> {
    if let Some((left, right)) = operands(comparison, operator) {
        if source.declaration(left) == Some(binding) {
            return Some(right);
        }
    }
    let reverse = match operator {
        ">" => "<",
        "<" => ">",
        "==" => "==",
        _ => return None,
    };
    let (left, right) = operands(comparison, reverse)?;
    (source.declaration(right) == Some(binding)).then_some(left)
}

fn operands<'t>(node: Node<'t>, operator: &str) -> Option<(Node<'t>, Node<'t>)> {
    if node.kind() != "binary_expression"
        || node.child_by_field_name("operator")?.kind() != operator
    {
        return None;
    }
    Some((
        node.child_by_field_name("left")?,
        node.child_by_field_name("right")?,
    ))
}

fn slice_length<'t>(
    source: &Source<'t, '_>,
    comparison: Node<'t>,
    operator: &str,
    count: Node<'t>,
    payload: Node<'t>,
) -> Option<()> {
    let len = compared_to(source, comparison, operator, count)?;
    if !byte_slice_method(source, len, "len")
        || source.declaration(arguments(len).next()?)? != payload
    {
        return None;
    }
    Some(())
}

fn slice_parameter<'t>(
    source: &Source<'t, '_>,
    value: Node<'t>,
    mutable: bool,
) -> Option<Node<'t>> {
    let binding = source.declaration(value)?;
    if binding.kind() != "parameter"
        || attributes(binding).next().is_some()
        || children(binding)
            .any(|node| matches!(node.kind(), "attribute_item" | "mutable_specifier"))
    {
        return None;
    }
    let reference = binding.child_by_field_name("type")?;
    if reference.kind() != "reference_type"
        || children(reference).any(|node| node.kind() == "mutable_specifier") != mutable
    {
        return None;
    }
    let slice = reference.child_by_field_name("type")?;
    (slice.kind() == "array_type"
        && slice.child_by_field_name("length").is_none()
        && source.unshadowed_primitive(slice.child_by_field_name("element")?, "u8"))
    .then_some(binding)
}

fn writer_binding<'t>(source: &Source<'t, '_>, receiver: Node<'t>) -> Option<Node<'t>> {
    borrowed_binding(source, receiver, true).or_else(|| source.declaration(receiver))
}

fn is_zero(source: &Source<'_, '_>, node: Node<'_>) -> bool {
    node.kind() == "integer_literal" && matches!(source.text(node), "0" | "0usize" | "0_usize")
}

#[cfg(test)]
mod tests {
    use super::{FULL_BUFFER, PARTIAL_FRAME, REPEATED_PREFIX};
    use crate::analyzers::rust_review::test_support::count_rule as hits;

    #[test]
    fn flags_a_nonzero_short_write_followed_by_retry_from_zero() {
        let source = r#"
            use std::io::{Result, Write};
            pub fn send(writer: &mut impl Write, payload: &[u8]) -> Result<()> {
                let n = Write::write(writer, payload)?;
                if n > 0 && n < <[u8]>::len(payload) {
                    Write::write_all(writer, payload)?;
                }
                Ok(())
            }
        "#;
        assert_eq!(hits(source, REPEATED_PREFIX.id), 1);
        assert_eq!(
            hits(
                &source.replace(
                    "n > 0 && n < <[u8]>::len(payload)",
                    "<[u8]>::len(payload) > n && 0 < n"
                ),
                REPEATED_PREFIX.id
            ),
            1
        );
        for clean in [
            source.replace(
                "write_all(writer, payload)",
                "write_all(writer, &payload[n..])",
            ),
            source.replace("write_all(writer, payload)", "write_all(other, payload)"),
            source.replace("n > 0", "n == 0"),
            source.replace("n < <[u8]>::len(payload)", "n == <[u8]>::len(payload)"),
            source.replace("len(payload)", "len(other)"),
            source.replace(
                "let n = Write::write(writer, payload)?;",
                "let n = custom::write(writer, payload)?;",
            ),
        ] {
            assert_eq!(hits(&clean, REPEATED_PREFIX.id), 0, "{clean}");
        }
    }

    #[test]
    fn requires_the_same_full_buffer_and_an_immediate_back_edge() {
        let source = r#"
            use std::io::{Read, Result};
            pub fn fill(reader: &mut impl Read, buf: &mut [u8], mut filled: usize) -> Result<usize> {
                loop {
                    let n = Read::read(reader, &mut buf[filled..])?;
                    if n == 0 && filled == <[u8]>::len(buf) {
                        continue;
                    }
                    filled += n;
                    return Ok(filled);
                }
            }
        "#;
        assert_eq!(hits(source, FULL_BUFFER.id), 1);
        for clean in [
            source.replace(
                "continue;",
                "return Err(std::io::ErrorKind::InvalidData.into());",
            ),
            source.replace("continue;", "filled = 0; continue;"),
            source.replace("filled == <[u8]>::len", "filled < <[u8]>::len"),
            source.replace("buf[filled..]", "buf[..filled]"),
            source.replace("buf[filled..]", "buf[other..]"),
            source.replace("loop {", "loop { filled = 0;"),
            source.replace("n == 0", "n > 0"),
        ] {
            assert_eq!(hits(&clean, FULL_BUFFER.id), 0, "{clean}");
        }
    }

    #[test]
    fn distinguishes_an_incomplete_frame_from_a_clean_end() {
        let source = r#"
            use std::io::{Read, Result};
            pub fn frame(reader: &mut impl Read, buf: &mut [u8]) -> Result<Option<usize>> {
                let mut filled = 0;
                loop {
                    let n = Read::read(reader, &mut buf[filled..])?;
                    if n == 0 && filled > 0 && filled < <[u8]>::len(buf) {
                        return Ok(None);
                    }
                    filled += n;
                    if filled == <[u8]>::len(buf) {
                        return Ok(Some(filled));
                    }
                    if n == 0 {
                        return Ok(None);
                    }
                }
            }
        "#;
        assert_eq!(hits(source, PARTIAL_FRAME.id), 1);
        for clean in [
            source.replacen(
                "return Ok(None);",
                "return Err(std::io::ErrorKind::UnexpectedEof.into());",
                1,
            ),
            source.replacen("return Ok(None);", "return Ok(Some(filled));", 1),
            source.replace("filled > 0", "filled == 0"),
            source.replace("filled += n;", "filled = n;"),
            source.replace("Some(filled)", "Some(other)"),
            source.replace(
                "if filled == <[u8]>::len(buf) {",
                "if filled > <[u8]>::len(buf) {",
            ),
            source.replace("Read::read(reader", "custom::read(reader"),
        ] {
            assert_eq!(hits(&clean, PARTIAL_FRAME.id), 0, "{clean}");
        }
    }
}
