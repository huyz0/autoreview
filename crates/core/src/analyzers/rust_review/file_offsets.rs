use autoreview_schema::Severity;
use tree_sitter::Node;

use super::basics::call_path;
use super::syntax::{
    arguments, attributes, borrowed_binding, method_call, only_expression, preceding, try_operand,
    visible_first_byte, Source,
};
use super::{Review, RustReviewRule};

pub(super) const WRAPPED_OFFSET: RustReviewRule = RustReviewRule {
    id: "rust-seek-start-offset-wraps",
    category: "correctness",
    severity: Severity::Medium,
    semantic: false,
    title: "Wrapping arithmetic changes the absolute seek offset",
    message: "This arithmetic exceeds the range of a u64 before its wrapped result reaches SeekFrom::Start. Use checked arithmetic and handle an out-of-range offset before seeking.",
    reference: "https://doc.rust-lang.org/std/io/enum.SeekFrom.html#variant.Start",
    cwe: None,
};

pub(super) const APPEND_UPDATE: RustReviewRule = RustReviewRule {
    id: "rust-append-write-ignores-checked-position",
    category: "correctness",
    severity: Severity::Medium,
    semantic: false,
    title: "Append mode bypasses the checked file position",
    message: "This branch checks that the seek result is inside the file, but the append-mode write goes to the end. Open the file for positional updates without append mode.",
    reference: "https://doc.rust-lang.org/std/fs/struct.OpenOptions.html#method.append",
    cwe: None,
};

pub(super) fn check<'t>(review: &mut Review<'t, '_>, node: Node<'t>) {
    if node.kind() == "call_expression" {
        if let Some(offset) = wrapped_offset(&review.source, node) {
            review.report_related(&WRAPPED_OFFSET, offset, &[node]);
        }
    } else if node.kind() == "if_expression" {
        if let Some((write, evidence)) = append_update(&review.source, node) {
            review.report_related(&APPEND_UPDATE, write, &evidence);
        }
    }
}

fn wrapped_offset<'t>(source: &Source<'t, '_>, seek: Node<'t>) -> Option<Node<'t>> {
    let origin = seek_start(source, seek)?;
    let offset = arguments(origin).next()?;
    let mut args = arguments(offset);
    let qualified;
    let (operation, left) = if let Some((receiver, method)) = method_call(offset) {
        if !source.text(receiver).ends_with("u64") {
            return None;
        }
        (source.text(method), receiver)
    } else {
        qualified = call_path(source, offset)?;
        let operation = qualified
            .strip_prefix("std::primitive::u64::")
            .or_else(|| qualified.strip_prefix("core::primitive::u64::"))?;
        (operation, args.next()?)
    };
    let left = u64_literal(source, left)?;
    let right = u64_literal(source, args.next()?)?;
    if args.next().is_some() {
        return None;
    }
    let wrapped = match operation {
        "wrapping_add" => left.checked_add(right).is_none(),
        "wrapping_sub" => left.checked_sub(right).is_none(),
        "wrapping_mul" => left.checked_mul(right).is_none(),
        _ => return None,
    };
    wrapped.then_some(offset)
}

fn seek_start<'t>(source: &Source<'t, '_>, seek: Node<'t>) -> Option<Node<'t>> {
    if call_path(source, seek).as_deref() != Some("std::io::Seek::seek") {
        return None;
    }
    let origin = arguments(seek).nth(1)?;
    (call_path(source, origin).as_deref() == Some("std::io::SeekFrom::Start")).then_some(origin)
}

fn u64_literal(source: &Source<'_, '_>, node: Node<'_>) -> Option<u64> {
    if node.kind() != "integer_literal" {
        return None;
    }
    let text = source.text(node);
    let value = text.strip_suffix("u64").unwrap_or(text).replace('_', "");
    let (digits, radix) = if let Some(digits) = value.strip_prefix("0x") {
        (digits, 16)
    } else if let Some(digits) = value.strip_prefix("0o") {
        (digits, 8)
    } else if let Some(digits) = value.strip_prefix("0b") {
        (digits, 2)
    } else {
        (value.as_str(), 10)
    };
    u64::from_str_radix(digits, radix).ok()
}

fn append_update<'t>(
    source: &Source<'t, '_>,
    branch: Node<'t>,
) -> Option<(Node<'t>, [Node<'t>; 3])> {
    let guard = branch.child_by_field_name("condition")?;
    if guard.kind() != "binary_expression" || guard.child_by_field_name("operator")?.kind() != "<" {
        return None;
    }
    let position = source.local_binding(guard.child_by_field_name("left")?)?;
    let statement = branch
        .parent()
        .filter(|parent| parent.kind() == "expression_statement")
        .unwrap_or(branch);
    if preceding(statement)? != position || attributes(position).next().is_some() {
        return None;
    }
    let seek = try_operand(position.child_by_field_name("value")?)?;
    seek_start(source, seek)?;
    let file = borrowed_binding(source, arguments(seek).next()?, true)?;
    if preceding(position)? != file || attributes(file).next().is_some() {
        return None;
    }
    let open = try_operand(file.child_by_field_name("value")?)?;
    if !append_mode(source, open)? {
        return None;
    }
    let length = guard.child_by_field_name("right")?;
    if call_path(source, length).as_deref() != Some("std::fs::Metadata::len") {
        return None;
    }
    let metadata_ref = arguments(length).next()?;
    if metadata_ref.kind() != "reference_expression" {
        return None;
    }
    let metadata = try_operand(metadata_ref.child_by_field_name("value")?)?;
    if call_path(source, metadata).as_deref() != Some("std::fs::File::metadata")
        || borrowed_binding(source, arguments(metadata).next()?, false)? != file
    {
        return None;
    }

    let write = try_operand(only_expression(branch.child_by_field_name("consequence")?)?)?;
    if call_path(source, write).as_deref() != Some("std::io::Write::write_all") {
        return None;
    }
    let mut args = arguments(write);
    if borrowed_binding(source, args.next()?, true)? != file {
        return None;
    }
    let bytes = args.next()?;
    visible_first_byte(source, bytes).then_some((write, [open, seek, guard]))
}

fn append_mode<'t>(source: &Source<'t, '_>, open: Node<'t>) -> Option<bool> {
    let (mut builder, method) = method_call(open)?;
    if source.text(method) != "open" {
        return None;
    }
    let mut append = None;
    while let Some((previous, method)) = method_call(builder) {
        let method = source.text(method);
        if !matches!(method, "read" | "write" | "append") {
            return None;
        }
        let value = arguments(builder).next()?;
        if value.kind() != "boolean_literal" {
            return None;
        }
        if method == "append" && append.is_none() {
            append = Some(source.text(value) == "true");
        }
        builder = previous;
    }
    (call_path(source, builder).as_deref() == Some("std::fs::OpenOptions::new")).then_some(append?)
}

#[cfg(test)]
mod tests {
    use super::{APPEND_UPDATE, WRAPPED_OFFSET};
    use crate::analyzers::rust_review::analyze_file;

    fn hits(source: &str, id: &str) -> usize {
        analyze_file("src/lib.rs", source)
            .iter()
            .filter(|finding| finding.source.rule_id.as_deref() == Some(id))
            .count()
    }

    #[test]
    fn requires_arithmetic_that_wraps_at_an_absolute_seek() {
        let source = r#"
            use std::io::{Seek, SeekFrom, Result};
            pub fn go(mut file: impl Seek) -> Result<u64> {
                Seek::seek(&mut file, SeekFrom::Start(0_u64.wrapping_sub(1)))
            }
        "#;
        assert_eq!(hits(source, WRAPPED_OFFSET.id), 1);
        assert_eq!(
            hits(
                &source.replace(
                    "0_u64.wrapping_sub(1)",
                    "::core::primitive::u64::wrapping_add(0xffff_ffff_ffff_ffff, 1)"
                ),
                WRAPPED_OFFSET.id
            ),
            1
        );
        for clean in [
            source.replace("wrapping_sub(1)", "wrapping_sub(0)"),
            source.replace("wrapping_sub(1)", "saturating_sub(1)"),
            source.replace("Seek::seek", "custom::seek"),
            source.replace("SeekFrom::Start", "custom::Start"),
        ] {
            assert_eq!(hits(&clean, WRAPPED_OFFSET.id), 0, "{clean}");
        }
    }

    #[test]
    fn requires_effective_append_mode_and_a_write_after_a_checked_seek() {
        let source = r#"
            use std::fs::{File, Metadata, OpenOptions as Options};
            use std::io::{Result, Seek, SeekFrom, Write};
            pub fn update(path: &str) -> Result<()> {
                let mut file = Options::new().read(true).append(true).open(path)?;
                let position = Seek::seek(&mut file, SeekFrom::Start(1))?;
                if position < Metadata::len(&File::metadata(&file)?) {
                    Write::write_all(&mut file, b"x")?;
                }
                Ok(())
            }
        "#;
        assert_eq!(hits(source, APPEND_UPDATE.id), 1);
        for clean in [
            source.replace(".append(true)", ".append(true).append(false).write(true)"),
            source.replace("position <", "position >="),
            source.replace("metadata(&file)", "metadata(&other)"),
            source.replace("Write::write_all(&mut file", "Write::write_all(&mut other"),
            source.replace("OpenOptions as Options", "File as Options"),
            source.replace("b\"x\"", "b\"\""),
        ] {
            assert_eq!(hits(&clean, APPEND_UPDATE.id), 0, "{clean}");
        }
    }
}
