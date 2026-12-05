use autoreview_schema::Severity;
use tree_sitter::Node;

use super::basics::call_path;
use super::syntax::{
    arguments, attributes, borrowed_binding, children, method_call, only_expression, preceding,
    try_operand, visible_first_byte, Source,
};
use super::{Review, RustReviewRule};

pub(super) const RAW_WRITE: RustReviewRule = RustReviewRule {
    id: "rust-bufwriter-raw-write-overtakes-buffer",
    category: "correctness",
    severity: Severity::High,
    semantic: false,
    title: "Raw write overtakes pending BufWriter data",
    message: "The guard proves this writer has pending bytes. This direct write reaches its inner writer before those bytes. Write through the BufWriter or flush it successfully before accessing the inner writer.",
    reference: "https://doc.rust-lang.org/std/io/struct.BufWriter.html#method.get_mut",
    cwe: None,
};

pub(super) const SHARED_CURSOR: RustReviewRule = RustReviewRule {
    id: "rust-file-clone-seek-overwrites-cursor",
    category: "correctness",
    severity: Severity::Medium,
    semantic: false,
    title: "Seeking the cloned File replaces the original File cursor",
    message: "The cloned and original File share a cursor. The second seek replaces the original handle's selected offset before the read. Seek on the shared cursor immediately before reading or use positional I/O.",
    reference: "https://doc.rust-lang.org/std/fs/struct.File.html#method.try_clone",
    cwe: None,
};

pub(super) fn check<'t>(review: &mut Review<'t, '_>, node: Node<'t>) {
    let source = &review.source;
    if node.kind() == "if_expression" {
        if let Some((write, guard)) = raw_write(source, node) {
            review.report_related(&RAW_WRITE, write, &[guard]);
        }
    } else if node.kind() == "expression_statement" {
        if let Some((read, seeks)) = shared_cursor(source, node) {
            review.report_related(&SHARED_CURSOR, read, &seeks);
        }
    }
}

fn raw_write<'t>(source: &Source<'t, '_>, branch: Node<'t>) -> Option<(Node<'t>, Node<'t>)> {
    let guard = branch.child_by_field_name("condition")?;
    if guard.kind() != "unary_expression" || guard.child(0)?.kind() != "!" {
        return None;
    }
    let test = guard.named_child(0)?;
    let (buffer, method) = method_call(test)?;
    if source.text(method) != "is_empty" || arguments(test).next().is_some() {
        return None;
    }
    let writer = writer_access(source, buffer, "buffer", false)?;
    if !declared_as(source, writer, "std::io::BufWriter")
        && !matches!(
            call_path(source, unconditional_initializer(writer)?).as_deref(),
            Some("std::io::BufWriter::new" | "std::io::BufWriter::with_capacity")
        )
    {
        return None;
    }

    let action = only_expression(branch.child_by_field_name("consequence")?)?;
    let write = try_operand(action).unwrap_or(action);
    if call_path(source, write).as_deref() != Some("std::io::Write::write_all") {
        return None;
    }
    let mut args = arguments(write);
    let raw = writer_access(source, args.next()?, "get_mut", true)?;
    let bytes = args.next()?;
    (raw == writer && visible_first_byte(source, bytes) && args.next().is_none())
        .then_some((write, guard))
}

fn writer_access<'t>(
    source: &Source<'t, '_>,
    call: Node<'t>,
    expected: &str,
    mutable: bool,
) -> Option<Node<'t>> {
    if let Some((receiver, method)) = method_call(call) {
        if source.text(method) == expected && arguments(call).next().is_none() {
            return source.declaration(receiver);
        }
        return None;
    }
    let qualified = call_path(source, call)?;
    if qualified.strip_prefix("std::io::BufWriter::") != Some(expected) {
        return None;
    }
    let mut args = arguments(call);
    let binding = borrowed_binding(source, args.next()?, mutable)?;
    args.next().is_none().then_some(binding)
}

fn shared_cursor<'t>(
    source: &Source<'t, '_>,
    statement: Node<'t>,
) -> Option<(Node<'t>, [Node<'t>; 3])> {
    let read = try_operand(statement.named_child(0)?)?;
    if !matches!(
        call_path(source, read).as_deref(),
        Some("std::io::Read::read_to_end" | "std::io::Read::read_to_string")
    ) {
        return None;
    }
    let mut args = arguments(read);
    let original = borrowed_binding(source, args.next()?, true)?;
    if !declared_as(source, original, "std::fs::File")
        && call_path(source, try_operand(unconditional_initializer(original)?)?).as_deref()
            != Some("std::fs::File::open")
    {
        return None;
    }
    let destination = args.next()?;
    if destination.kind() != "identifier" && borrowed_binding(source, destination, true).is_none() {
        return None;
    }

    let second_seek = preceding(statement)?;
    let first_seek = preceding(second_seek)?;
    let clone = preceding(first_seek)?;
    if clone.kind() != "let_declaration" || attributes(clone).next().is_some() {
        return None;
    }
    let cloned_file = try_operand(clone.child_by_field_name("value")?)?;
    if call_path(source, cloned_file).as_deref() != Some("std::fs::File::try_clone")
        || borrowed_binding(source, arguments(cloned_file).next()?, false)? != original
    {
        return None;
    }

    let (first_file, first_offset) = absolute_seek(source, first_seek)?;
    let (second_file, second_offset) = absolute_seek(source, second_seek)?;
    (first_file == original && second_file == clone && first_offset != second_offset)
        .then_some((read, [clone, first_seek, second_seek]))
}

fn absolute_seek<'t>(source: &Source<'t, '_>, statement: Node<'t>) -> Option<(Node<'t>, u64)> {
    if statement.kind() != "expression_statement" {
        return None;
    }
    let call = try_operand(statement.named_child(0)?)?;
    if call_path(source, call).as_deref() != Some("std::io::Seek::seek") {
        return None;
    }
    let mut args = arguments(call);
    let file = borrowed_binding(source, args.next()?, true)?;
    let origin = args.next()?;
    if call_path(source, origin).as_deref() != Some("std::io::SeekFrom::Start") {
        return None;
    }
    let offset = arguments(origin).next()?;
    if offset.kind() != "integer_literal" {
        return None;
    }
    let text = source.text(offset);
    let value = text.strip_suffix("u64").unwrap_or(text).replace('_', "");
    Some((file, value.parse().ok()?))
}

// A qualified API can still accept a custom Deref wrapper. Require a
// concrete binding before equating mutable and shared views of the resource.
fn declared_as<'t>(source: &Source<'t, '_>, binding: Node<'t>, expected: &str) -> bool {
    let Some(mut ty) = binding.child_by_field_name("type") else {
        return false;
    };
    if ty.kind() == "generic_type" {
        let Some(base) = ty.child_by_field_name("type") else {
            return false;
        };
        ty = base;
    }
    attributes(binding).next().is_none()
        && !children(binding).any(|node| node.kind() == "attribute_item")
        && source.external_path(ty).as_deref() == Some(expected)
}

fn unconditional_initializer(binding: Node<'_>) -> Option<Node<'_>> {
    if binding.kind() != "let_declaration" || attributes(binding).next().is_some() {
        return None;
    }
    binding.child_by_field_name("value")
}

#[cfg(test)]
mod tests {
    use super::{RAW_WRITE, SHARED_CURSOR};
    use crate::analyzers::rust_review::analyze_file;

    fn hits(source: &str, id: &str) -> usize {
        analyze_file("src/lib.rs", source)
            .iter()
            .filter(|finding| finding.source.rule_id.as_deref() == Some(id))
            .count()
    }

    #[test]
    fn raw_write_is_guarded_by_pending_data_on_the_same_writer() {
        let source = r#"
            use std::io::{BufWriter as Writer, Result, Write};
            pub fn send(mut writer: Writer<Vec<u8>>, mut other: Writer<Vec<u8>>) -> Result<()> {
                if !Writer::buffer(&writer).is_empty() {
                    Write::write_all(Writer::get_mut(&mut writer), b"after")?;
                }
                Ok(())
            }
        "#;
        assert_eq!(hits(source, RAW_WRITE.id), 1);
        assert_eq!(
            hits(
                &source
                    .replace("Writer::buffer(&writer)", "writer.buffer()")
                    .replace("Writer::get_mut(&mut writer)", "writer.get_mut()"),
                RAW_WRITE.id,
            ),
            1
        );
        for control in [
            source.replace("if !Writer", "if Writer"),
            source.replace("mut writer: Writer<Vec<u8>>", "mut writer: CustomWriter"),
            source.replace("get_mut(&mut writer)", "get_mut(&mut other)"),
            source.replace("Writer::get_mut(&mut writer)", "&mut writer"),
            source.replace("b\"after\"", "b\"\""),
            source.replace("Write::write_all", "custom::write_all"),
            source.replace(
                "Write::write_all",
                "Write::flush(&mut writer)?; Write::write_all",
            ),
        ] {
            assert_eq!(hits(&control, RAW_WRITE.id), 0, "{control}");
        }
    }

    #[test]
    fn a_clone_seek_replaces_the_original_files_distinct_offset_before_read() {
        let source = r#"
            use std::fs::File as InputFile;
            use std::io::{Read, Result, Seek, SeekFrom};
            pub fn read(mut file: InputFile, out: &mut Vec<u8>) -> Result<()> {
                let mut clone = InputFile::try_clone(&file)?;
                Seek::seek(&mut file, SeekFrom::Start(1))?;
                Seek::seek(&mut clone, SeekFrom::Start(9))?;
                Read::read_to_end(&mut file, out)?;
                Ok(())
            }
        "#;
        assert_eq!(hits(source, SHARED_CURSOR.id), 1);
        for control in [
            source.replace("Start(9)", "Start(1_u64)"),
            source.replace("mut file: InputFile", "mut file: CustomFile"),
            source.replace(
                "InputFile::try_clone(&file)",
                "InputFile::open(\"another\")",
            ),
            source.replace(
                "Read::read_to_end(&mut file",
                "Read::read_to_end(&mut clone",
            ),
            source.replace("Seek::seek(&mut clone", "custom::seek(&mut clone"),
            source.replace(
                "Read::read_to_end",
                "Seek::seek(&mut file, SeekFrom::Start(1))?; Read::read_to_end",
            ),
            source.replace("let mut clone", "#[cfg(any())] let mut clone"),
        ] {
            assert_eq!(hits(&control, SHARED_CURSOR.id), 0, "{control}");
        }
    }
}
