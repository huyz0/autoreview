use autoreview_schema::Severity;
use tree_sitter::Node;

use super::basics::call_path;
use super::syntax::{
    arguments, attributes, borrowed_binding, children, preceding, try_operand, Source,
};
use super::{Review, RustReviewRule};

pub(super) const RULE: RustReviewRule = RustReviewRule {
    id: "rust-file-create-truncates-before-utf8-validation",
    category: "correctness",
    severity: Severity::Medium,
    semantic: false,
    title: "File creation can truncate before UTF-8 validation",
    message: "File::create can truncate the existing destination before UTF-8 validation rejects the payload. Validate the bytes before opening the destination, or stage the replacement and commit it after validation.",
    reference: "https://doc.rust-lang.org/std/fs/struct.File.html#method.create",
    cwe: None,
};

pub(super) fn check<'t>(review: &mut Review<'t, '_>, node: Node<'t>) {
    if node.kind() != "expression_statement" {
        return;
    }
    if let Some((open, validation, write)) = truncation(&review.source, node) {
        review.report_related(&RULE, open, &[validation, write]);
    }
}

fn truncation<'t>(
    source: &Source<'t, '_>,
    statement: Node<'t>,
) -> Option<(Node<'t>, Node<'t>, Node<'t>)> {
    let write = try_operand(statement.named_child(0)?)?;
    if call_path(source, write).as_deref() != Some("std::io::Write::write_all") {
        return None;
    }
    let mut args = arguments(write);
    let file = borrowed_binding(source, args.next()?, true)?;
    let bytes = args.next()?;
    if !matches!(
        call_path(source, bytes).as_deref(),
        Some("std::primitive::str::as_bytes" | "core::primitive::str::as_bytes")
    ) {
        return None;
    }
    let payload = source.local_binding(arguments(bytes).next()?)?;
    if preceding(statement)? != payload
        || preceding(payload)? != file
        || attributes(file).next().is_some()
    {
        return None;
    }
    let validation = try_operand(payload.child_by_field_name("value")?)?;
    if !matches!(
        call_path(source, validation).as_deref(),
        Some("std::str::from_utf8" | "core::str::from_utf8")
    ) || !byte_slice_parameter(source, arguments(validation).next()?)
    {
        return None;
    }
    let open = try_operand(file.child_by_field_name("value")?)?;
    if call_path(source, open).as_deref() != Some("std::fs::File::create") {
        return None;
    }
    let path = source.declaration(arguments(open).next()?)?;
    if path.kind() != "parameter" || attributes(path).next().is_some() {
        return None;
    }
    let ty = path.child_by_field_name("type")?;
    if ty.kind() != "reference_type" {
        return None;
    }
    let ty = ty.child_by_field_name("type")?;
    (source.unshadowed_primitive(ty, "str")
        || matches!(
            source.external_path(ty).as_deref(),
            Some("std::path::Path" | "std::primitive::str" | "core::primitive::str")
        ))
    .then_some((open, validation, write))
}

fn byte_slice_parameter<'t>(source: &Source<'t, '_>, input: Node<'t>) -> bool {
    let Some(binding) = source.declaration(input) else {
        return false;
    };
    if binding.kind() != "parameter" || attributes(binding).next().is_some() {
        return false;
    }
    let Some(ty) = binding.child_by_field_name("type") else {
        return false;
    };
    ty.kind() == "reference_type"
        && ty.child_by_field_name("type").is_some_and(|slice| {
            slice.kind() == "array_type"
                && slice.child_by_field_name("length").is_none()
                && slice.child_by_field_name("element").is_some_and(|element| {
                    source.unshadowed_primitive(element, "u8")
                        || matches!(
                            source.external_path(element).as_deref(),
                            Some("std::primitive::u8" | "core::primitive::u8")
                        )
                })
                && !children(ty).any(|node| node.kind() == "mutable_specifier")
        })
}

#[cfg(test)]
mod tests {
    use super::RULE;
    use crate::analyzers::rust_review::analyze_file;

    fn hits(source: &str) -> usize {
        analyze_file("src/lib.rs", source)
            .iter()
            .filter(|finding| finding.source.rule_id.as_deref() == Some(RULE.id))
            .count()
    }

    #[test]
    fn verifies_truncation_precedes_fallible_validation_of_the_bytes_written() {
        let source = r#"
            use std::{fs::File as Destination, io::Write, path::Path};
            pub fn save(path: &Path, input: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
                let mut file = Destination::create(path)?;
                let text = std::str::from_utf8(input)?;
                Write::write_all(&mut file, std::primitive::str::as_bytes(text))?;
                Ok(())
            }
        "#;
        assert_eq!(hits(source), 1);
        for control in [
            source.replace("let mut file = Destination::create(path)?;\n                let text = std::str::from_utf8(input)?;", "let text = std::str::from_utf8(input)?;\n                let mut file = Destination::create(path)?;"),
            source.replace("Destination::create", "Destination::create_new"),
            source.replace("std::str::from_utf8(input)", "std::str::from_utf8(b\"valid\")"),
            source.replace("std::str::from_utf8", "custom::validate"),
            source.replace("Write::write_all(&mut file", "Write::write_all(&mut separate"),
            source.replace("as_bytes(text)", "as_bytes(other_text)"),
            source.replace("Destination::create(path)", "Destination::create(temp.path())"),
        ] {
            assert_eq!(hits(&control), 0, "{control}");
        }
    }
}
