use autoreview_schema::Severity;
use tree_sitter::Node;

use super::basics::call_path;
use super::syntax::{ancestors, arguments, children, is_comment, is_execution_boundary};
use super::{Review, RustReviewRule};

pub(super) const RULE: RustReviewRule = RustReviewRule {
    id: "rust-loop-copies-byte-buffer-for-index",
    category: "performance",
    severity: Severity::Low,
    semantic: false,
    title: "Loop copies a byte buffer to read one byte",
    message: "Each execution copies the entire byte slice and uses only one byte. Index the original slice directly.",
    reference: "https://doc.rust-lang.org/std/borrow/trait.ToOwned.html",
    cwe: None,
};

pub(super) fn check<'t>(review: &mut Review<'t, '_>, node: Node<'t>) {
    if node.kind() != "index_expression" {
        return;
    }
    let Some(declaration) = node.parent().filter(|parent| {
        parent.kind() == "let_declaration"
            && parent.child_by_field_name("value") == Some(node)
            && parent
                .child_by_field_name("pattern")
                .is_some_and(|pattern| pattern.kind() == "identifier")
    }) else {
        return;
    };
    let Some(loop_body) = ancestors(declaration)
        .take_while(|parent| !is_execution_boundary(*parent))
        .find(|parent| {
            parent.kind() == "block"
                && parent.parent().is_some_and(|owner| {
                    matches!(
                        owner.kind(),
                        "for_expression" | "while_expression" | "loop_expression"
                    ) && owner.child_by_field_name("body") == Some(*parent)
                })
        })
    else {
        return;
    };
    let mut operands = children(node).filter(|child| !is_comment(*child));
    let (Some(copy), Some(index)) = (operands.next(), operands.next()) else {
        return;
    };
    if !matches!(index.kind(), "identifier" | "integer_literal") {
        return;
    }
    let source = &review.source;
    if !matches!(
        call_path(source, copy).as_deref(),
        Some("std::borrow::ToOwned::to_owned" | "alloc::borrow::ToOwned::to_owned")
    ) {
        return;
    }
    let mut args = arguments(copy);
    let Some(byte_slice) = args.next() else {
        return;
    };
    if args.next().is_some() {
        return;
    }
    if matches!(
        call_path(source, byte_slice).as_deref(),
        Some(
            "std::primitive::str::as_bytes"
                | "core::primitive::str::as_bytes"
                | "std::string::String::as_bytes"
                | "alloc::string::String::as_bytes"
        )
    ) {
        review.report_related(&RULE, copy, &[loop_body.parent().unwrap_or(loop_body)]);
    }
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
    fn matches_one_byte_of_a_full_copy_in_a_loop_body() {
        let source = r#"
            use std::{borrow::ToOwned, primitive::str as PrimitiveStr};
            fn sum(text: &str, indices: &[usize]) -> usize {
                let mut sum = 0;
                for &index in indices {
                    let byte = ToOwned::to_owned(PrimitiveStr::as_bytes(text))[index];
                    sum += usize::from(byte);
                }
                sum
            }
        "#;
        assert_eq!(hits(source), 1);
        assert_eq!(
            hits(&source.replace("ToOwned::to_owned", "::std::borrow::ToOwned::to_owned")),
            1
        );
        for control in [
            source.replace(
                "ToOwned::to_owned(PrimitiveStr::as_bytes(text))",
                "PrimitiveStr::as_bytes(text)",
            ),
            source.replace("ToOwned::to_owned", "custom::to_owned"),
            source.replace("[index]", "[compute_index()]"),
            source.replace("for &index in indices", "let index = indices[0];"),
            source.replace("PrimitiveStr::as_bytes", "custom::as_bytes"),
            source
                .replace("let byte = ", "let mut copy = ")
                .replace(")[index];", "); copy[index] = 0; let byte = copy[index];"),
        ] {
            assert_eq!(hits(&control), 0, "{control}");
        }
    }
}
