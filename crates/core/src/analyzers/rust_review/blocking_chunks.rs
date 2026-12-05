use autoreview_schema::Severity;
use tree_sitter::Node;

use super::async_shutdown::{await_operand, tokio_path};
use super::basics::call_path;
use super::manifest::{Dependency, Manifest};
use super::syntax::{
    arguments, attributes, byte_slice_method, children, is_comment, only_expression, try_operand,
    Source,
};
use super::{Review, RustReviewRule};

pub(super) const RULE: RustReviewRule = RustReviewRule {
    id: "rust-tokio-spawns-blocking-for-each-stdout-chunk",
    category: "performance",
    severity: Severity::Low,
    semantic: false,
    title: "Byte loop schedules a blocking task for each stdout chunk",
    message: "Every chunk is copied and sent to the blocking pool, and the loop waits for each task before submitting the next. Batch the ordered write in one blocking task when its cancellation and buffering behavior fit the caller.",
    reference: "https://docs.rs/tokio/1.54.1/tokio/task/fn.spawn_blocking.html",
    cwe: None,
};

pub(super) fn check<'t>(review: &mut Review<'t, '_>, node: Node<'t>, manifest: &Manifest) {
    if node.kind() != "for_expression" {
        return;
    }
    if let Some((spawn, split, copied, dependency)) =
        serial_blocking_writes(&review.source, node, manifest)
    {
        review.report_locations(
            &RULE,
            spawn,
            vec![
                review.location(split),
                review.location(copied),
                dependency.location.clone(),
            ],
        );
    }
}

fn serial_blocking_writes<'t, 'm>(
    source: &Source<'t, '_>,
    repeat: Node<'t>,
    manifest: &'m Manifest,
) -> Option<(Node<'t>, Node<'t>, Node<'t>, &'m Dependency)> {
    let split = repeat.child_by_field_name("value")?;
    if !byte_slice_method(source, split, "chunks") {
        return None;
    }
    let amount = arguments(split).nth(1)?;
    if amount.kind() != "integer_literal"
        || source.text(amount).replace('_', "").parse::<u64>().ok()? == 0
    {
        return None;
    }
    let chunk = repeat.child_by_field_name("pattern")?;
    if chunk.kind() != "identifier" {
        return None;
    }

    let mut statements =
        children(repeat.child_by_field_name("body")?).filter(|node| !is_comment(*node));
    let owned = statements.next()?;
    let join = statements.next()?;
    if owned.kind() != "let_declaration"
        || join.kind() != "expression_statement"
        || statements.next().is_some()
    {
        return None;
    }
    let copy = owned.child_by_field_name("value")?;
    if !matches!(
        call_path(source, copy).as_deref(),
        Some("std::borrow::ToOwned::to_owned" | "alloc::borrow::ToOwned::to_owned")
    ) || !source.references_iteration_binding(arguments(copy).next()?, repeat)
    {
        return None;
    }
    let spawn = await_operand(try_operand(try_operand(join.named_child(0)?)?)?)?;
    let (alias, method) = tokio_path(source, spawn.child_by_field_name("function")?, manifest)?;
    if method != "task::spawn_blocking" {
        return None;
    }

    let closure = arguments(spawn).next()?;
    if closure.kind() != "closure_expression"
        || closure.child(0)?.kind() != "move"
        || attributes(closure).next().is_some()
        || children(closure.child_by_field_name("parameters")?).any(|node| !is_comment(node))
    {
        return None;
    }
    let body = closure.child_by_field_name("body")?;
    let write = if body.kind() == "block" {
        only_expression(body)?
    } else {
        body
    };
    if call_path(source, write).as_deref() != Some("std::io::Write::write_all") {
        return None;
    }
    let mut write_args = arguments(write);
    let sink = write_args.next()?;
    let stdout = sink.child_by_field_name("value")?;
    let borrow = write_args.next()?;
    let captured = borrow.child_by_field_name("value")?;
    let binding = owned.child_by_field_name("pattern")?;
    // This zero-argument closure contains a single write and immediately
    // follows the owned buffer declaration, so no local can shadow it.
    (sink.kind() == "reference_expression"
        && children(sink).any(|node| node.kind() == "mutable_specifier")
        && call_path(source, stdout).as_deref() == Some("std::io::stdout")
        && borrow.kind() == "reference_expression"
        && !children(borrow).any(|node| node.kind() == "mutable_specifier")
        && binding.kind() == "identifier"
        && captured.kind() == "identifier"
        && source.text(captured) == source.text(binding))
    .then_some((spawn, split, copy, manifest.dependency(&alias)?))
}

#[cfg(test)]
mod tests {
    use super::RULE;
    use crate::analyzers::rust_review::run_rust_review;

    const MANIFEST: &str = r#"
        [package]
        name = "chunk-output"
        version = "0.1.0"
        edition = "2021"

        [dependencies]
        runtime = { package = "tokio", version = "=1.54.1", features = ["rt"] }
    "#;
    const EXAMPLE: &str = r#"
        use runtime::task::spawn_blocking;
        use std::{borrow::ToOwned, io::{self, Write}};
        async fn send(data: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
            for chunk in <[u8]>::chunks(data, 4096) {
                let owned = ToOwned::to_owned(chunk);
                spawn_blocking(move || Write::write_all(&mut io::stdout(), &owned)).await??;
            }
            Ok(())
        }
    "#;

    fn hits(source: &str, manifest: &str) -> usize {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path();
        std::fs::create_dir(root.join("src")).unwrap();
        std::fs::write(root.join("Cargo.toml"), manifest).unwrap();
        std::fs::write(root.join("src/lib.rs"), source).unwrap();
        run_rust_review(root, &["Cargo.toml".into()])
            .iter()
            .filter(|finding| finding.source.rule_id.as_deref() == Some(RULE.id))
            .count()
    }

    #[test]
    fn proves_exact_pool_identity_and_checks_each_handoff_is_awaited() {
        assert_eq!(hits(EXAMPLE, MANIFEST), 1);
        for control in [
            EXAMPLE.replace(".await??", ""),
            EXAMPLE.replace("io::stdout()", "io::sink()"),
            EXAMPLE.replace("4096", "0"),
            EXAMPLE.replace("ToOwned::to_owned(chunk)", "ToOwned::to_owned(other)"),
            EXAMPLE.replace(
                "runtime::task::spawn_blocking",
                "custom::task::spawn_blocking",
            ),
            EXAMPLE.replace(
                "for chunk in <[u8]>::chunks(data, 4096)",
                "let chunk = data;",
            ),
        ] {
            assert_eq!(hits(&control, MANIFEST), 0, "{control}");
        }
        assert_eq!(hits(EXAMPLE, &MANIFEST.replace("=1.54.1", "1.54.1")), 0);
    }
}
