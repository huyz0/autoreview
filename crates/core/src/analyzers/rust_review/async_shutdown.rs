use autoreview_schema::Severity;
use tree_sitter::Node;

use super::manifest::{Dependency, Manifest};
use super::syntax::{
    arguments, attributes, children, is_comment, method_call, preceding, try_operand, Source,
};
use super::{Review, RustReviewRule};

pub(super) const RULE: RustReviewRule = RustReviewRule {
    id: "rust-tokio-buffered-shutdown-error-becomes-success",
    category: "correctness",
    severity: Severity::Medium,
    semantic: false,
    title: "Buffered writer reports success after a failed shutdown",
    message: "Shutdown flushes buffered bytes before closing the writer. Replacing an error with success can hide a failed write. Return the shutdown result.",
    reference: "https://docs.rs/tokio/1.54.1/tokio/io/trait.AsyncWriteExt.html#method.shutdown",
    cwe: None,
};

pub(super) fn check<'t>(review: &mut Review<'t, '_>, node: Node<'t>, manifest: &Manifest) {
    if node.kind() != "call_expression" {
        return;
    }
    if let Some((shutdown, write, dependency)) =
        hidden_shutdown_result(&review.source, node, manifest)
    {
        review.report_locations(
            &RULE,
            node,
            vec![
                review.location(shutdown),
                review.location(write),
                dependency.location.clone(),
            ],
        );
    }
}

fn hidden_shutdown_result<'t, 'm>(
    source: &Source<'t, '_>,
    result: Node<'t>,
    manifest: &'m Manifest,
) -> Option<(Node<'t>, Node<'t>, &'m Dependency)> {
    let block = result.parent()?;
    let owner = block.parent()?;
    if block.kind() != "block"
        || owner.kind() != "function_item"
        || owner.child_by_field_name("body")? != block
        || children(block).filter(|node| !is_comment(*node)).last()? != result
    {
        return None;
    }

    let (future, method) = method_call(result)?;
    if source.text(method) != "or" || arguments(result).count() != 1 {
        return None;
    }
    let success = arguments(result).next()?;
    let constructor = success.child_by_field_name("function")?;
    let ok = matches!(
        source.external_path(constructor).as_deref(),
        Some("core::result::Result::Ok" | "std::result::Result::Ok")
    ) || (source.unshadowed_prelude(constructor, "Ok")
        && source.declaration(constructor).is_none());
    if !ok || arguments(success).next()?.kind() != "unit_expression" {
        return None;
    }

    let shutdown = await_operand(future)?;
    let (shutdown_alias, shutdown_path) =
        tokio_path(source, shutdown.child_by_field_name("function")?, manifest)?;
    if shutdown_path != "io::AsyncWriteExt::shutdown" {
        return None;
    }
    let writer = source.declaration(arguments(shutdown).next()?)?;
    let reference = writer.child_by_field_name("type")?;
    let buffered_type = reference.child_by_field_name("type")?;
    if writer.kind() != "parameter"
        || attributes(writer).next().is_some()
        || reference.kind() != "reference_type"
        || !children(reference).any(|node| node.kind() == "mutable_specifier")
        || buffered_type.kind() != "generic_type"
    {
        return None;
    }
    let (type_alias, type_path) =
        tokio_path(source, buffered_type.child_by_field_name("type")?, manifest)?;
    if type_alias != shutdown_alias || type_path != "io::BufWriter" {
        return None;
    }

    let write_statement = preceding(result)?;
    if write_statement.kind() != "expression_statement"
        || attributes(write_statement).next().is_some()
    {
        return None;
    }
    let write = await_operand(try_operand(write_statement.named_child(0)?)?)?;
    let (write_alias, write_path) =
        tokio_path(source, write.child_by_field_name("function")?, manifest)?;
    let same_writer = source.declaration(arguments(write).next()?)? == writer;
    (same_writer && write_alias == shutdown_alias && write_path == "io::AsyncWriteExt::write_all")
        .then_some((shutdown, write, manifest.dependency(&shutdown_alias)?))
}

pub(super) fn await_operand(expression: Node<'_>) -> Option<Node<'_>> {
    if expression.kind() != "await_expression" {
        return None;
    }
    children(expression).find(|node| !is_comment(*node) && node.kind() == "call_expression")
}

pub(super) fn tokio_path(
    source: &Source<'_, '_>,
    node: Node<'_>,
    manifest: &Manifest,
) -> Option<(String, String)> {
    let path = source.external_path_with(node, |root| manifest.dependency(root).is_some())?;
    let (alias, item) = path.split_once("::")?;
    let dep = manifest.dependency(alias)?;
    (dep.package == "tokio"
        && (dep.version.major, dep.version.minor, dep.version.patch) == (1, 54, 1))
        .then(|| (alias.to_owned(), item.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::RULE;
    use crate::analyzers::rust_review::run_rust_review;

    const MANIFEST: &str = r#"
        [package]
        name = "buffered-output"
        version = "0.1.0"
        edition = "2021"

        [dependencies]
        runtime = { package = "tokio", version = "=1.54.1", features = ["io-util"] }
    "#;
    const EXAMPLE: &str = r#"
        use runtime::io::{AsyncWrite, AsyncWriteExt, BufWriter};
        async fn send<W: AsyncWrite + Unpin>(
            writer: &mut BufWriter<W>, other: &mut BufWriter<W>, data: &[u8],
        ) -> std::io::Result<()> {
            AsyncWriteExt::write_all(writer, data).await?;
            AsyncWriteExt::shutdown(writer).await.or(Ok(()))
        }
    "#;

    fn hits(text: &str, manifest: &str) -> usize {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path();
        std::fs::create_dir(path.join("src")).unwrap();
        std::fs::write(path.join("Cargo.toml"), manifest).unwrap();
        std::fs::write(path.join("src/lib.rs"), text).unwrap();
        run_rust_review(path, &["Cargo.toml".into()])
            .iter()
            .filter(|finding| finding.source.rule_id.as_deref() == Some(RULE.id))
            .count()
    }

    #[test]
    fn follows_a_checked_write_and_shutdown_on_the_same_verified_buffered_writer() {
        assert_eq!(hits(EXAMPLE, MANIFEST), 1);
        for control in [
            EXAMPLE.replace(".or(Ok(()))", ""),
            EXAMPLE.replace("shutdown(writer)", "shutdown(other)"),
            EXAMPLE.replace("AsyncWriteExt::shutdown", "custom::shutdown"),
            EXAMPLE.replace(
                "            AsyncWriteExt::shutdown",
                "            intervening();\n            AsyncWriteExt::shutdown",
            ),
            EXAMPLE.replace("writer: &mut BufWriter<W>", "writer: &mut W"),
        ] {
            assert_eq!(hits(&control, MANIFEST), 0, "{control}");
        }
        assert_eq!(hits(EXAMPLE, &MANIFEST.replace("=1.54.1", "1.54.1")), 0);
        assert_eq!(
            hits(
                EXAMPLE,
                &MANIFEST.replace("package = \"tokio\"", "package = \"unrelated\"")
            ),
            0
        );
    }
}
