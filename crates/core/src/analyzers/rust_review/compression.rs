use autoreview_schema::Severity;
use tree_sitter::Node;

use super::basics::call_path;
use super::manifest::{Dependency, Manifest};
use super::syntax::{
    arguments, attributes, borrowed_binding, children, is_comment, preceding, try_operand, Source,
};
use super::{Review, RustReviewRule};

pub(super) const COMPRESSED_LIMIT: RustReviewRule = RustReviewRule {
    id: "rust-decompression-limit-applies-to-compressed-input",
    category: "security",
    severity: Severity::Medium,
    semantic: false,
    title: "Input limit leaves decoded bytes uncapped",
    message: "Take limits bytes entering the decoder. This read accumulates the decoded bytes without a decoded-size cap. Enforce an output limit and handle data that exceeds it.",
    reference: "https://docs.rs/flate2/1.1.9/flate2/read/index.html",
    cwe: Some("CWE-409"),
};

pub(super) const UNOBSERVED_FINISH: RustReviewRule = RustReviewRule {
    id: "rust-gzip-drop-hides-finalization-error",
    category: "correctness",
    severity: Severity::Medium,
    semantic: false,
    title: "Dropping the gzip encoder can hide finalization errors",
    message: "The function checks the input write and reports success after dropping the encoder. Drop ignores finalization errors. Observe finish or try_finish before returning success.",
    reference: "https://docs.rs/flate2/1.1.9/flate2/write/struct.GzEncoder.html#method.try_finish",
    cwe: None,
};

pub(super) fn may_use_compression(text: &str) -> bool {
    ["GzDecoder", "ZlibDecoder", "DeflateDecoder", "GzEncoder"]
        .into_iter()
        .any(|name| text.contains(name))
}

pub(super) fn check<'t>(review: &mut Review<'t, '_>, call: Node<'t>, manifest: &Manifest) {
    if call.kind() != "call_expression" {
        return;
    }
    if let Some((decoder, limit, dependency)) = compressed_limit(&review.source, call, manifest) {
        review.report_locations(
            &COMPRESSED_LIMIT,
            call,
            vec![
                review.location(decoder),
                review.location(limit),
                dependency.location.clone(),
            ],
        );
    }
    if let Some((encoder, write, dependency)) = dropped_encoder(&review.source, call, manifest) {
        review.report_locations(
            &UNOBSERVED_FINISH,
            call,
            vec![
                review.location(encoder),
                review.location(write),
                dependency.location.clone(),
            ],
        );
    }
}

fn compressed_limit<'t, 'm>(
    source: &Source<'t, '_>,
    read: Node<'t>,
    manifest: &'m Manifest,
) -> Option<(Node<'t>, Node<'t>, &'m Dependency)> {
    if !matches!(
        call_path(source, read).as_deref(),
        Some("std::io::Read::read_to_end" | "std::io::Read::read_to_string")
    ) {
        return None;
    }
    let receiver = arguments(read).next()?;
    if receiver.kind() != "reference_expression"
        || !children(receiver).any(|part| part.kind() == "mutable_specifier")
    {
        return None;
    }
    let receiver = receiver.child_by_field_name("value")?;
    let decoder = if receiver.kind() == "identifier" {
        let declaration = source.local_binding(receiver)?;
        let result = read
            .parent()
            .filter(|node| node.kind() == "try_expression")
            .unwrap_or(read);
        let statement = result.parent()?;
        if statement.kind() != "expression_statement"
            || preceding(statement)? != declaration
            || attributes(declaration).next().is_some()
        {
            return None;
        }
        declaration.child_by_field_name("value")?
    } else {
        receiver
    };
    let (path, dependency) = flate2_call(source, decoder, manifest)?;
    if !matches!(
        path.as_str(),
        "read::GzDecoder::new"
            | "read::MultiGzDecoder::new"
            | "read::ZlibDecoder::new"
            | "read::DeflateDecoder::new"
    ) {
        return None;
    }
    let limit = arguments(decoder).next()?;
    if call_path(source, limit).as_deref() != Some("std::io::Read::take") {
        return None;
    }
    let amount = arguments(limit).nth(1)?;
    let text = source.text(amount).trim_end_matches("u64");
    let digits = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0o"))
        .or_else(|| text.strip_prefix("0b"))
        .unwrap_or(text);
    let zero = amount.kind() == "integer_literal"
        && digits.chars().all(|digit| matches!(digit, '0' | '_'));
    (!zero).then_some((decoder, limit, dependency))
}

fn dropped_encoder<'t, 'm>(
    source: &Source<'t, '_>,
    drop: Node<'t>,
    manifest: &'m Manifest,
) -> Option<(Node<'t>, Node<'t>, &'m Dependency)> {
    let function = drop.child_by_field_name("function")?;
    if !matches!(
        source.external_path(function).as_deref(),
        Some("std::mem::drop" | "core::mem::drop")
    ) && !(source.unshadowed_prelude(function, "drop") && source.declaration(function).is_none())
    {
        return None;
    }
    let statement = drop.parent()?;
    let block = statement.parent()?;
    let parent = block.parent()?;
    if statement.kind() != "expression_statement"
        || block.kind() != "block"
        || parent.kind() != "function_item"
        || parent.child_by_field_name("body")? != block
    {
        return None;
    }

    let mut following = std::iter::successors(statement.next_named_sibling(), |node| {
        node.next_named_sibling()
    })
    .filter(|node| !is_comment(*node));
    let success = following.next()?;
    let constructor = success.child_by_field_name("function")?;
    if following.next().is_some()
        || !(matches!(
            source.external_path(constructor).as_deref(),
            Some("core::result::Result::Ok" | "std::result::Result::Ok")
        ) || source.unshadowed_prelude(constructor, "Ok")
            && source.declaration(constructor).is_none())
        || arguments(success).next()?.kind() != "unit_expression"
    {
        return None;
    }

    let encoder_binding = source.local_binding(arguments(drop).next()?)?;
    let write_statement = preceding(statement)?;
    if write_statement.kind() != "expression_statement"
        || preceding(write_statement)? != encoder_binding
        || attributes(encoder_binding).next().is_some()
    {
        return None;
    }
    let write = try_operand(write_statement.named_child(0)?)?;
    if call_path(source, write).as_deref() != Some("std::io::Write::write_all")
        || borrowed_binding(source, arguments(write).next()?, true)? != encoder_binding
    {
        return None;
    }
    let encoder = encoder_binding.child_by_field_name("value")?;
    let (path, dependency) = flate2_call(source, encoder, manifest)?;
    (path == "write::GzEncoder::new").then_some((encoder, write, dependency))
}

fn flate2_call<'t, 'm>(
    source: &Source<'t, '_>,
    call: Node<'t>,
    manifest: &'m Manifest,
) -> Option<(String, &'m Dependency)> {
    if call.kind() != "call_expression" {
        return None;
    }
    let function = call.child_by_field_name("function")?;
    let path = source.external_path_with(function, |name| manifest.dependency(name).is_some())?;
    let (crate_name, call_path) = path.split_once("::")?;
    let dep = manifest.dependency(crate_name)?;
    (dep.package == "flate2"
        && matches!(
            (dep.version.major, dep.version.minor, dep.version.patch),
            (1, 1, 9..=11)
        ))
    .then_some((call_path.to_owned(), dep))
}

#[cfg(test)]
mod tests {
    use super::{COMPRESSED_LIMIT, UNOBSERVED_FINISH};
    use crate::analyzers::rust_review::run_rust_review;

    const MANIFEST: &str = r#"
        [package]
        name = "defensive-io"
        version = "0.1.0"
        edition = "2021"

        [dependencies]
        gzip = { package = "flate2", version = "=1.1.9" }
    "#;

    fn hits(source: &str, manifest: &str, paths: &[&str], id: &str) -> usize {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path();
        std::fs::create_dir(path.join("src")).unwrap();
        std::fs::write(path.join("src/lib.rs"), source).unwrap();
        std::fs::write(path.join("Cargo.toml"), manifest).unwrap();
        let files: Vec<_> = paths.iter().map(|path| (*path).to_owned()).collect();
        run_rust_review(path, &files)
            .iter()
            .filter(|finding| finding.source.rule_id.as_deref() == Some(id))
            .count()
    }

    #[test]
    fn verifies_a_compressed_input_limit_feeds_an_unbounded_decode() {
        let source = r#"
            use gzip::read::GzDecoder as Decoder;
            use std::io::{Read, Result};
            pub fn decode(input: impl Read, max: u64, out: &mut Vec<u8>) -> Result<()> {
                let mut decoded = Decoder::new(Read::take(input, max));
                Read::read_to_end(&mut decoded, out)?;
                Ok(())
            }
        "#;
        assert_eq!(
            hits(source, MANIFEST, &["src/lib.rs"], COMPRESSED_LIMIT.id),
            1
        );
        assert_eq!(
            hits(source, MANIFEST, &["Cargo.toml"], COMPRESSED_LIMIT.id),
            1
        );
        assert_eq!(
            hits(
                &source
                    .replace(
                        "let mut decoded = Decoder::new(Read::take(input, max));",
                        ""
                    )
                    .replace(
                        "&mut decoded, out",
                        "&mut Decoder::new(Read::take(input, max)), out"
                    ),
                MANIFEST,
                &["src/lib.rs"],
                COMPRESSED_LIMIT.id,
            ),
            1
        );
        for control in [
            source.replace("Read::take(input, max)", "Read::take(input, 0_u64)"),
            source.replace("&mut decoded, out", "&mut Read::take(decoded, max), out"),
            source.replace(
                "Decoder::new(Read::take(input, max))",
                "Decoder::new(input)",
            ),
            source.replace("Read::read_to_end", "custom::read_to_end"),
            source.replace(
                "Read::read_to_end",
                "check(&mut decoded); Read::read_to_end",
            ),
            source.replace("use gzip::", "use local::"),
        ] {
            assert_eq!(
                hits(&control, MANIFEST, &["src/lib.rs"], COMPRESSED_LIMIT.id),
                0,
                "{control}"
            );
        }
        for patch in ["=1.1.10", "=1.1.11"] {
            let changed = MANIFEST.replace("=1.1.9", patch);
            assert_eq!(
                hits(source, &changed, &["src/lib.rs"], COMPRESSED_LIMIT.id),
                1
            );
        }
        for dependency in ["1.1.9", "=1.1.8"] {
            let changed = MANIFEST.replace("=1.1.9", dependency);
            assert_eq!(
                hits(source, &changed, &["src/lib.rs"], COMPRESSED_LIMIT.id),
                0
            );
        }
    }

    #[test]
    fn verifies_flate2_drop_can_discard_a_finish_error_before_success() {
        let source = r#"
            use gzip::{write::GzEncoder as Encoder, Compression};
            use std::io::{Result, Write};
            pub fn encode(out: impl Write, bytes: &[u8]) -> Result<()> {
                let mut encoder = Encoder::new(out, Compression::default());
                Write::write_all(&mut encoder, bytes)?;
                drop(encoder);
                Ok(())
            }
        "#;
        assert_eq!(
            hits(source, MANIFEST, &["src/lib.rs"], UNOBSERVED_FINISH.id),
            1
        );
        for patch in ["=1.1.10", "=1.1.11"] {
            let changed = MANIFEST.replace("=1.1.9", patch);
            assert_eq!(
                hits(source, &changed, &["Cargo.toml"], UNOBSERVED_FINISH.id),
                1
            );
        }
        for control in [
            source.replace("drop(encoder);", "encoder.finish()?;"),
            source.replace("drop(encoder);", "encoder.try_finish()?; drop(encoder);"),
            source.replace("drop(encoder);", "custom::drop(encoder);"),
            source.replace(
                "Write::write_all(&mut encoder",
                "Write::write_all(&mut other",
            ),
            source.replace("Ok(())", "Err(std::io::ErrorKind::Other.into())"),
            source.replace("use gzip::", "use local::"),
        ] {
            assert_eq!(
                hits(&control, MANIFEST, &["src/lib.rs"], UNOBSERVED_FINISH.id),
                0,
                "{control}"
            );
        }
    }
}
