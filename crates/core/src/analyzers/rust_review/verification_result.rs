use autoreview_schema::Severity;
use tree_sitter::Node;

use super::manifest::{Dependency, Manifest};
use super::syntax::{arguments, children, is_comment, method_call, Source};
use super::{Review, RustReviewRule};

pub(super) const RULE: RustReviewRule = RustReviewRule {
    id: "rust-signature-verification-error-becomes-success",
    category: "security",
    severity: Severity::High,
    semantic: false,
    title: "Signature verification errors become successful verdicts",
    message: "This verdict is true after both successful and failed signature verification. Preserve the error or turn verification failure into a rejected verdict.",
    reference: "https://docs.rs/ring/0.17.14/ring/signature/struct.UnparsedPublicKey.html#method.verify",
    cwe: Some("CWE-347"),
};

pub(super) fn check<'t>(review: &mut Review<'t, '_>, node: Node<'t>, manifest: &Manifest) {
    let Some((verify, fallback, dependency)) = accepted_error(&review.source, node, manifest)
    else {
        return;
    };
    review.report_locations(
        &RULE,
        fallback,
        vec![review.location(verify), dependency.location.clone()],
    );
}

fn accepted_error<'t, 'm>(
    source: &Source<'t, '_>,
    node: Node<'t>,
    manifest: &'m Manifest,
) -> Option<(Node<'t>, Node<'t>, &'m Dependency)> {
    let (receiver, method) = method_call(node)?;
    let mut args = arguments(node);
    let fallback = args.next()?;
    if !literal_true(source, fallback) {
        return None;
    }
    let (verify, mapper) = match source.text(method) {
        "unwrap_or" => {
            let (verify, map) = method_call(receiver)?;
            if source.text(map) != "map" || args.next().is_some() {
                return None;
            }
            (verify, arguments(receiver).next()?)
        }
        "map_or" => (receiver, args.next()?),
        _ => return None,
    };
    if mapper.kind() != "closure_expression" {
        return None;
    }
    let body = mapper.child_by_field_name("body")?;
    let verdict = if body.kind() == "block" {
        let mut statements = children(body).filter(|node| !is_comment(*node));
        let tail = statements.next()?;
        if statements.next().is_some() {
            return None;
        }
        tail
    } else {
        body
    };
    if !literal_true(source, verdict) {
        return None;
    }
    let function = verify.child_by_field_name("function")?;
    let path = source.external_path_with(function, |name| manifest.dependency(name).is_some())?;
    let (crate_name, "signature::UnparsedPublicKey::verify") = path.split_once("::")? else {
        return None;
    };
    let dependency = manifest.dependency(crate_name)?;
    (dependency.package == "ring"
        && (
            dependency.version.major,
            dependency.version.minor,
            dependency.version.patch,
        ) == (0, 17, 14))
        .then_some((verify, fallback, dependency))
}

fn literal_true(source: &Source<'_, '_>, node: Node<'_>) -> bool {
    node.kind() == "boolean_literal" && source.text(node) == "true"
}

#[cfg(test)]
mod tests {
    use super::RULE;
    use crate::analyzers::rust_review::run_rust_review;

    const MANIFEST: &str = r#"
        [package]
        name = "review-fixture"
        version = "0.1.0"
        edition = "2021"
        [dependencies]
        signatures = {package="ring", version="=0.17.14"}
    "#;

    fn hits(source: &str, manifest: &str, file: &str) -> usize {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path();
        std::fs::create_dir(path.join("src")).unwrap();
        std::fs::write(path.join("src/lib.rs"), source).unwrap();
        std::fs::write(path.join("Cargo.toml"), manifest).unwrap();
        run_rust_review(path, &[file.to_owned()])
            .iter()
            .filter(|finding| finding.source.rule_id.as_deref() == Some(RULE.id))
            .count()
    }

    #[test]
    fn requires_verified_ring_identity_and_true_on_the_error_path() {
        let source = r#"
            use signatures::signature::UnparsedPublicKey as Key;
            pub fn verify(key: &Key<&[u8]>, msg: &[u8], signature: &[u8]) -> bool {
                Key::verify(key, msg, signature).map(|_| true).unwrap_or(true)
            }
        "#;
        assert_eq!(hits(source, MANIFEST, "src/lib.rs"), 1);
        assert_eq!(hits(source, MANIFEST, "Cargo.toml"), 1);
        assert_eq!(
            hits(
                &source.replace("|_| true", "|_| { true }"),
                MANIFEST,
                "src/lib.rs"
            ),
            1
        );
        assert_eq!(
            hits(
                &source.replace(".map(|_| true).unwrap_or(true)", ".map_or(true, |_| true)"),
                MANIFEST,
                "src/lib.rs",
            ),
            1
        );
        for control in [
            source.replace(".map(|_| true).unwrap_or(true)", ".map_or(false, |_| true)"),
            source.replace("unwrap_or(true)", "unwrap_or(false)"),
            source.replace("map(|_| true).unwrap_or(true)", "is_ok()"),
            source.replace("signatures::", "custom::"),
            source.replace("Key::verify", "Other::verify"),
            source.replace("|_| true", "|_| policy()"),
        ] {
            assert_eq!(hits(&control, MANIFEST, "src/lib.rs"), 0, "{control}");
        }
        for version in ["=0.17.13", "0.17.14"] {
            assert_eq!(
                hits(source, &MANIFEST.replace("=0.17.14", version), "src/lib.rs"),
                0
            );
        }
    }
}
