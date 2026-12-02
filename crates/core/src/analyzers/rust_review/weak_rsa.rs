use autoreview_schema::Severity;
use tree_sitter::Node;

use super::manifest::Manifest;
use super::syntax::{ancestors, arguments, attributes, children, descendants};
use super::{Review, RustReviewRule};

pub(super) const RULE: RustReviewRule = RustReviewRule {
    id: "rust-rsa-signing-weak-digest",
    category: "security",
    severity: Severity::Medium,
    semantic: false,
    title: "RSA signing key selects a weak digest",
    message: "Use a collision-resistant digest such as SHA-256 for new signatures and coordinate the digest change with verifiers.",
    reference: "https://docs.rs/rsa/0.9.10/rsa/pkcs1v15/struct.SigningKey.html#method.new",
    cwe: Some("CWE-328"),
};

pub(super) fn has_unresolved_item_expansion(root: Node<'_>) -> bool {
    descendants(root).any(|node| {
        if node.kind() != "macro_invocation" {
            return false;
        }
        let container = node.parent().and_then(|parent| {
            if parent.kind() == "expression_statement" {
                parent.parent()
            } else {
                Some(parent)
            }
        });
        container
            .is_some_and(|node| matches!(node.kind(), "source_file" | "declaration_list" | "block"))
    })
}

pub(super) fn excluded_from_signing(review: &Review<'_, '_>, call: Node<'_>) -> bool {
    std::iter::once(call).chain(ancestors(call)).any(|item| {
        review.source.is_test_item(item)
            || attributes(item).any(|attribute| {
                review
                    .source
                    .text(attribute)
                    .split_whitespace()
                    .collect::<String>()
                    == "cfg(any())"
            })
    })
}

pub(super) fn check<'tree>(review: &mut Review<'tree, '_>, call: Node<'tree>, manifest: &Manifest) {
    let matches = || {
        if call.kind() != "call_expression" {
            return None;
        }
        let function = call.child_by_field_name("function")?;
        if function.kind() != "scoped_identifier" {
            return None;
        }
        let name = function.child_by_field_name("name")?;
        let signing_type = function.child_by_field_name("path")?;
        if review.source.text(name) != "new"
            || signing_type.kind() != "generic_type"
            || arguments(call).count() != 1
            || excluded_from_signing(review, call)
        {
            return None;
        }
        let is_external = |name: &str| manifest.dependency(name).is_some();
        let outer = review
            .source
            .external_path_with(signing_type, is_external)?;
        let (rsa_root, "pkcs1v15::SigningKey") = outer.split_once("::")? else {
            return None;
        };
        let rsa = manifest.dependency(rsa_root)?;
        if rsa.package != "rsa"
            || (rsa.version.major, rsa.version.minor, rsa.version.patch) != (0, 9, 10)
        {
            return None;
        }
        let generics = signing_type.child_by_field_name("type_arguments")?;
        let mut types = children(generics).filter(|node| !node.is_extra());
        let digest = types.next()?;
        if types.next().is_some()
            || !matches!(digest.kind(), "type_identifier" | "scoped_type_identifier")
        {
            return None;
        }
        let inner = review.source.external_path_with(digest, is_external)?;
        let (digest_root, ty) = inner.split_once("::")?;
        let dependency = manifest.dependency(digest_root)?;
        if !matches!(
            (dependency.package.as_str(), ty),
            ("sha1", "Sha1") | ("md-5", "Md5")
        ) || (
            dependency.version.major,
            dependency.version.minor,
            dependency.version.patch,
        ) != (0, 10, 6)
            || !dependency.explicit_oid
        {
            return None;
        }
        Some((
            digest,
            vec![
                review.location(function),
                rsa.location.clone(),
                dependency.location.clone(),
            ],
        ))
    };
    if let Some((digest, evidence)) = matches() {
        review.report_locations(&RULE, digest, evidence);
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::RULE;
    use crate::analyzers::rust_review::run_rust_review;

    #[test]
    fn rust_signing_digest_uses_dependency_identity_from_the_checked_snapshot() {
        let source = r#"use signer::pkcs1v15::SigningKey as Key;
use legacy_hash::Md5 as Digest;
pub fn signing_key(key: signer::RsaPrivateKey) -> Key<Digest> {
    Key::<Digest>::new(key)
}
"#;
        let manifest = r#"[package]
name = "fixture"
version = "0.1.0"
edition = "2021"

[dependencies]
signer = { package = "rsa", version = "=0.9.10" }
legacy-hash = { package = "md-5", version = "=0.10.6", features = ["oid"] }
"#;
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        let fixture = |name: &str, manifest: &str, source: &str| {
            let case = root.join(name);
            std::fs::create_dir_all(case.join("src")).unwrap();
            std::fs::write(case.join("Cargo.toml"), manifest).unwrap();
            std::fs::write(case.join("src/lib.rs"), source).unwrap();
            case
        };
        let head = fixture("head", manifest, source);
        let findings = |snapshot: &Path, paths: &[&str]| {
            let paths = paths
                .iter()
                .map(|path| (*path).to_owned())
                .collect::<Vec<_>>();
            run_rust_review(snapshot, &paths)
                .into_iter()
                .filter(|item| item.source.rule_id.as_deref() == Some(RULE.id))
                .collect::<Vec<_>>()
        };
        for paths in [
            ["src/lib.rs"].as_slice(),
            ["Cargo.toml"].as_slice(),
            ["Cargo.toml", "src/lib.rs"].as_slice(),
        ] {
            let actual = findings(&head, paths);
            assert_eq!(actual.len(), 1);
            let finding = &actual[0];
            assert_eq!(finding.location.path, "src/lib.rs");
            assert_eq!(finding.location.range.start_line, 4);
            assert_eq!(finding.location.snippet, "Digest");
            let related = finding.related_locations.as_ref().unwrap();
            let evidence = related
                .iter()
                .map(|item| (item.path.as_str(), item.range.start_line))
                .collect::<Vec<_>>();
            assert_eq!(
                evidence,
                [("src/lib.rs", 4), ("Cargo.toml", 7), ("Cargo.toml", 8)]
            );
        }
        let broad = fixture("base", &manifest.replace("=0.9.10", "0.9.10"), source);
        assert!(findings(&broad, &["Cargo.toml", "src/lib.rs"]).is_empty());
        let lookalike = fixture("lookalike", &manifest.replace("md-5", "md5"), source);
        assert!(findings(&lookalike, &["src/lib.rs"]).is_empty());
        let inactive = fixture("inactive", &manifest.replace("\"oid\"", "\"std\""), source);
        assert!(findings(&inactive, &["src/lib.rs"]).is_empty());
        let redirected = fixture(
            "patched",
            &format!("{manifest}\n[patch.crates-io]\nrsa = {{ path = \"local\" }}\n"),
            source,
        );
        assert!(findings(&redirected, &["src/lib.rs"]).is_empty());
        let hidden_source = format!("include!(\"external_items.rs\");\n{source}");
        let hidden = fixture("generated", manifest, &hidden_source);
        std::fs::write(hidden.join("src/external_items.rs"), "mod unrelated {}").unwrap();
        assert!(findings(&hidden, &["src/lib.rs"]).is_empty());
        for (name, cfg) in [("test-module", "test"), ("disabled-module", "any()")] {
            let gated = fixture(
                name,
                manifest,
                &format!("#[cfg({cfg})]\nmod support {{\n{source}}}\n"),
            );
            assert!(findings(&gated, &["src/lib.rs"]).is_empty());
        }
        let zero_argument_function = r#"use signer::pkcs1v15::SigningKey as Key;
use legacy_hash::Md5 as Digest;
fn check_fixture() {
    let Some(key) = None::<signer::RsaPrivateKey> else { return; };
    let _key = Key::<Digest>::new(key);
}
"#;
        let ordinary = fixture("ordinary", manifest, zero_argument_function);
        assert_eq!(findings(&ordinary, &["src/lib.rs"]).len(), 1);
        let test_function = fixture(
            "test-function",
            manifest,
            &zero_argument_function.replace("fn check_fixture", "#[test]\nfn check_fixture"),
        );
        assert!(findings(&test_function, &["src/lib.rs"]).is_empty());
        #[cfg(any(unix, windows))]
        {
            let alias = root.join("alias");
            std::fs::create_dir(&alias).unwrap();
            std::fs::write(alias.join("Cargo.toml"), manifest.replace("md-5", "md5")).unwrap();
            #[cfg(unix)]
            let link = std::os::unix::fs::symlink(head.join("src"), alias.join("src"));
            #[cfg(windows)]
            let link = std::os::windows::fs::symlink_dir(head.join("src"), alias.join("src"));
            if link.is_ok() {
                assert!(findings(root, &["alias/Cargo.toml", "alias/src/lib.rs"]).is_empty());
            }
        }
    }
}
