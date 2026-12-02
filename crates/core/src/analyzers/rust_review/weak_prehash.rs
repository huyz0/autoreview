use autoreview_schema::Severity;
use tree_sitter::Node;

use super::manifest::{Dependency, Manifest};
use super::syntax::{arguments, children};
use super::weak_rsa::excluded_from_signing;
use super::{Review, RustReviewRule};

pub(super) const RULE: RustReviewRule = RustReviewRule {
    id: "rust-weak-digest-for-prehash-signature",
    category: "security",
    severity: Severity::Medium,
    semantic: false,
    title: "Rust signature uses a weak prehash digest",
    message: "Use a collision-resistant digest such as SHA-256 for new signatures and update verifiers to use the same digest.",
    reference: "https://docs.rs/signature/2.2.0/signature/hazmat/trait.PrehashSigner.html",
    cwe: Some("CWE-328"),
};

pub(super) fn check<'tree>(review: &mut Review<'tree, '_>, call: Node<'tree>, manifest: &Manifest) {
    let Some((digest, signer, algorithm)) = bound_prehash(review, call, manifest) else {
        return;
    };
    review.report_locations(
        &RULE,
        call,
        vec![
            review.location(digest),
            signer.location.clone(),
            algorithm.location.clone(),
        ],
    );
}

fn bound_prehash<'manifest, 'tree>(
    review: &Review<'tree, '_>,
    call: Node<'tree>,
    manifest: &'manifest Manifest,
) -> Option<(Node<'tree>, &'manifest Dependency, &'manifest Dependency)> {
    let source = &review.source;
    if call.kind() != "call_expression" {
        return None;
    }
    let function = call.child_by_field_name("function")?;
    if function.kind() != "scoped_identifier"
        || source.text(function.child_by_field_name("name")?) != "sign_prehash"
        || excluded_from_signing(review, call)
    {
        return None;
    }
    let known_crate = |name: &str| manifest.dependency(name).is_some();
    let resolved = source.external_path_with(function, known_crate)?;
    let (crate_name, "hazmat::PrehashSigner::sign_prehash") = resolved.split_once("::")? else {
        return None;
    };
    let signing_crate = manifest.dependency(crate_name)?;
    if signing_crate.package != "signature"
        || signing_crate.version != semver::Version::new(2, 2, 0)
    {
        return None;
    }
    let mut arguments_at_sink = arguments(call);
    let signer = arguments_at_sink.next()?;
    let reference = arguments_at_sink.next()?;
    if arguments_at_sink.next().is_some()
        || signer.kind() != "identifier"
        || reference.kind() != "reference_expression"
    {
        return None;
    }
    let definition = signature_body(call)?;
    if !is_signer_parameter(review, definition, signer, crate_name, known_crate) {
        return None;
    }
    let digest_call = reference.child_by_field_name("value")?;
    if digest_call.kind() != "call_expression" || arguments(digest_call).count() != 1 {
        return None;
    }
    let digest = digest_call.child_by_field_name("function")?;
    if digest.kind() != "scoped_identifier"
        || source.text(digest.child_by_field_name("name")?) != "digest"
    {
        return None;
    }
    let wrapper = digest.child_by_field_name("path")?;
    if wrapper.kind() != "bracketed_type" {
        return None;
    }
    let qualification = children(wrapper).find(|node| !node.is_extra())?;
    if qualification.kind() != "qualified_type" {
        return None;
    }
    let weak =
        source.external_path_with(qualification.child_by_field_name("type")?, known_crate)?;
    let (digest_crate, algorithm) = weak.split_once("::")?;
    let algorithm_crate = manifest.dependency(digest_crate)?;
    if !matches!(
        (algorithm_crate.package.as_str(), algorithm),
        ("sha1", "Sha1") | ("md-5", "Md5")
    ) || algorithm_crate.version != semver::Version::new(0, 10, 6)
    {
        return None;
    }
    let digest_trait =
        source.external_path_with(qualification.child_by_field_name("alias")?, known_crate)?;
    if digest_trait.split_once("::") != Some((digest_crate, "Digest")) {
        return None;
    }
    Some((digest, signing_crate, algorithm_crate))
}

fn signature_body(call: Node<'_>) -> Option<Node<'_>> {
    let mut statement = call;
    let parent = statement.parent()?;
    if parent.kind() == "return_expression" {
        statement = parent;
    }
    let parent = statement.parent()?;
    if parent.kind() == "expression_statement" {
        statement = parent;
    }
    let body = statement
        .parent()
        .filter(|parent| parent.kind() == "block")?;
    if children(body).find(|child| !child.is_extra())? != statement {
        return None;
    }
    let definition = body
        .parent()
        .filter(|parent| parent.kind() == "function_item")?;
    (definition.child_by_field_name("body")? == body).then_some(definition)
}

fn is_signer_parameter<'tree>(
    review: &Review<'tree, '_>,
    definition: Node<'tree>,
    signer: Node<'tree>,
    signature: &str,
    known_crate: impl Fn(&str) -> bool + Copy,
) -> bool {
    let source = &review.source;
    let Some(parameters) = definition.child_by_field_name("parameters") else {
        return false;
    };
    let Some(parameter) = children(parameters).find(|parameter| {
        parameter.kind() == "parameter"
            && parameter
                .child_by_field_name("pattern")
                .is_some_and(|pattern| {
                    pattern.kind() == "identifier" && source.text(pattern) == source.text(signer)
                })
    }) else {
        return false;
    };
    let Some(ty) = parameter.child_by_field_name("type").and_then(|ty| {
        if ty.kind() == "reference_type" {
            ty.child_by_field_name("type")
        } else {
            Some(ty)
        }
    }) else {
        return false;
    };
    let signer_trait = |bound: Node<'tree>| {
        let owner = if bound.kind() == "generic_type" {
            bound.child_by_field_name("type")
        } else {
            Some(bound)
        };
        owner
            .and_then(|owner| source.external_path_with(owner, known_crate))
            .is_some_and(|resolved| {
                resolved.split_once("::") == Some((signature, "hazmat::PrehashSigner"))
            })
    };
    if ty.kind() == "abstract_type" {
        return ty.child_by_field_name("trait").is_some_and(signer_trait);
    }
    let Some(generics) = definition.child_by_field_name("type_parameters") else {
        return false;
    };
    children(generics)
        .filter(|node| node.kind() == "type_parameter")
        .find(|node| {
            node.child_by_field_name("name")
                .is_some_and(|name| source.text(name) == source.text(ty))
        })
        .and_then(|node| node.child_by_field_name("bounds"))
        .is_some_and(|bounds| children(bounds).any(signer_trait))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proves_the_weak_digest_passed_to_the_registry_signature_trait() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        std::fs::create_dir(root.join("src")).unwrap();
        std::fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nsha1 = \"=0.10.6\"\nsignature = \"=2.2.0\"\n",
        )
        .unwrap();
        let source = r#"use sha1::{Digest, Sha1};
use signature::hazmat::PrehashSigner as Sign;

pub fn sign<S: Sign<Vec<u8>>>(signer: &S, message: &[u8]) -> Result<Vec<u8>, signature::Error> {
    Sign::sign_prehash(signer, &<Sha1 as Digest>::digest(message))
}

pub fn sign_opaque<S>(signer: &impl Sign<S>, message: &[u8]) -> Result<S, signature::Error> {
    Sign::sign_prehash(signer, &<Sha1 as Digest>::digest(message))
}

pub fn checksum(message: &[u8]) {
    let digest = <Sha1 as Digest>::digest(message);
    let _ = digest;
}
"#;
        std::fs::write(root.join("src/lib.rs"), source).unwrap();
        let hits: Vec<_> = super::super::run_rust_review(root, &["Cargo.toml".into()])
            .into_iter()
            .filter(|finding| finding.source.rule_id.as_deref() == Some(RULE.id))
            .collect();
        assert_eq!(
            hits.iter()
                .map(|hit| hit.location.range.start_line)
                .collect::<Vec<_>>(),
            [5, 9],
        );
        assert!(hits
            .iter()
            .all(|hit| hit.related_locations.as_ref().unwrap().len() == 3));
    }
}
