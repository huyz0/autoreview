use std::collections::BTreeSet;

use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{
    children, descendants, jdk,
    transport::{arguments, local_origin, one_argument},
    Hierarchy, Java,
};
use crate::analyzers::{framework_checks::Rule, sensitive_excerpts::SensitiveExcerpts};

const JWT: &str = "com.auth0.jwt.JWT";
const ALGORITHM: &str = "com.auth0.jwt.algorithms.Algorithm";
const DOCS: &str = "https://github.com/auth0/java-jwt#usage";

const UNSIGNED: Rule = Rule {
    id: "java-auth0-jwt-none-signing",
    category: "security",
    subcategories: &["authentication.jwt"],
    title: "Auth0 JWT builder produces a token without a signature",
    message: "Sign the token with an approved algorithm and configure verification to require that algorithm.",
    reference: DOCS,
};
const HARD_CODED: Rule = Rule {
    id: "java-auth0-jwt-hardcoded-hmac-key",
    category: "security",
    subcategories: &["secrets.hardcoded-credentials"],
    title: "Auth0 JWT signing uses an HMAC key embedded in source",
    message: "Load the signing key from a managed secret and rotate the committed key.",
    reference: DOCS,
};
pub(in crate::analyzers::framework_checks) const RULES: [&Rule; 2] = [&UNSIGNED, &HARD_CODED];

struct Signing<'tree> {
    algorithm: Node<'tree>,
    builder_root: Node<'tree>,
    builder_definition: Option<Node<'tree>>,
    algorithm_definition: Option<Node<'tree>>,
}

pub(super) fn findings(
    java: &Java<'_>,
    types: &Hierarchy,
    sensitive: &mut SensitiveExcerpts,
) -> Vec<AgentFinding> {
    let mut findings = Vec::new();
    let mut reported = BTreeSet::new();
    for call in descendants(java.root).filter(|node| {
        node.kind() == "method_invocation" && java.field(*node, "name") == Some("sign")
    }) {
        let Some(signing) = signed_algorithm(java, types, call) else {
            continue;
        };
        let algorithm = signing.algorithm;
        let Some(site) = algorithm.child_by_field_name("name") else {
            continue;
        };
        let (rule, cwe, definition) = match java.text(site) {
            "none" if arguments(algorithm).is_some_and(|mut args| args.next().is_none()) => {
                (&UNSIGNED, "CWE-327", None)
            }
            "HMAC256" | "HMAC384" | "HMAC512" => {
                let Some((literal, definition)) = hardcoded_key(java, algorithm) else {
                    continue;
                };
                sensitive.add(java.path, java.location(literal).range);
                (&HARD_CODED, "CWE-798", definition.or(Some(literal)))
            }
            _ => continue,
        };
        if !reported.insert(site.start_byte()) {
            continue;
        }
        let mut anchor = java.location(site);
        anchor.snippet = if definition.is_some() {
            "Auth0 Algorithm uses an embedded HMAC key"
        } else {
            "Auth0 Algorithm.none()"
        }
        .into();
        let mut related = Vec::new();
        for (evidence, snippet) in [
            (call.child_by_field_name("name"), "Auth0 JWT signing call"),
            (
                call.child_by_field_name("arguments"),
                "Algorithm passed to signing call",
            ),
            (
                signing.builder_definition.or(Some(signing.builder_root)),
                "Auth0 JWT builder bound here",
            ),
            (
                signing.algorithm_definition.or(Some(algorithm)),
                "Signing algorithm bound here",
            ),
            (
                binding_import(java, signing.builder_root, JWT),
                "Auth0 JWT import",
            ),
            (
                binding_import(java, algorithm, ALGORITHM),
                "Auth0 Algorithm import",
            ),
            (definition, "Signing key defined here"),
        ] {
            if let Some(node) = evidence {
                let mut location = java.location(node);
                location.snippet = snippet.into();
                if !related
                    .iter()
                    .any(|other: &autoreview_schema::Location| other.range == location.range)
                {
                    related.push(location);
                }
            }
        }
        let mut finding = rule.finding(anchor, related);
        if let Some(meta) = &mut finding.meta {
            meta.insert("cwe".into(), serde_json::json!([cwe]));
        }
        findings.push(finding);
    }
    findings
}

fn signed_algorithm<'tree>(
    java: &Java<'tree>,
    types: &Hierarchy,
    call: Node<'tree>,
) -> Option<Signing<'tree>> {
    if call.has_error() {
        return None;
    }
    let (builder, builder_definition) =
        local_origin(java, call.child_by_field_name("object")?, false)?;
    let builder_root = auth0_builder_root(java, types, builder)?;
    let (algorithm, algorithm_definition) = local_origin(java, one_argument(call)?, false)?;
    if algorithm.kind() != "method_invocation"
        || !jdk::standard_receiver(
            java,
            types,
            algorithm.child_by_field_name("object")?,
            ALGORITHM,
        )
    {
        return None;
    }
    Some(Signing {
        algorithm,
        builder_root,
        builder_definition,
        algorithm_definition,
    })
}

fn binding_import<'tree>(
    java: &Java<'tree>,
    call: Node<'tree>,
    qualified: &str,
) -> Option<Node<'tree>> {
    let (package, short) = qualified.rsplit_once('.')?;
    if java.field(call, "object")? != short {
        return None;
    }
    let explicit = java.imports.contains_key(short);
    children(java.root).find(|node| {
        if node.kind() != "import_declaration" {
            return false;
        }
        let imported = java.import_name(*node);
        if explicit {
            imported == qualified
        } else {
            imported.strip_suffix(".*") == Some(package)
        }
    })
}

fn auth0_builder_root<'tree>(
    java: &Java<'tree>,
    types: &Hierarchy,
    mut node: Node<'tree>,
) -> Option<Node<'tree>> {
    while node.kind() == "method_invocation" {
        let owner = node.child_by_field_name("object")?;
        match java.field(node, "name") {
            Some("create") => {
                return (arguments(node).is_some_and(|mut args| args.next().is_none())
                    && jdk::standard_receiver(java, types, owner, JWT))
                .then_some(node);
            }
            Some(
                "withIssuer" | "withSubject" | "withExpiresAt" | "withNotBefore" | "withIssuedAt"
                | "withJWTId" | "withHeader" | "withPayload" | "withNullClaim" | "withKeyId",
            ) if one_argument(node).is_some() => {}
            Some("withClaim" | "withArrayClaim")
                if arguments(node).is_some_and(|args| args.count() == 2) => {}
            Some("withAudience") if arguments(node).is_some() => {}
            _ => return None,
        }
        node = owner;
    }
    None
}

fn hardcoded_key<'tree>(
    java: &Java<'tree>,
    algorithm: Node<'tree>,
) -> Option<(Node<'tree>, Option<Node<'tree>>)> {
    let (literal, definition) = local_origin(java, one_argument(algorithm)?, false)?;
    (!jdk::literal(java, literal)?.is_empty()).then_some((literal, definition))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth0_requires_a_proven_sign_and_redacts_the_bound_literal() {
        let root = tempfile::tempdir().unwrap();
        let path = "Tokens.java";
        let source = r#"import com.auth0.jwt.JWT;
import com.auth0.jwt.algorithms.Algorithm;
class Tokens {
    void matches(String managedKey) {
        var key = "fixture-canary-auth0-signing";
        var hmac = Algorithm.HMAC384(key);
        JWT.create().withIssuer("fixture").sign(hmac);
        var unsigned = Algorithm.none();
        JWT.create().sign(unsigned);
        JWT.create().sign(Algorithm.HMAC512(managedKey));
        var unused = Algorithm.none();
        var reassigned = Algorithm.none();
        reassigned = hmac;
        JWT.create().sign(reassigned);
    }
}
"#;
        std::fs::write(root.path().join(path), source).unwrap();
        let hits: Vec<_> = super::super::run(root.path(), &[path.into()])
            .into_iter()
            .filter(|hit| {
                RULES
                    .iter()
                    .any(|rule| hit.source.rule_id.as_deref() == Some(rule.id))
            })
            .collect();
        let lines: Vec<_> = hits
            .iter()
            .map(|hit| hit.location.range.start_line)
            .collect();
        assert_eq!(lines, [6, 8]);
        assert!(!serde_json::to_string(&hits)
            .unwrap()
            .contains("fixture-canary-auth0-signing"));
        assert!(hits[0]
            .related_locations
            .as_ref()
            .unwrap()
            .iter()
            .any(|location| location.range.start_line == 5));
    }
}
