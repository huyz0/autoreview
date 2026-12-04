use std::collections::BTreeSet;

use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{
    descendants, jdk, servlet_cookie,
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
const UNVERIFIED_PRINCIPAL: Rule = Rule {
    id: "java-auth0-unverified-jwt-authentication",
    category: "security",
    subcategories: &["authentication.jwt"],
    title: "An unverified Auth0 JWT supplies a Spring Security principal",
    message: "Verify the token signature and required claims before establishing the authenticated principal.",
    reference: DOCS,
};
pub(in crate::analyzers::framework_checks) const RULES: [&Rule; 3] =
    [&UNSIGNED, &HARD_CODED, &UNVERIFIED_PRINCIPAL];

const SECURITY_CONTEXT: &str = "org.springframework.security.core.context.SecurityContextHolder";
const AUTHENTICATION: &str =
    "org.springframework.security.authentication.UsernamePasswordAuthenticationToken";
const SERVLET_REQUESTS: &[&str] = &[
    "javax.servlet.http.HttpServletRequest",
    "jakarta.servlet.http.HttpServletRequest",
];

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
                signing
                    .builder_root
                    .child_by_field_name("object")
                    .and_then(|owner| jdk::binding_import(java, owner, JWT)),
                "Auth0 JWT import",
            ),
            (
                algorithm
                    .child_by_field_name("object")
                    .and_then(|owner| jdk::binding_import(java, owner, ALGORITHM)),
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

pub(super) fn unverified_authentication(java: &Java<'_>, types: &Hierarchy) -> Vec<AgentFinding> {
    descendants(java.root)
        .filter(|call| {
            call.kind() == "method_invocation"
                && !call.has_error()
                && java.field(*call, "name") == Some("setAuthentication")
        })
        .filter_map(|call| {
            let context = local_origin(java, call.child_by_field_name("object")?, false)?.0;
            if java.field(context, "name") != Some("getContext")
                || arguments(context)?.next().is_some()
                || !jdk::standard_receiver(
                    java,
                    types,
                    context.child_by_field_name("object")?,
                    SECURITY_CONTEXT,
                )
            {
                return None;
            }
            let authentication = local_origin(java, one_argument(call)?, false)?.0;
            let stock_authentication =
                super::transport::constructor_of(java, types, authentication, AUTHENTICATION)
                    || (authentication.kind() == "method_invocation"
                        && java.field(authentication, "name") == Some("authenticated")
                        && jdk::standard_receiver(
                            java,
                            types,
                            authentication.child_by_field_name("object")?,
                            AUTHENTICATION,
                        ));
            if !stock_authentication {
                return None;
            }
            let [principal, _, _] = arguments(authentication)?
                .collect::<Vec<_>>()
                .try_into()
                .ok()?;
            let principal = local_origin(java, principal, false)?.0;
            let decoded = claim_receiver(java, principal)?;
            let decode = local_origin(java, decoded, false)?.0;
            if java.field(decode, "name") != Some("decode")
                || !jdk::standard_receiver(java, types, decode.child_by_field_name("object")?, JWT)
            {
                return None;
            }
            let token = local_origin(java, one_argument(decode)?, false)?.0;
            if !request_data(java, types, token) || earlier_verification(java, call, token) {
                return None;
            }
            let mut anchor = java.location(call.child_by_field_name("name")?);
            anchor.snippet = "Spring Security authentication receives decoded JWT claims".into();
            let mut decode_site = java.location(decode.child_by_field_name("name")?);
            decode_site.snippet = "JWT decoded without signature verification".into();
            let mut token_site = java.location(token.child_by_field_name("name")?);
            token_site.snippet = "Token taken from the servlet request".into();
            Some(UNVERIFIED_PRINCIPAL.finding(anchor, vec![decode_site, token_site]))
        })
        .collect()
}

fn claim_receiver<'tree>(java: &Java<'tree>, claim: Node<'tree>) -> Option<Node<'tree>> {
    if claim.kind() != "method_invocation" || arguments(claim)?.next().is_some() {
        return None;
    }
    let receiver = claim.child_by_field_name("object")?;
    match java.field(claim, "name")? {
        "getSubject" => Some(receiver),
        "asString"
            if java.field(receiver, "name") == Some("getClaim")
                && one_argument(receiver).is_some() =>
        {
            receiver.child_by_field_name("object")
        }
        _ => None,
    }
}

fn request_data<'tree>(java: &Java<'tree>, types: &Hierarchy, node: Node<'tree>) -> bool {
    let Some(request) = node
        .child_by_field_name("object")
        .and_then(|receiver| servlet_cookie::bound_type(java, receiver))
    else {
        return false;
    };
    node.kind() == "method_invocation"
        && matches!(java.field(node, "name"), Some("getHeader" | "getParameter"))
        && one_argument(node).is_some()
        && SERVLET_REQUESTS
            .iter()
            .any(|candidate| jdk::type_name_is(java, types, request, candidate))
}

fn earlier_verification<'tree>(java: &Java<'tree>, sink: Node<'tree>, token: Node<'tree>) -> bool {
    let Some(method) = super::containing(sink, "method_declaration") else {
        return true;
    };
    descendants(method).any(|node| {
        node.start_byte() < sink.start_byte()
            && node.kind() == "method_invocation"
            && java.field(node, "name") == Some("verify")
            && one_argument(node)
                .and_then(|argument| local_origin(java, argument, false))
                .is_some_and(|(argument, _)| {
                    argument == token || java.text(argument) == java.text(token)
                })
    })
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
    fn auth0_reports_decoded_request_claims_that_establish_authentication() {
        let root = tempfile::tempdir().unwrap();
        let path = "Principal.java";
        let source = r#"import com.auth0.jwt.JWT;
import com.auth0.jwt.interfaces.JWTVerifier;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
class Principal {
    void unchecked(HttpServletRequest request, java.util.List authorities) {
        var token = request.getParameter("token");
        var decoded = JWT.decode(token);
        var tokenAuthentication = new UsernamePasswordAuthenticationToken(decoded.getSubject(), null, authorities);
        SecurityContextHolder.getContext().setAuthentication(tokenAuthentication);
    }
    void verified(HttpServletRequest request, JWTVerifier verifier, java.util.List authorities) {
        var token = request.getHeader("Credential");
        verifier.verify(token);
        var decoded = JWT.decode(token);
        var claim = decoded.getClaim("name").asString();
        SecurityContextHolder.getContext().setAuthentication(UsernamePasswordAuthenticationToken.authenticated(claim, null, authorities));
    }
    void display(HttpServletRequest request) {
        var decoded = JWT.decode(request.getParameter("token"));
        System.out.println(decoded.getSubject());
    }
}
"#;
        std::fs::write(root.path().join(path), source).unwrap();
        let hits: Vec<_> = super::super::run(root.path(), &[path.into()])
            .into_iter()
            .filter(|hit| hit.source.rule_id.as_deref() == Some(UNVERIFIED_PRINCIPAL.id))
            .collect();
        assert_eq!(
            hits.iter()
                .map(|hit| hit.location.range.start_line)
                .collect::<Vec<_>>(),
            [11]
        );
        assert_eq!(hits[0].related_locations.as_ref().unwrap().len(), 2);
    }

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
