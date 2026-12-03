use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{
    bindings, children, descendants, jdk,
    transport::{arguments, local_origin, one_argument},
    Hierarchy, Java,
};
use crate::analyzers::framework_checks::Rule;

const JWTS: &str = "io.jsonwebtoken.Jwts";

const COMPACTION: Rule = Rule {
    id: "java-jjwt-unsecured-compaction",
    category: "security",
    subcategories: &["authentication.jwt"],
    title: "JJWT compacts a token without signing or encrypting it",
    message:
        "Sign or encrypt tokens before issuing them to consumers that rely on token integrity.",
    reference: "https://github.com/jwtk/jjwt#creating-a-jwt",
};

const PARSING: Rule = Rule {
    id: "java-jjwt-unsecured-parser",
    title: "JJWT parses tokens with unsigned token support enabled",
    message: "Require a signed token from the issuer and verify it with a trusted key before using its claims.",
    reference: "https://github.com/jwtk/jjwt#reading-a-jwt",
    ..COMPACTION
};

pub(in crate::analyzers::framework_checks) const RULES: [&Rule; 2] = [&COMPACTION, &PARSING];

pub(super) fn findings(java: &Java<'_>, types: &Hierarchy) -> Vec<AgentFinding> {
    descendants(java.root)
        .filter(|node| node.kind() == "method_invocation" && !node.has_error())
        .filter_map(|terminal| {
            let name = terminal.child_by_field_name("name")?;
            let receiver = terminal.child_by_field_name("object")?;
            let (rule, related, cwe) = match java.text(name) {
                "compact" if no_arguments(terminal) => (
                    &COMPACTION,
                    unsigned_builder(java, types, receiver, name.start_byte())?,
                    "CWE-327",
                ),
                "parse"
                | "parseClaimsJwt"
                | "parseContentJwt"
                | "parseUnsecuredClaims"
                | "parseUnsecuredContent"
                    if one_argument(terminal).is_some() =>
                {
                    (
                        &PARSING,
                        unsecured_parser(java, types, receiver, name.start_byte())?,
                        "CWE-347",
                    )
                }
                _ => return None,
            };
            let mut origin = java.location(related.child_by_field_name("name")?);
            origin.snippet = if rule.id == COMPACTION.id {
                "JJWT builder"
            } else {
                "JJWT unsecured parsing option"
            }
            .into();
            let mut finding = rule.finding(java.location(name), vec![origin]);
            finding
                .meta
                .get_or_insert_with(Default::default)
                .insert("cwe".into(), serde_json::json!([cwe]));
            Some(finding)
        })
        .collect()
}

fn unsigned_builder<'tree>(
    java: &Java<'tree>,
    types: &Hierarchy,
    mut value: Node<'tree>,
    limit: usize,
) -> Option<Node<'tree>> {
    for _ in 0..24 {
        let node = origin(java, value, limit)?;
        if node.kind() != "method_invocation" {
            return None;
        }
        let receiver = node.child_by_field_name("object")?;
        let method = java.field(node, "name")?;
        let arity = arguments(node)?.count();
        match (method, arity) {
            ("builder", 0) => {
                return jdk::standard_receiver(java, types, receiver, JWTS).then_some(node)
            }
            ("and", 0) => value = nested_builder(java, receiver)?,
            (
                "subject" | "issuer" | "expiration" | "notBefore" | "issuedAt" | "id"
                | "setSubject" | "setIssuer" | "setExpiration" | "setNotBefore" | "setIssuedAt"
                | "setId" | "setClaims" | "addClaims" | "claims" | "setPayload" | "compressWith"
                | "setHeader" | "setHeaderParams" | "json" | "provider",
                1,
            )
            | ("claim" | "setHeaderParam", 2)
            | ("content", 1 | 2) => value = receiver,
            _ => return None,
        }
    }
    None
}

fn nested_builder<'tree>(java: &Java<'tree>, mut value: Node<'tree>) -> Option<Node<'tree>> {
    for _ in 0..12 {
        if value.kind() != "method_invocation" {
            return None;
        }
        let receiver = value.child_by_field_name("object")?;
        match (java.field(value, "name")?, arguments(value)?.count()) {
            ("header" | "claims" | "audience", 0) => return Some(receiver),
            ("add", 1 | 2)
            | (
                "delete" | "keyId" | "type" | "contentType" | "subject" | "issuer" | "expiration"
                | "notBefore" | "issuedAt" | "id",
                1,
            )
            | ("empty", 0) => value = receiver,
            _ => return None,
        }
    }
    None
}

fn unsecured_parser<'tree>(
    java: &Java<'tree>,
    types: &Hierarchy,
    receiver: Node<'tree>,
    limit: usize,
) -> Option<Node<'tree>> {
    let build = origin(java, receiver, limit)?;
    if build.kind() != "method_invocation"
        || java.field(build, "name") != Some("build")
        || !no_arguments(build)
    {
        return None;
    }
    let mut value = build.child_by_field_name("object")?;
    let mut unsecured = None;
    for _ in 0..24 {
        let node = origin(java, value, limit)?;
        if node.kind() != "method_invocation" {
            return None;
        }
        let receiver = node.child_by_field_name("object")?;
        match (java.field(node, "name")?, arguments(node)?.count()) {
            ("parser", 0) if jdk::standard_receiver(java, types, receiver, JWTS) => {
                return unsecured
            }
            ("unsecured", 0) => unsecured = Some(node),
            ("unsecuredDecompression", 0)
            | (
                "requireIssuer" | "requireSubject" | "requireAudience" | "requireId"
                | "requireExpiration" | "requireNotBefore" | "requireIssuedAt" | "clockSkewSeconds"
                | "verifyWith" | "keyLocator" | "provider",
                1,
            )
            | ("require", 2) => {}
            _ => return None,
        }
        value = receiver;
    }
    None
}

fn origin<'tree>(java: &Java<'tree>, mut value: Node<'tree>, limit: usize) -> Option<Node<'tree>> {
    for _ in 0..12 {
        while value.kind() == "parenthesized_expression" {
            value = children(value).find(|node| !node.is_extra())?;
        }
        let (initializer, binding) = local_origin(java, value, true)?;
        let Some(binding) = binding else {
            return Some(initializer);
        };
        let name = java.text(value);
        let scope = binding.parent()?.parent()?;
        if descendants(scope).any(|reference| {
            reference.kind() == "identifier"
                && reference.start_byte() >= value.end_byte()
                && reference.start_byte() < limit
                && java.text(reference) == name
                && bindings::visible_declaration(java, reference, name)
                    .is_some_and(|(declaration, _)| declaration == binding)
        }) {
            return None;
        }
        value = initializer;
    }
    None
}

fn no_arguments(node: Node<'_>) -> bool {
    arguments(node).is_some_and(|mut arguments| arguments.next().is_none())
}
