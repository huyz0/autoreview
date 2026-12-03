use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{
    arguments, children, declaration_names, descendants, local_declaration, local_names, location,
    package_alias, package_declares, selector_call, text, unparenthesized, File, Rule,
    SIGNATURE_PARSE_IMPORTS,
};
use crate::analyzers::sensitive_excerpts::SensitiveExcerpts;

const NONE: Rule = Rule {
    id: "go-jwt-none-signing",
    category: "security",
    subcategories: &["auth.token-validation"],
    title: "Go JWT signing explicitly produces a token without a signature",
    message:
        "Sign the token with an approved algorithm and require that algorithm when verifying it.",
    reference: "https://pkg.go.dev/github.com/golang-jwt/jwt/v5#UnsafeAllowNoneSignatureType",
};
const HMAC: Rule = Rule {
    id: "go-jwt-hardcoded-hmac-key",
    category: "security",
    subcategories: &["secrets.hardcoded-credentials"],
    title: "Go JWT HMAC signing uses a key embedded in source",
    message: "Read the signing key from a managed secret and rotate any committed key.",
    reference: "https://pkg.go.dev/github.com/golang-jwt/jwt/v5#SigningMethodHMAC",
};
pub(in crate::analyzers::framework_checks) const RULES: [&Rule; 2] = [&NONE, &HMAC];

pub(in crate::analyzers::framework_checks::go_cancel) fn findings(
    file: &File,
    peers: &[&File],
    sensitive: &mut SensitiveExcerpts,
) -> Vec<AgentFinding> {
    let source = &file.source;
    if !source.contains("SignedString") || file.root().has_error() {
        return Vec::new();
    }
    let imports: Vec<_> = SIGNATURE_PARSE_IMPORTS
        .iter()
        .filter_map(|(package, _)| {
            package_alias(file, package, "jwt").map(|alias| (alias, *package))
        })
        .collect();
    if imports.is_empty() {
        return Vec::new();
    }
    let builtin_byte = !peers.iter().any(|peer| package_declares(peer, "byte"))
        && !descendants(file.root())
            .filter(|node| node.kind() == "import_spec")
            .filter_map(|node| node.child_by_field_name("name"))
            .any(|name| text(name, source) == "byte");
    let mut findings = Vec::new();
    for function in children(file.root())
        .filter(|node| matches!(node.kind(), "function_declaration" | "method_declaration"))
    {
        let mut locals = local_names(function, source);
        locals.extend(
            declaration_names(function)
                .into_iter()
                .map(|node| text(node, source)),
        );
        let aliases: Vec<_> = imports
            .iter()
            .copied()
            .filter(|(alias, _)| !locals.contains(alias))
            .collect();
        if aliases.is_empty() {
            continue;
        }
        for call in descendants(function).filter(|node| node.kind() == "call_expression") {
            if let Some(finding) = inspect(
                file,
                call,
                &aliases,
                builtin_byte && !locals.contains("byte"),
                sensitive,
            ) {
                findings.push(finding);
            }
        }
    }
    findings
}

fn inspect(
    file: &File,
    call: Node<'_>,
    aliases: &[(&str, &str)],
    builtin_byte: bool,
    sensitive: &mut SensitiveExcerpts,
) -> Option<AgentFinding> {
    let source = &file.source;
    if call
        .parent()
        .is_some_and(|parent| matches!(parent.kind(), "defer_statement" | "go_statement"))
    {
        return None;
    }
    let target = call
        .child_by_field_name("function")
        .and_then(unparenthesized)?;
    if target.kind() != "selector_expression" {
        return None;
    }
    let method = target.child_by_field_name("field")?;
    if text(method, source) != "SignedString" {
        return None;
    }
    let (constructor, token_evidence) =
        stable_origin(target.child_by_field_name("operand")?, source)?;
    let (alias, package, algorithm) = aliases.iter().find_map(|(alias, package)| {
        let count = match selector_call(constructor, alias, source)? {
            "New" => 1,
            "NewWithClaims" => 2,
            _ => return None,
        };
        let mut args = arguments(constructor);
        let selected = member(args.next()?, alias, source)?;
        (args.count() + 1 == count).then_some((*alias, *package, selected))
    })?;
    let mut args = arguments(call);
    let key = args.next()?;
    if args.next().is_some() {
        return None;
    }
    let mut key_evidence = None;
    let (rule, cwe) = match algorithm {
        "SigningMethodNone"
            if member(key, alias, source) == Some("UnsafeAllowNoneSignatureType") =>
        {
            (&NONE, "CWE-327")
        }
        "SigningMethodHS256" | "SigningMethodHS384" | "SigningMethodHS512" if builtin_byte => {
            let (conversion, definition) = stable_origin(key, source)?;
            let literal = fixed_byte_key(conversion, source)?;
            sensitive.add(&file.path, location(&file.path, literal, source).range);
            key_evidence = Some(definition.unwrap_or(conversion));
            (&HMAC, "CWE-798")
        }
        _ => return None,
    };
    let mut anchor = location(&file.path, method, source);
    anchor.snippet = "JWT SignedString call".into();
    let binding = descendants(file.root()).find(|node| {
        node.kind() == "import_spec"
            && node
                .child_by_field_name("path")
                .is_some_and(|path| text(path, source).trim_matches(['"', '`']) == package)
    });
    let evidence = [
        (
            Some(token_evidence.unwrap_or(constructor)),
            "JWT signing method selected here",
        ),
        (
            call.child_by_field_name("arguments"),
            "JWT signing key argument",
        ),
        (key_evidence, "Signing key defined here"),
        (binding, "JWT package imported here"),
    ]
    .into_iter()
    .filter_map(|(node, label)| {
        let mut evidence = location(&file.path, node?, source);
        evidence.snippet = label.into();
        (evidence.range != anchor.range).then_some(evidence)
    })
    .collect();
    let mut finding = rule.finding(anchor, evidence);
    if let Some(meta) = &mut finding.meta {
        meta.insert("cwe".into(), serde_json::json!([cwe]));
    }
    Some(finding)
}

fn member<'source>(expr: Node<'_>, alias: &str, source: &'source str) -> Option<&'source str> {
    let expr = unparenthesized(expr)?;
    if expr.kind() != "selector_expression"
        || text(expr.child_by_field_name("operand")?, source) != alias
    {
        return None;
    }
    Some(text(expr.child_by_field_name("field")?, source))
}

fn stable_origin<'tree>(
    reference: Node<'tree>,
    source: &str,
) -> Option<(Node<'tree>, Option<Node<'tree>>)> {
    let reference = unparenthesized(reference)?;
    if reference.kind() != "identifier" {
        return Some((reference, None));
    }
    let statement = std::iter::successors(reference.parent(), Node::parent)
        .take_while(|node| node.kind() != "func_literal")
        .find(|node| {
            node.parent()
                .is_some_and(|parent| parent.kind() == "statement_list")
        })?;
    let name = text(reference, source);
    let mentions = |node: Node<'_>| node.kind() == "identifier" && text(node, source) == name;
    if descendants(statement)
        .filter(|node| node.start_byte() < reference.start_byte())
        .any(mentions)
    {
        return None;
    }
    for prior in std::iter::successors(statement.prev_named_sibling(), Node::prev_named_sibling) {
        if let Some((_, value)) = local_declaration(prior, name, source) {
            if prior.kind() == "var_declaration"
                && descendants(prior)
                    .filter(|node| node.kind() == "var_spec")
                    .take(2)
                    .count()
                    != 1
            {
                return None;
            }
            return Some((unparenthesized(value?)?, Some(prior)));
        }
        if descendants(prior).any(mentions) {
            return None;
        }
    }
    None
}

fn fixed_byte_key<'tree>(conversion: Node<'tree>, source: &str) -> Option<Node<'tree>> {
    let (kind, value) = match conversion.kind() {
        "type_conversion_expression" => (
            conversion.child_by_field_name("type")?,
            conversion.child_by_field_name("operand")?,
        ),
        "call_expression" => {
            let mut args = arguments(conversion);
            let argument = args.next()?;
            if args.next().is_some() {
                return None;
            }
            (conversion.child_by_field_name("function")?, argument)
        }
        _ => return None,
    };
    let byte_type = text(kind, source)
        .chars()
        .filter(|ch| !ch.is_ascii_whitespace());
    if kind.kind() != "slice_type" || !byte_type.eq("[]byte".chars()) {
        return None;
    }
    let literal = unparenthesized(value)?;
    (matches!(
        literal.kind(),
        "interpreted_string_literal" | "raw_string_literal"
    ) && text(literal, source).len() > 2)
        .then_some(literal)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzers::framework_checks::run_framework_checks;

    #[test]
    fn requires_same_stable_jwt_and_redacts_the_source_signing_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = "sign.go";
        let source = r#"package fixture
import tokenlib "github.com/golang-jwt/jwt/v5"
func sign(key []byte) {
    hmac := tokenlib.New(tokenlib.SigningMethodHS384)
    local := []byte("fixture-canary-go-jwt")
    _, _ = hmac.SignedString(local)
    _, _ = tokenlib.New(tokenlib.SigningMethodNone).SignedString(tokenlib.UnsafeAllowNoneSignatureType)
    _, _ = tokenlib.New(tokenlib.SigningMethodHS256).SignedString(key)
    replaced := tokenlib.New(tokenlib.SigningMethodNone)
    replaced.Method = tokenlib.SigningMethodHS512
    _, _ = replaced.SignedString(tokenlib.UnsafeAllowNoneSignatureType)
    updated := []byte("fixture-canary-go-mutated")
    updated[0] = 0
    _, _ = tokenlib.New(tokenlib.SigningMethodHS256).SignedString(updated)
    var (
        grouped = tokenlib.New(tokenlib.SigningMethodNone)
        _ = alter(grouped)
    )
    _, _ = grouped.SignedString(tokenlib.UnsafeAllowNoneSignatureType)
    deferred := tokenlib.New(tokenlib.SigningMethodNone)
    defer deferred.SignedString(tokenlib.UnsafeAllowNoneSignatureType)
    deferred.Method = tokenlib.SigningMethodHS256
    concurrent := tokenlib.New(tokenlib.SigningMethodHS256)
    go concurrent.SignedString([]byte("fixture-canary-go-concurrent"))
}
func alter(*tokenlib.Token) bool { return true }
"#;
        std::fs::write(dir.path().join(path), source).unwrap();
        let hits: Vec<_> = run_framework_checks(dir.path(), &[path.into()])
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
        assert_eq!(lines, [6, 7]);
        assert!(!serde_json::to_string(&hits)
            .unwrap()
            .contains("fixture-canary-go-jwt"));
        assert!(hits[0]
            .related_locations
            .as_ref()
            .unwrap()
            .iter()
            .any(|location| location.range.start_line == 5));
    }
}
