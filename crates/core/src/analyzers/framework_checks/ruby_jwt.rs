use std::collections::HashSet;

use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{
    children, descendants, location,
    rails_config::defines_constant,
    ruby_syntax::{
        import_applies, imports_library, literal_string, modifies_namespace, stable_value,
    },
    text, Rule,
};
use crate::analyzers::sensitive_excerpts::{jwt_credential_claim_name, SensitiveExcerpts};

const JWT: &[&str] = &["JWT"];
const HMAC_ALGORITHMS: &[&str] = &["HS256", "HS384", "HS512"];

pub(super) const RULE: Rule = Rule {
    id: "ruby-jwt-hardcoded-hmac-key",
    category: "security",
    subcategories: &["secrets.hardcoded-credentials"],
    title: "Ruby JWT uses an HMAC key stored in source",
    message: "Load JWT HMAC keys from managed secrets and rotate any key that was committed.",
    reference: "https://github.com/jwt/ruby-jwt",
};
const CONFIDENTIAL_CLAIMS: Rule = Rule {
    id: "ruby-jwt-signs-credential-claims",
    category: "security",
    subcategories: &["auth.credentials"],
    title: "Ruby JWT signs a payload containing a credential claim",
    message: "Keep secret values out of signed JWT claims, which are readable by token recipients.",
    reference: "https://www.rfc-editor.org/rfc/rfc7519#section-12",
};

pub(super) const RULES: [&Rule; 2] = [&RULE, &CONFIDENTIAL_CLAIMS];

pub(super) fn inspect(
    path: &str,
    source: &str,
    root: Node<'_>,
    sensitive: &mut SensitiveExcerpts,
) -> Vec<AgentFinding> {
    if !source.contains("JWT") || !source.contains("jwt") || defines_constant(root, source, "JWT") {
        return Vec::new();
    }
    let imports: Vec<_> = descendants(root)
        .filter(|node| imports_library(*node, source, "jwt"))
        .collect();
    if imports.is_empty() {
        return Vec::new();
    }

    let stock_signer = !modifies_namespace(root, source, "JWT");
    let mut findings = Vec::new();
    for site in descendants(root).filter(|node| node.kind() == "call") {
        let Some((receiver, method, args)) = invocation(site, source) else {
            continue;
        };
        if !matches!(method, "encode" | "decode")
            || !super::ruby_syntax::constant_path(receiver, JWT, source)
            || !imports.iter().any(|import| import_applies(*import, site))
        {
            continue;
        }

        if stock_signer && method == "encode" {
            findings.extend(credential_claim_finding(
                path, source, site, &args, sensitive,
            ));
        }

        let Some(key) = args.get(1).copied() else {
            continue;
        };
        let hmac_context = if method == "encode" {
            args.get(2)
                .and_then(|algorithm| literal_string(*algorithm, source))
                .is_some_and(|algorithm| HMAC_ALGORITHMS.contains(&algorithm))
        } else {
            args.get(2)
                .is_some_and(|verify| text(*verify, source) == "true")
                && args
                    .get(3)
                    .is_some_and(|options| has_hmac_algorithm(*options, source))
        };
        if !hmac_context {
            continue;
        }

        let origin = stable_value(key, site, source);
        if literal_string(origin, source).is_none() {
            continue;
        }

        let mut anchor = location(path, site, source);
        anchor.snippet = "JWT operation with a source-defined HMAC key".into();
        let mut evidence = location(path, origin, source);
        evidence.snippet = "HMAC key value defined here".into();
        sensitive.add(path, anchor.range);
        sensitive.add(path, evidence.range);
        findings.push(RULE.finding(anchor, vec![evidence]));
    }
    findings
}

fn credential_claim_finding(
    path: &str,
    source: &str,
    site: Node<'_>,
    args: &[Node<'_>],
    sensitive: &mut SensitiveExcerpts,
) -> Option<AgentFinding> {
    let ([claims, key, algorithm] | [claims, key, algorithm, _]) = args else {
        return None;
    };
    if stable_value(*key, site, source).kind() == "nil"
        || args.iter().any(|arg| {
            matches!(
                arg.kind(),
                "splat_argument" | "hash_splat_argument" | "block_argument" | "forward_argument"
            )
        })
        || !matches!(
            literal_string(stable_value(*algorithm, site, source), source)?,
            "HS256"
                | "HS384"
                | "HS512"
                | "RS256"
                | "RS384"
                | "RS512"
                | "PS256"
                | "PS384"
                | "PS512"
                | "ES256"
                | "ES384"
                | "ES512"
                | "EdDSA"
        )
    {
        return None;
    }
    let claims = stable_value(*claims, site, source);
    let mut credentials = Vec::new();
    collect_credentials(claims, source, 8, &mut credentials)?;
    let first = *credentials.first()?;
    for field in credentials {
        sensitive.add(path, location(path, field, source).range);
    }
    let mut anchor = location(path, site, source);
    anchor.snippet = "Ruby JWT signing call with a credential claim".into();
    let mut related = location(path, first, source);
    related.snippet = "Credential claim declared here".into();
    Some(CONFIDENTIAL_CLAIMS.finding(anchor, vec![related]))
}

fn collect_credentials<'tree>(
    claims: Node<'tree>,
    source: &str,
    depth: u8,
    credentials: &mut Vec<Node<'tree>>,
) -> Option<()> {
    if claims.kind() != "hash" || claims.has_error() {
        return None;
    }
    let depth = depth.checked_sub(1)?;
    let mut keys = HashSet::new();
    for field in children(claims).filter(|field| !field.is_extra()) {
        if field.kind() != "pair" {
            return None;
        }
        let key = field.child_by_field_name("key")?;
        let name = match key.kind() {
            "hash_key_symbol" => text(key, source),
            "simple_symbol" => text(key, source).strip_prefix(':')?,
            "string" => literal_string(key, source)?,
            _ => return None,
        };
        if name.contains('\\') || !keys.insert(name) {
            return None;
        }
        let value = field.child_by_field_name("value")?;
        if value.kind() == "hash" {
            collect_credentials(value, source, depth, credentials)?;
        } else if jwt_credential_claim_name(name) && plausible_claim_value(value, source) {
            credentials.push(field);
        }
    }
    Some(())
}

fn plausible_claim_value(value: Node<'_>, source: &str) -> bool {
    if matches!(value.kind(), "nil" | "false") {
        return false;
    }
    value.kind() != "string"
        || literal_string(value, source).map_or_else(
            || children(value).any(|child| child.kind() == "interpolation"),
            |value| !value.trim().is_empty() && !matches!(value, "[redacted]" | "***"),
        )
}

fn invocation<'tree, 'source>(
    node: Node<'tree>,
    source: &'source str,
) -> Option<(Node<'tree>, &'source str, Vec<Node<'tree>>)> {
    if node.kind() != "call" || node.child_by_field_name("block").is_some() {
        return None;
    }
    let receiver = node.child_by_field_name("receiver")?;
    let method = text(node.child_by_field_name("method")?, source);
    let arguments = node
        .child_by_field_name("arguments")
        .map(children)?
        .filter(|child| !child.is_extra())
        .collect();
    Some((receiver, method, arguments))
}

fn has_hmac_algorithm(options: Node<'_>, source: &str) -> bool {
    if options.kind() != "hash" {
        return false;
    }
    let mut algorithm_option = None;
    for member in children(options).filter(|member| !member.is_extra()) {
        // A spread can add or override the effective option, so reject any such
        // hash instead of guessing from the visible key order.
        if member.kind() != "pair" {
            return false;
        }
        let Some(key) = member.child_by_field_name("key") else {
            return false;
        };
        let name = match key.kind() {
            "simple_symbol" | "hash_key_symbol" => text(key, source)
                .trim_start_matches(':')
                .trim_end_matches(':'),
            "string" => match literal_string(key, source) {
                Some(name) => name,
                None => return false,
            },
            // A computed key could evaluate to `algorithm` and override a
            // literal option later in the hash.
            _ => return false,
        };
        if !matches!(name, "algorithm" | "algorithms") {
            continue;
        }
        if algorithm_option.is_some() {
            // ruby-jwt supports symbol and string spellings for both keys and
            // gives those spellings a defined priority. Duplicate option names
            // are deliberately outside this analyzer's proof scope.
            return false;
        }
        let Some(value) = member.child_by_field_name("value") else {
            return false;
        };
        algorithm_option = Some((name, value));
    }
    let Some((name, value)) = algorithm_option else {
        return false;
    };
    if name == "algorithm" {
        return literal_string(value, source)
            .is_some_and(|algorithm| HMAC_ALGORITHMS.contains(&algorithm));
    }

    // The plural option is used for allowed-algorithm sets (notably with JWKS).
    // A single literal HMAC entry is enough to prove this static key can be
    // used as an HMAC key; mixed or dynamic sets remain unclassified.
    value.kind() == "array" && {
        let values: Vec<_> = children(value).filter(|value| !value.is_extra()).collect();
        matches!(values.as_slice(), [algorithm]
                if literal_string(*algorithm, source)
                    .is_some_and(|algorithm| HMAC_ALGORITHMS.contains(&algorithm)))
    }
}
