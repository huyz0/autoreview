use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{
    Rule, children, descendants, location,
    rails_config::defines_constant,
    ruby_syntax::{import_applies, imports_library, literal_string, stable_value},
    text,
};
use crate::analyzers::sensitive_excerpts::SensitiveExcerpts;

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
pub(super) const RULES: [&Rule; 1] = [&RULE];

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
