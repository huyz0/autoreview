use std::collections::HashSet;

use tree_sitter::Node;

use super::{
    cipher_rules, finding, key_rule, AgentFinding, Rule, CIPHER, CIPHER_ECB_RULE, KEY_GENERATOR,
};
use crate::analyzers::framework_checks::{
    children, descendants, kotlin_syntax::declared_name, location, text,
};

mod apache;
mod data;
mod socket;
pub(in crate::analyzers::framework_checks) use apache::RULE as KOTLIN_APACHE_DEPRECATED;
pub(in crate::analyzers::framework_checks) use data::{
    KOTLIN_COMMONS_DIGEST, KOTLIN_DIGEST_HEX, KOTLIN_NULL_CIPHER, KOTLIN_RSA_KEY_SIZE,
};

pub(in crate::analyzers::framework_checks) fn inspect(
    path: &str,
    source: &str,
    root: Node<'_>,
) -> Vec<AgentFinding> {
    let crypto_factory = source.contains("getInstance") && source.contains("javax.crypto");
    let apache_client = source.contains(apache::DEFAULT_CLIENT);
    let data_flow = source.contains("NullCipher") && source.contains("doFinal")
        || source.contains("MessageDigest") && source.contains("toHexString")
        || source.contains("KeyPairGenerator") && source.contains("initialize")
        || source.contains("org.apache.commons.codec.digest.DigestUtils")
            && (source.contains("getMd5Digest") || source.contains("getSha1Digest"));
    let raw_socket = source.contains("Socket")
        && source.contains("getOutputStream")
        && !source.contains("setSocketImplFactory");
    if !crypto_factory && !data_flow && !apache_client && !raw_socket {
        return Vec::new();
    }
    let mut wildcards = Vec::new();
    let imports: Vec<_> = children(root)
        .filter_map(|node| {
            if node.kind() != "import" {
                return None;
            }
            let mut names = children(node).filter(|child| !child.is_extra());
            let qualified = names.next().map(|name| text(name, source))?;
            if node
                .children(&mut node.walk())
                .any(|child| child.kind() == "*")
            {
                wildcards.push(qualified);
                return None;
            }
            let short = names.next().map_or_else(
                || qualified.rsplit('.').next().unwrap_or(qualified),
                |alias| text(alias, source),
            );
            Some((short.trim_matches('`'), qualified))
        })
        .collect();
    let crypto_wildcard =
        !wildcards.is_empty() && wildcards.iter().all(|package| *package == "javax.crypto");
    // Abstain when an in-file declaration can hide an imported name.
    let declarations: HashSet<_> = descendants(root)
        .filter_map(declared_name)
        .map(|name| text(name, source).trim_matches('`'))
        .collect();
    let resolve = |receiver| resolve_owner(receiver, &imports, &declarations, crypto_wildcard);
    let mut findings = Vec::new();
    if crypto_factory {
        findings.extend(
            descendants(root)
                .filter(|call| call.kind() == "call_expression" && !call.has_error())
                .filter_map(|call| {
                    let (rules, snippet) = call_rules(source, call, &resolve)?;
                    Some((call, rules, snippet))
                })
                .flat_map(|(call, rules, snippet)| {
                    rules.into_iter().flatten().map(move |rule| {
                        let mut anchor = location(path, call, source);
                        anchor.snippet = snippet.into();
                        finding(rule, anchor)
                    })
                }),
        );
    }
    if data_flow {
        let resolve_explicit = |receiver| resolve_owner(receiver, &imports, &declarations, false);
        findings.extend(data::inspect(path, source, root, &resolve_explicit));
    }
    if apache_client {
        let resolve_explicit = |receiver| resolve_owner(receiver, &imports, &declarations, false);
        findings.extend(apache::inspect(path, source, root, &resolve_explicit));
    }
    if raw_socket {
        let resolve_explicit = |receiver| resolve_owner(receiver, &imports, &declarations, false);
        findings.extend(socket::inspect(path, source, root, &resolve_explicit));
    }
    findings
}

fn resolve_owner<'a>(
    receiver: &'a str,
    imports: &[(&str, &'a str)],
    declarations: &HashSet<&str>,
    crypto_wildcard: bool,
) -> Option<&'a str> {
    match receiver.split_once('.') {
        Some((prefix, _)) => {
            if declarations.contains(prefix) || imports.iter().any(|(name, _)| *name == prefix) {
                return None;
            }
            Some(receiver)
        }
        None if !declarations.contains(receiver.trim_matches('`')) => {
            let alias = receiver.trim_matches('`');
            let mut candidates = imports.iter().filter(|(name, _)| *name == alias);
            match (candidates.next(), candidates.next()) {
                (Some((_, owner)), None) => Some(owner),
                (None, None) if crypto_wildcard && alias == "Cipher" => Some(CIPHER),
                (None, None) if crypto_wildcard && alias == "KeyGenerator" => Some(KEY_GENERATOR),
                _ => None,
            }
        }
        _ => None,
    }
}

fn call_rules<'a>(
    source: &'a str,
    call: Node<'_>,
    resolve: &impl Fn(&'a str) -> Option<&'a str>,
) -> Option<([Option<&'static Rule>; 2], &'static str)> {
    let callee = call
        .named_child(0)
        .filter(|node| node.kind() == "navigation_expression")?;
    if callee.child(1)?.kind() != "." || text(callee.named_child(1)?, source) != "getInstance" {
        return None;
    }
    let owner = resolve(text(callee.named_child(0)?, source))?;
    let arguments = children(call).find(|node| node.kind() == "value_arguments")?;
    let mut arguments = children(arguments).filter(|node| node.kind() == "value_argument");
    let argument = arguments.next()?;
    let mut expression = children(argument).filter(|child| !child.is_extra());
    let literal = expression
        .next()
        .filter(|node| node.kind() == "string_literal")?;
    if expression.next().is_some() || arguments.count() > 1 {
        return None;
    }
    let value = plain_string(literal, source)?;
    match owner {
        CIPHER => {
            let [mode, algorithm] = cipher_rules(value);
            let ecb = mode.filter(|rule| rule.id == CIPHER_ECB_RULE.id);
            Some(([ecb, algorithm], "Cipher.getInstance(â€¦)"))
        }
        KEY_GENERATOR => Some(([key_rule(value), None], "KeyGenerator.getInstance(â€¦)")),
        _ => None,
    }
}

fn plain_string<'s>(node: Node<'_>, source: &'s str) -> Option<&'s str> {
    if node.kind() != "string_literal" {
        return None;
    }
    let value = text(node, source).strip_prefix('"')?.strip_suffix('"')?;
    (!value.contains(['$', '"', '\\', '\r', '\n'])).then_some(value)
}
