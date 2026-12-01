use std::collections::HashSet;

use tree_sitter::Node;

use super::{cipher_rules, finding, key_rule, AgentFinding, Rule, CIPHER, KEY_GENERATOR};
use crate::analyzers::framework_checks::{children, descendants, location, text};

pub(in crate::analyzers::framework_checks) fn inspect(
    path: &str,
    source: &str,
    root: Node<'_>,
) -> Vec<AgentFinding> {
    if !source.contains("getInstance") || !source.contains("javax.crypto") {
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
            Some((short, qualified))
        })
        .collect();
    let crypto_wildcard =
        !wildcards.is_empty() && wildcards.iter().all(|package| *package == "javax.crypto");
    // Abstain when an in-file declaration can hide an imported name.
    let declarations: HashSet<_> = descendants(root)
        .filter_map(declared_name)
        .map(|name| text(name, source))
        .collect();
    descendants(root)
        .filter(|call| call.kind() == "call_expression" && !call.has_error())
        .filter_map(|call| {
            let (rule, snippet) =
                call_rule(source, call, &imports, &declarations, crypto_wildcard)?;
            let mut anchor = location(path, call, source);
            anchor.snippet = snippet.into();
            Some(finding(rule, anchor))
        })
        .collect()
}

fn declared_name(node: Node<'_>) -> Option<Node<'_>> {
    match node.kind() {
        "class_declaration" | "object_declaration" | "function_declaration" => {
            node.child_by_field_name("name")
        }
        "variable_declaration"
        | "parameter"
        | "class_parameter"
        | "type_parameter"
        | "type_alias"
        | "catch_block" => children(node).find(|child| child.kind() == "identifier"),
        _ => None,
    }
}

fn call_rule(
    source: &str,
    call: Node<'_>,
    imports: &[(&str, &str)],
    declarations: &HashSet<&str>,
    crypto_wildcard: bool,
) -> Option<(&'static Rule, &'static str)> {
    let callee = call
        .named_child(0)
        .filter(|node| node.kind() == "navigation_expression")?;
    if callee.child(1)?.kind() != "." || text(callee.named_child(1)?, source) != "getInstance" {
        return None;
    }
    let receiver = text(callee.named_child(0)?, source);
    let owner = match receiver {
        CIPHER | KEY_GENERATOR => {
            if declarations.contains("javax") || imports.iter().any(|(name, _)| *name == "javax") {
                return None;
            }
            receiver
        }
        alias if !declarations.contains(alias) => {
            let mut candidates = imports.iter().filter(|(name, _)| *name == alias);
            match (candidates.next(), candidates.next()) {
                (Some((_, owner)), None) => owner,
                (None, None) if crypto_wildcard && alias == "Cipher" => CIPHER,
                (None, None) if crypto_wildcard && alias == "KeyGenerator" => KEY_GENERATOR,
                _ => return None,
            }
        }
        _ => return None,
    };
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
    let value = text(literal, source).strip_prefix('"')?.strip_suffix('"')?;
    if value.contains(['$', '"', '\\', '\r', '\n']) {
        return None;
    }
    match owner {
        CIPHER => cipher_rules(value)[1].map(|rule| (rule, "Cipher.getInstance(…)")),
        KEY_GENERATOR => key_rule(value).map(|rule| (rule, "KeyGenerator.getInstance(…)")),
        _ => None,
    }
}
