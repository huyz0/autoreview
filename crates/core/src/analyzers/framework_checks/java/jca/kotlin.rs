use std::collections::HashSet;

use tree_sitter::Node;

use super::{
    cipher_rules, finding, key_rule, AgentFinding, Rule, CIPHER, CIPHER_ECB_RULE, KEY_GENERATOR,
};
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
            let (rules, snippet) =
                call_rules(source, call, &imports, &declarations, crypto_wildcard)?;
            Some((call, rules, snippet))
        })
        .flat_map(|(call, rules, snippet)| {
            rules.into_iter().flatten().map(move |rule| {
                let mut anchor = location(path, call, source);
                anchor.snippet = snippet.into();
                finding(rule, anchor)
            })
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

fn call_rules(
    source: &str,
    call: Node<'_>,
    imports: &[(&str, &str)],
    declarations: &HashSet<&str>,
    crypto_wildcard: bool,
) -> Option<([Option<&'static Rule>; 2], &'static str)> {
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
        CIPHER => {
            let [mode, algorithm] = cipher_rules(value);
            let ecb = mode.filter(|rule| rule.id == CIPHER_ECB_RULE.id);
            Some(([ecb, algorithm], "Cipher.getInstance(…)"))
        }
        KEY_GENERATOR => Some(([key_rule(value), None], "KeyGenerator.getInstance(…)")),
        _ => None,
    }
}
