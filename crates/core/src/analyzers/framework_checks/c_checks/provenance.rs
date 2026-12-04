use std::collections::HashSet;

use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::super::{children, descendants, location, text, Rule};
use super::direct_callee;

pub(super) const ARGV_FORMAT: Rule = Rule {
    id: "c-argv-used-as-printf-format",
    category: "security",
    subcategories: &["input.format-strings"],
    title: "C formatting call interprets a process argument as its format",
    message: "Use a fixed format string and pass the process argument as a data operand.",
    reference: "https://cwe.mitre.org/data/definitions/134.html",
};

pub(super) const DEAD_KEY_WIPE: Rule = Rule {
    id: "c-derived-key-cleared-with-memset",
    category: "security",
    subcategories: &["cryptography.key-lifecycle"],
    title: "C clears a derived key with a write the compiler can remove",
    message: "Clear key material with an explicit wipe supported on this platform, such as memset_explicit or OPENSSL_cleanse.",
    reference: "https://cwe.mitre.org/data/definitions/14.html",
};

pub(super) fn tracks(name: &str) -> bool {
    format_slot(name).is_some() || name == "memset"
}

pub(super) fn inspect<'tree>(
    path: &str,
    source: &str,
    includes: &HashSet<&str>,
    shadows: &HashSet<&str>,
    calls: Vec<Node<'tree>>,
    findings: &mut Vec<AgentFinding>,
) {
    for call in calls {
        let Some(callee) = direct_callee(call) else {
            continue;
        };
        let name = text(callee, source);
        if shadows.contains(name) {
            continue;
        }
        if let Some((origin, arg)) = format_slot(name)
            .filter(|_| includes.contains("<stdio.h>"))
            .and_then(|slot| argument_format(call, slot, source, shadows))
        {
            findings.push(ARGV_FORMAT.finding(
                location(path, call, source),
                vec![location(path, arg, source), location(path, origin, source)],
            ));
        }
        if let Some(origin) = (name == "memset"
            && includes.contains("<string.h>")
            && includes.contains("<openssl/evp.h>"))
        .then(|| final_key_wipe(call, source, shadows))
        .flatten()
        {
            findings.push(DEAD_KEY_WIPE.finding(
                location(path, call, source),
                vec![location(path, origin, source)],
            ));
        }
    }
}

fn format_slot(name: &str) -> Option<usize> {
    match name {
        "printf" | "vprintf" => Some(0),
        "fprintf" | "sprintf" | "vfprintf" | "vsprintf" => Some(1),
        "snprintf" | "vsnprintf" => Some(2),
        _ => None,
    }
}

fn argument_format<'tree>(
    call: Node<'tree>,
    slot: usize,
    source: &str,
    shadows: &HashSet<&str>,
) -> Option<(Node<'tree>, Node<'tree>)> {
    let function = std::iter::successors(call.parent(), Node::parent)
        .find(|node| node.kind() == "function_definition")?;
    let body = function.child_by_field_name("body")?;
    let parameter = main_argument_parameter(function, source)?;
    let (_, argv) = argv_index(arguments(call)?.nth(slot)?, source)?;
    let name = text(parameter, source);
    if text(argv, source) != name {
        return None;
    }
    // Do not assume a process argument remains intact if the pointer or any
    // indexed value is writable, escapes, or has another unmodeled use.
    if descendants(body)
        .filter(|node| node.kind() == "identifier" && text(*node, source) == name)
        .any(|node| !read_only_format_operand(node, source, shadows))
    {
        return None;
    }
    Some((parameter, argv.parent()?))
}

fn main_argument_parameter<'tree>(function: Node<'tree>, source: &str) -> Option<Node<'tree>> {
    if text(function.child_by_field_name("type")?, source) != "int" {
        return None;
    }
    let declaration = function.child_by_field_name("declarator")?;
    let entry = declaration.child_by_field_name("declarator")?;
    if declaration.kind() != "function_declarator"
        || entry.kind() != "identifier"
        || text(entry, source) != "main"
    {
        return None;
    }
    let mut params = parts(declaration.child_by_field_name("parameters")?);
    let argc = params.next()?;
    let argv = params.next()?;
    if params.next().is_some()
        || argc.kind() != "parameter_declaration"
        || text(argc.child_by_field_name("type")?, source) != "int"
        || argc.child_by_field_name("declarator")?.kind() != "identifier"
        || argv.kind() != "parameter_declaration"
        || text(argv.child_by_field_name("type")?, source) != "char"
    {
        return None;
    }
    let outer = argv.child_by_field_name("declarator")?;
    let inner = outer.child_by_field_name("declarator")?;
    if !matches!(
        (outer.kind(), inner.kind()),
        ("pointer_declarator", "pointer_declarator") | ("pointer_declarator", "array_declarator")
    ) {
        return None;
    }
    inner
        .child_by_field_name("declarator")
        .filter(|node| node.kind() == "identifier")
}

fn argv_index<'tree>(node: Node<'tree>, source: &str) -> Option<(Node<'tree>, Node<'tree>)> {
    let expression = unparenthesized(node)?;
    if expression.kind() != "subscript_expression" {
        return None;
    }
    let argv = expression.child_by_field_name("argument")?;
    let index = unparenthesized(expression.child_by_field_name("index")?)?;
    if argv.kind() != "identifier"
        || index.kind() != "number_literal"
        || !text(index, source)
            .bytes()
            .all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    (text(index, source).parse::<usize>().ok()? > 0).then_some((expression, argv))
}

fn read_only_format_operand(name: Node<'_>, source: &str, shadows: &HashSet<&str>) -> bool {
    let Some(index) = name.parent().filter(|node| {
        node.kind() == "subscript_expression" && node.child_by_field_name("argument") == Some(name)
    }) else {
        return false;
    };
    let mut operand = index;
    let mut parent = operand.parent();
    while let Some(wrapped) = parent.filter(|node| node.kind() == "parenthesized_expression") {
        operand = wrapped;
        parent = operand.parent();
    }
    let Some(args) = parent.filter(|node| node.kind() == "argument_list") else {
        return false;
    };
    let Some(callee) = args.parent().and_then(direct_callee) else {
        return false;
    };
    let function = text(callee, source);
    let Some(first_read) = format_slot(function) else {
        return false;
    };
    !shadows.contains(function) && parts(args).skip(first_read).any(|part| part == operand)
}

fn final_key_wipe<'tree>(
    call: Node<'tree>,
    source: &str,
    shadows: &HashSet<&str>,
) -> Option<Node<'tree>> {
    let statement = call
        .parent()
        .filter(|node| node.kind() == "expression_statement")?;
    let body = statement
        .parent()
        .filter(|node| node.kind() == "compound_statement")?;
    if body.parent()?.kind() != "function_definition" || shadows.contains("PKCS5_PBKDF2_HMAC") {
        return None;
    }
    let operands: Vec<_> = arguments(call)?.collect();
    let [key, zero, size] = operands.as_slice() else {
        return None;
    };
    let key = unparenthesized(*key)?;
    let name = text(key, source);
    let size = unparenthesized(*size)?;
    if key.kind() != "identifier"
        || !unparenthesized(*zero)
            .is_some_and(|node| node.kind() == "number_literal" && text(node, source) == "0")
        || !named_sizeof(size, name, source)
    {
        return None;
    }
    let mut following =
        std::iter::successors(statement.next_named_sibling(), Node::next_named_sibling)
            .filter(|node| !node.is_extra());
    if let Some(exit) = following.next() {
        if following.next().is_some()
            || exit.kind() != "return_statement"
            || parts(exit).any(|value| value.kind() != "number_literal")
        {
            return None;
        }
    }
    let before_wipe = || parts(body).take_while(|node| *node != statement);
    if before_wipe().any(|node| !matches!(node.kind(), "declaration" | "expression_statement")) {
        return None;
    }
    let mut prior = before_wipe().filter(|node| {
        descendants(*node).any(|part| part.kind() == "identifier" && text(part, source) == name)
    });
    if !local_key_array(prior.next()?, name, source) {
        return None;
    }
    let derive = recognized_direct_call(prior.next()?, "PKCS5_PBKDF2_HMAC", source)?;
    let derivation: Vec<_> = arguments(derive)?.collect();
    if derivation.len() != 8
        || !named_sizeof(derivation[6], name, source)
        || !same_identifier(derivation[7], name, source)
    {
        return None;
    }
    // The stock initializer consumes the key while building its cipher state.
    // Other intervening operations may escape the buffer.
    for use_of_key in prior {
        let initializer = parts(use_of_key).next()?;
        let api = text(direct_callee(initializer)?, source);
        if !matches!(api, "EVP_EncryptInit_ex" | "EVP_DecryptInit_ex") || shadows.contains(api) {
            return None;
        }
        let values: Vec<_> = arguments(initializer)?.collect();
        let [context, algorithm, engine, input, iv] = values.as_slice() else {
            return None;
        };
        let engine = unparenthesized(*engine)?;
        if !same_identifier(*input, name, source)
            || !matches!(text(engine, source), "0" | "NULL")
            || shadows.contains(text(engine, source))
            || [context, algorithm, iv].into_iter().any(|argument| {
                descendants(*argument)
                    .any(|node| node.kind() == "identifier" && text(node, source) == name)
            })
        {
            return None;
        }
    }
    Some(derive)
}

fn recognized_direct_call<'tree>(
    statement: Node<'tree>,
    name: &str,
    source: &str,
) -> Option<Node<'tree>> {
    if statement.kind() != "expression_statement" {
        return None;
    }
    let call = parts(statement).next()?;
    (text(direct_callee(call)?, source) == name).then_some(call)
}

fn local_key_array(declaration: Node<'_>, name: &str, source: &str) -> bool {
    if declaration.kind() != "declaration" {
        return false;
    }
    let Some(ty) = declaration.child_by_field_name("type") else {
        return false;
    };
    let Some(array) = declaration.child_by_field_name("declarator") else {
        return false;
    };
    text(ty, source) == "unsigned char"
        && array.kind() == "array_declarator"
        && parts(declaration).all(|node| node == ty || node == array)
        && array
            .child_by_field_name("declarator")
            .is_some_and(|node| same_identifier(node, name, source))
}

fn named_sizeof(node: Node<'_>, name: &str, source: &str) -> bool {
    unparenthesized(node).is_some_and(|node| {
        node.kind() == "sizeof_expression"
            && node
                .child_by_field_name("value")
                .is_some_and(|value| same_identifier(value, name, source))
    })
}

fn same_identifier(node: Node<'_>, name: &str, source: &str) -> bool {
    unparenthesized(node)
        .is_some_and(|node| node.kind() == "identifier" && text(node, source) == name)
}

fn unparenthesized(mut node: Node<'_>) -> Option<Node<'_>> {
    while node.kind() == "parenthesized_expression" {
        node = parts(node).next()?;
    }
    Some(node)
}

fn parts(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    children(node).filter(|child| !child.is_extra())
}

fn arguments(call: Node<'_>) -> Option<impl Iterator<Item = Node<'_>>> {
    Some(parts(call.child_by_field_name("arguments")?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use autoreview_langsupport::{parser_for, Language};

    fn matched<'a>(source: &str, rules: &'a [&Rule]) -> Vec<(u32, &'a str)> {
        let tree = parser_for(Language::C)
            .unwrap()
            .parse(source, None)
            .unwrap();
        let mut findings = Vec::new();
        super::super::inspect("review.c", source, tree.root_node(), &mut findings);
        let mut matched: Vec<_> = findings
            .iter()
            .filter_map(|finding| {
                let id = finding.source.rule_id.as_deref()?;
                rules.iter().find(|rule| rule.id == id).map(|rule| {
                    assert!(!finding.related_locations.as_ref().unwrap().is_empty());
                    (finding.location.range.start_line, rule.id)
                })
            })
            .collect();
        matched.sort_unstable();
        matched
    }

    #[test]
    fn printf_format_origin_is_bound_to_the_main_parameter() {
        let positive_and_clean = r#"#include <stdio.h>
int main(int argc, char **args) {
    char formatted[32];
    printf(args[1]);
    snprintf(formatted, sizeof formatted, args[2]);
    printf("%s", args[1]);
    printf(args[0]);
    return 0;
}
"#;
        assert_eq!(
            matched(positive_and_clean, &[&ARGV_FORMAT]),
            [(4, ARGV_FORMAT.id), (5, ARGV_FORMAT.id),]
        );
        let clean = [
            positive_and_clean.replace("int main(", "int helper("),
            positive_and_clean.replace(
                "    printf(args[1]);",
                r#"    args[1] = "fixed";
    printf(args[1]);"#,
            ),
            positive_and_clean.replace(
                "    printf(args[1]);",
                r#"    sprintf(args[1], "%s", "fixed");
    printf(args[1]);"#,
            ),
        ];
        for source in clean {
            assert!(matched(&source, &[&ARGV_FORMAT]).is_empty(), "{source}");
        }
        let array_parameter = positive_and_clean.replace("char **args", "char *args[]");
        assert_eq!(matched(&array_parameter, &[&ARGV_FORMAT]).len(), 2);
    }

    #[test]
    fn key_clear_requires_a_proved_local_derived_key_and_final_write() {
        let source = r#"#include <string.h>
#include <openssl/evp.h>
void cleanup(const char *label, EVP_CIPHER_CTX *ctx) {
    unsigned char derived[32];
    PKCS5_PBKDF2_HMAC(label, -1, salt, 16, 200000, EVP_sha256(), sizeof derived, derived);
    EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), 0, derived, iv);
    memset(derived, 0, sizeof derived);
}
"#;
        assert_eq!(matched(source, &[&DEAD_KEY_WIPE]), [(7, DEAD_KEY_WIPE.id)]);
        for clean in [
            source.replace(
                "    memset(derived, 0, sizeof derived);",
                "    OPENSSL_cleanse(derived, sizeof derived);",
            ),
            source.replace(
                "    memset(derived, 0, sizeof derived);",
                "    memset(derived, 0, sizeof derived);
    consume(derived);",
            ),
            source.replace("PKCS5_PBKDF2_HMAC(", "custom_derivation("),
            source.replace(
                "    memset(derived, 0, sizeof derived);",
                "    consume(derived);
    memset(derived, 0, sizeof derived);",
            ),
        ] {
            assert!(matched(&clean, &[&DEAD_KEY_WIPE]).is_empty(), "{clean}");
        }
    }
}
