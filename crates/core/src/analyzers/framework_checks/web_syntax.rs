use autoreview_schema::{AgentFinding, Severity};
use tree_sitter::Node;

use super::web::node_calls::{unparenthesized, NodeCalls};
use super::{children, descendants, location, same_syntax, text, Rule};

pub(super) const DEBUGGER: Rule = Rule {
    id: "javascript-debugger-statement",
    category: "maintainability",
    subcategories: &["maintainability.debugging"],
    title: "JavaScript debugger statement can pause execution",
    message: "Remove this breakpoint from code that ships unless execution should pause when a debugger is attached.",
    reference: "https://tc39.es/ecma262/#sec-debugger-statement",
};

pub(super) const IDENTICAL_TERNARY: Rule = Rule {
    id: "javascript-identical-ternary-branches",
    category: "maintainability",
    subcategories: &["maintainability.conditions"],
    title: "Both branches of the JavaScript conditional expression are identical",
    message: "Check whether the two results should differ. If you consolidate them, preserve evaluation of the condition when it can have effects or throw.",
    reference: "https://tc39.es/ecma262/#sec-conditional-operator",
};

pub(super) const WRITES_UNDEFINED: Rule = Rule {
    id: "javascript-writes-undefined-binding",
    category: "maintainability",
    subcategories: &["maintainability.naming"],
    title: "JavaScript writes to a binding named undefined",
    message: "Use a different name for mutable data. Global undefined is read-only, and a local binding with the same name can hide it.",
    reference: "https://tc39.es/ecma262/#sec-undefined",
};

pub(super) const UNEXPANDED_PLACEHOLDER: Rule = Rule {
    id: "javascript-unexpanded-template-placeholder",
    category: "correctness",
    subcategories: &["correctness.strings"],
    title: "JavaScript template leaves a property reference as literal text",
    message:
        "Use template interpolation if the property value should appear in the resulting string.",
    reference: "https://tc39.es/ecma262/#sec-template-literals",
};

pub(super) const STABLE_SELF_COMPARISON: Rule = Rule {
    id: "javascript-redundant-stable-self-comparison",
    category: "maintainability",
    subcategories: &["maintainability.conditions"],
    title: "JavaScript compares a stable literal binding with itself",
    message: "Check which other value this binding should be compared with. This equality always succeeds.",
    reference: "https://tc39.es/ecma262/#sec-equality-operators",
};

pub(super) const STRINGIFIED_OBJECT_KEY: Rule = Rule {
    id: "javascript-stringified-object-key",
    category: "correctness",
    subcategories: &["correctness.collections"],
    title: "JavaScript property key depends on object serialization",
    message: "Use a stable key for equivalent object values. If insertion order should be ignored, explicitly define the serialization order.",
    reference: "https://tc39.es/ecma262/#sec-json.stringify",
};

pub(super) fn inspect_expressions(
    path: &str,
    source: &str,
    root: Node<'_>,
    key_policy: bool,
) -> Vec<AgentFinding> {
    let templates = source.contains('`') && source.contains('{');
    let comparisons = source.contains("==");
    let keys = key_policy && source.contains("stringify");
    if !templates && !comparisons && !keys {
        return Vec::new();
    }
    let calls = NodeCalls::new(root, source);
    descendants(root)
        .filter_map(|node| {
            if node.has_error() {
                return None;
            }
            let (rule, evidence) = match node.kind() {
                "template_string" if templates => (
                    &UNEXPANDED_PLACEHOLDER,
                    unexpanded_placeholder(&calls, node, source)?,
                ),
                "binary_expression" if comparisons => (
                    &STABLE_SELF_COMPARISON,
                    stable_self_comparison(&calls, node)?,
                ),
                "subscript_expression" if keys => (
                    &STRINGIFIED_OBJECT_KEY,
                    stringified_key(&calls, node, source)?,
                ),
                _ => return None,
            };
            Some(rule.finding(
                location(path, node, source),
                vec![location(path, evidence, source)],
            ))
        })
        .collect()
}

fn unexpanded_placeholder<'tree>(
    calls: &NodeCalls<'tree, '_>,
    template: Node<'tree>,
    source: &str,
) -> Option<Node<'tree>> {
    if template
        .parent()
        .is_some_and(|parent| parent.kind() == "call_expression")
    {
        return None;
    }
    children(template)
        .filter(|part| part.kind() == "string_fragment")
        .find_map(|part| {
            text(part, source)
                .split_inclusive('}')
                .scan(part.start_byte(), |offset, chunk| {
                    let start = *offset;
                    *offset += chunk.len();
                    Some((start, chunk))
                })
                .find_map(|(offset, chunk)| {
                    let opening = chunk.rfind('{')?;
                    let opening_byte = offset + opening;
                    let closing_byte = offset + chunk.len();
                    if opening_byte
                        .checked_sub(1)
                        .and_then(|p| source.as_bytes().get(p))
                        .is_some_and(|previous| matches!(previous, b'{' | b'\\'))
                        || source.as_bytes().get(closing_byte) == Some(&b'}')
                    {
                        return None;
                    }
                    let (base, name) = chunk[opening + 1..].strip_suffix('}')?.split_once('.')?;
                    let value = unparenthesized(calls.const_named_initializer(base, template)?)?;
                    known_record(value, source)?;
                    children(value).find(|field| {
                        field
                            .child_by_field_name("key")
                            .is_some_and(|key| text(key, source) == name)
                    })
                })
        })
}

fn stable_self_comparison<'tree>(
    calls: &NodeCalls<'tree, '_>,
    node: Node<'tree>,
) -> Option<Node<'tree>> {
    if !matches!(node.child_by_field_name("operator")?.kind(), "==" | "===") {
        return None;
    }
    let left = node.child_by_field_name("left")?;
    let right = node.child_by_field_name("right")?;
    if calls.unique_binding(left)? != calls.unique_binding(right)? {
        return None;
    }
    let value = unparenthesized(calls.const_initializer(left)?)?;
    if !matches!(
        value.kind(),
        "string" | "number" | "true" | "false" | "null"
    ) {
        return None;
    }
    let mut parent = node.parent();
    while parent.is_some_and(|node| node.kind() == "parenthesized_expression") {
        parent = parent.and_then(|node| node.parent());
    }
    if parent
        .filter(|node| node.kind() == "arguments")
        .and_then(|node| node.parent())
        .and_then(|call| call.child_by_field_name("function"))
        .is_some_and(|callee| {
            [
                "assert",
                "node:assert",
                "assert/strict",
                "node:assert/strict",
            ]
            .into_iter()
            .any(|module| calls.esm_default_import(callee, module).is_some())
        })
    {
        return None;
    }
    Some(value)
}

fn stringified_key<'tree>(
    calls: &NodeCalls<'tree, '_>,
    node: Node<'tree>,
    source: &str,
) -> Option<Node<'tree>> {
    let key = unparenthesized(node.child_by_field_name("index")?)?;
    let call = local_value(calls, key)?;
    if call.kind() != "call_expression" {
        return None;
    }
    let function = local_value(calls, call.child_by_field_name("function")?)?;
    let (object, method) = calls.member(function)?;
    if method != "stringify" || text(object, source) != "JSON" || !calls.unshadowed(object) {
        return None;
    }
    let mut args = children(call.child_by_field_name("arguments")?).filter(|node| !node.is_extra());
    let record = local_value(calls, args.next()?)?;
    if args.next().is_some() {
        return None;
    }
    known_record(record, source)
}

fn local_value<'tree>(calls: &NodeCalls<'tree, '_>, node: Node<'tree>) -> Option<Node<'tree>> {
    let node = unparenthesized(node)?;
    if node.kind() == "identifier" {
        unparenthesized(calls.const_initializer(node)?)
    } else {
        Some(node)
    }
}

fn known_record<'tree>(value: Node<'tree>, source: &str) -> Option<Node<'tree>> {
    if value.kind() != "object" {
        return None;
    }
    let mut properties = children(value).filter(|entry| !entry.is_extra()).peekable();
    if properties.peek().is_none() {
        return None;
    }
    properties
        .all(|property| {
            property.kind() == "pair"
                && property.child_by_field_name("key").is_some_and(|key| {
                    key.kind() == "property_identifier"
                        && !matches!(text(key, source), "__proto__" | "toJSON")
                })
        })
        .then_some(value)
}

pub(super) fn inspect(path: &str, source: &str, root: Node<'_>) -> Vec<AgentFinding> {
    if !source.contains("debugger")
        && !source.contains("undefined")
        && !(source.contains('?') && source.contains(':'))
    {
        return Vec::new();
    }

    descendants(root)
        .filter_map(|node| {
            let mut finding = match node.kind() {
                "debugger_statement" if !node.has_error() => {
                    DEBUGGER.finding(location(path, node, source), Vec::new())
                }
                "ternary_expression" if !node.has_error() => {
                    let first = node.child_by_field_name("consequence")?;
                    let second = node.child_by_field_name("alternative")?;
                    if !same_syntax(first, second, source) {
                        return None;
                    }
                    IDENTICAL_TERNARY.finding(
                        location(path, node, source),
                        vec![
                            location(path, first, source),
                            location(path, second, source),
                        ],
                    )
                }
                "assignment_expression" | "variable_declarator" if !node.has_error() => {
                    let target = if node.kind() == "assignment_expression" {
                        node.child_by_field_name("left")?
                    } else {
                        node.child_by_field_name("value")?;
                        node.child_by_field_name("name")?
                    };
                    if !matches!(target.kind(), "identifier" | "undefined")
                        || text(target, source) != "undefined"
                    {
                        return None;
                    }
                    WRITES_UNDEFINED.finding(location(path, target, source), Vec::new())
                }
                _ => return None,
            };
            finding.severity = Severity::Low;
            Some(finding)
        })
        .collect()
}
