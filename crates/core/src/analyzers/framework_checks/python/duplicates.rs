use std::collections::HashMap;

use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::super::same_syntax;
use super::{arguments, children, location, text, unparenthesized, PythonBindings, Rule};

pub(super) const DICT_KEY: Rule = Rule {
    id: "python-duplicate-literal-dict-key",
    category: "maintainability",
    subcategories: &["correctness.collections"],
    title: "Python dictionary specifies an equal key twice",
    message: "The later value replaces the earlier entry. Check the intended key and preserve any value evaluation with side effects.",
    reference: "https://docs.python.org/3/reference/expressions.html#dictionary-displays",
};
pub(super) const IDENTICAL_BRANCHES: Rule = Rule {
    id: "python-identical-if-branches",
    subcategories: &["correctness.conditions"],
    title: "Both Python branches contain the same statement",
    message: "Check whether the branches should differ. Preserve condition evaluation if the condition can have effects.",
    reference: "https://docs.python.org/3/tutorial/controlflow.html",
    ..DICT_KEY
};
pub(super) const REPEATED_ELIF: Rule = Rule {
    id: "python-redundant-elif-condition",
    title: "Python elif repeats a stable condition",
    message: "The previous branch already tested this value. Check whether the elif should test a different value.",
    ..IDENTICAL_BRANCHES
};

pub(super) fn branches<'tree>(
    file: &PythonBindings<'_, 'tree>,
    node: Node<'tree>,
) -> Option<AgentFinding> {
    let condition = unparenthesized(node.child_by_field_name("condition")?);
    let alternative = node.child_by_field_name("alternative")?;
    if alternative.kind() == "elif_clause" {
        let second = unparenthesized(alternative.child_by_field_name("condition")?);
        let stable = literal_key(condition, file.source, 0).is_some()
            || immediate_literal(node, condition, file.source);
        return (stable && same_syntax(condition, second, file.source))
            .then(|| anchored(file, &REPEATED_ELIF, condition, second));
    }
    let consequent = single_statement(node.child_by_field_name("consequence")?)?;
    let alternative = single_statement(alternative.child_by_field_name("body")?)?;
    same_syntax(consequent, alternative, file.source)
        .then(|| anchored(file, &IDENTICAL_BRANCHES, consequent, alternative))
}

fn immediate_literal(statement: Node<'_>, condition: Node<'_>, source: &str) -> bool {
    if condition.kind() != "identifier" {
        return false;
    }
    let previous = std::iter::successors(statement.prev_named_sibling(), Node::prev_named_sibling)
        .find(|node| !node.is_extra());
    let Some(assignment) = previous
        .filter(|node| node.kind() == "expression_statement")
        .and_then(|node| children(node).find(|child| !child.is_extra()))
        .filter(|node| node.kind() == "assignment")
    else {
        return false;
    };
    assignment.child_by_field_name("left").is_some_and(|name| {
        name.kind() == "identifier" && text(name, source) == text(condition, source)
    }) && assignment
        .child_by_field_name("right")
        .is_some_and(|value| literal_key(value, source, 0).is_some())
}

fn single_statement(block: Node<'_>) -> Option<Node<'_>> {
    let mut statements = children(block).filter(|node| !node.is_extra());
    let first = statements.next()?;
    (statements.next().is_none()
        && matches!(
            first.kind(),
            "expression_statement" | "return_statement" | "raise_statement"
        ))
    .then_some(first)
}

pub(super) fn dictionary(file: &PythonBindings<'_, '_>, dictionary: Node<'_>) -> Vec<AgentFinding> {
    let entries: Option<Vec<_>> = children(dictionary)
        .filter(|entry| !entry.is_extra())
        .map(|entry| {
            (entry.kind() == "pair")
                .then_some(entry)?
                .child_by_field_name("key")
        })
        .collect();
    entries.map_or_else(Vec::new, |keys| duplicate_keys(file, keys))
}

pub(super) fn dict_constructor<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
) -> Vec<AgentFinding> {
    let Some((target, values)) = constructor_input(call) else {
        return Vec::new();
    };
    if !file
        .bindings
        .resolve(target)
        .is_some_and(|target| matches!(target.name.as_str(), "dict" | "builtins.dict"))
    {
        return Vec::new();
    }
    let keys: Option<Vec<_>> = children(values)
        .filter(|entry| !entry.is_extra())
        .map(|pair| {
            let pair = unparenthesized(pair);
            if !matches!(pair.kind(), "tuple" | "list") {
                return None;
            }
            let entries = children(pair)
                .filter(|entry| !entry.is_extra())
                .collect::<Vec<_>>();
            let [key, value] = entries.as_slice() else {
                return None;
            };
            (!matches!(key.kind(), "list_splat" | "dictionary_splat")
                && !matches!(value.kind(), "list_splat" | "dictionary_splat"))
            .then_some(*key)
        })
        .collect();
    keys.map_or_else(Vec::new, |keys| duplicate_keys(file, keys))
}

fn constructor_input(call: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    let args = call.child_by_field_name("arguments")?;
    let mut args = children(args).filter(|arg| !arg.is_extra());
    let values = unparenthesized(args.next()?);
    if args.next().is_some() || !matches!(values.kind(), "list" | "tuple") {
        return None;
    }
    Some((call.child_by_field_name("function")?, values))
}

fn duplicate_keys(file: &PythonBindings<'_, '_>, keys: Vec<Node<'_>>) -> Vec<AgentFinding> {
    let mut first = HashMap::new();
    let mut findings = Vec::new();
    for node in keys {
        let Some(key) = literal_key(node, file.source, 0) else {
            continue;
        };
        if let Some(previous) = first.insert(key, node) {
            findings.push(anchored(file, &DICT_KEY, previous, node));
        }
    }
    findings
}

fn anchored(
    file: &PythonBindings<'_, '_>,
    rule: &Rule,
    earlier: Node<'_>,
    later: Node<'_>,
) -> AgentFinding {
    rule.finding(
        location(file.path, later, file.source),
        vec![location(file.path, earlier, file.source)],
    )
}

#[derive(Eq, Hash, PartialEq)]
enum Key {
    Integer(i128),
    Float(u64),
    Text(String),
    None,
    Tuple(Vec<Key>),
}

fn literal_key(node: Node<'_>, source: &str, depth: u8) -> Option<Key> {
    if depth >= 12 {
        return None;
    }
    let node = unparenthesized(node);
    match node.kind() {
        "true" => Some(Key::Integer(1)),
        "false" => Some(Key::Integer(0)),
        "none" => Some(Key::None),
        "integer" | "float" | "unary_operator" => number(node, source),
        "string" | "concatenated_string" => plain_text(node, source).map(Key::Text),
        "tuple" => children(node)
            .filter(|child| !child.is_extra())
            .map(|child| literal_key(child, source, depth + 1))
            .collect::<Option<Vec<_>>>()
            .map(Key::Tuple),
        _ => None,
    }
}

fn plain_text(node: Node<'_>, source: &str) -> Option<String> {
    if node.kind() == "concatenated_string" {
        return children(node).filter(|child| !child.is_extra()).try_fold(
            String::new(),
            |mut result, child| {
                result.push_str(&plain_text(child, source)?);
                Some(result)
            },
        );
    }
    arguments::plain_string(node, source)
        .map(str::to_owned)
        .or_else(|| {
            matches!(
                text(node, source),
                "\"\"" | "''" | "\"\"\"\"\"\"" | "''''''"
            )
            .then(String::new)
        })
}

fn number(node: Node<'_>, source: &str) -> Option<Key> {
    let (node, sign) = if node.kind() == "unary_operator" {
        let sign = match node.child_by_field_name("operator")?.kind() {
            "-" => -1,
            "+" => 1,
            _ => return None,
        };
        (unparenthesized(node.child_by_field_name("argument")?), sign)
    } else {
        (node, 1)
    };
    let digits = text(node, source).replace('_', "").to_ascii_lowercase();
    match node.kind() {
        "integer" => {
            let (digits, radix) = [("0x", 16), ("0o", 8), ("0b", 2)]
                .into_iter()
                .find_map(|(prefix, radix)| {
                    digits.strip_prefix(prefix).map(|digits| (digits, radix))
                })
                .unwrap_or((digits.as_str(), 10));
            i128::from_str_radix(digits, radix)
                .ok()?
                .checked_mul(sign)
                .map(Key::Integer)
        }
        "float" => {
            let value = digits.parse::<f64>().ok()? * sign as f64;
            if value.is_nan() {
                return None;
            }
            if value.fract() == 0.0 && value >= i128::MIN as f64 && value < i128::MAX as f64 {
                return Some(Key::Integer(value as i128));
            }
            Some(Key::Float(value.to_bits()))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_python_keys_by_value_and_preserves_branch_effects() {
        let source = r#"
a = {True: 1, 1.0: 2}
b = {0x10: value(), 16: 2}
c = {-0.0: 1, False: 2}
d = {("label", None): 1, ('label', None): 2}
e = {"" : 1, '': 2}
f = {**override, 1: 1, 1: 2}
g = dict([("name", value()), ('name', 2)])
h = dict(("x", 1), ("x", 2))
def fixture(dict):
    return dict([("x", 1), ("x", 2)])
if callback():
    emit(1)
else:
    emit( 1 )
flag = True
if flag:
    emit(1)
elif flag:
    emit(2)
if callback():
    emit(1)
elif callback():
    emit(2)
if dynamic:
    emit(1)
elif dynamic:
    emit(2)
flag = True
globals()["flag"] = changing_value
if flag:
    emit(1)
elif flag:
    emit(2)
"#;
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(temp.path().join("duplicates.py"), source).unwrap();
        let findings = super::super::run(temp.path(), &["duplicates.py".into()]);
        let lines = |rule: &Rule| {
            findings
                .iter()
                .filter(|finding| finding.source.rule_id.as_deref() == Some(rule.id))
                .map(|finding| {
                    assert_eq!(finding.related_locations.as_ref().unwrap().len(), 1);
                    finding.location.range.start_line
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(lines(&DICT_KEY), [2, 3, 4, 5, 6, 8]);
        assert_eq!(lines(&IDENTICAL_BRANCHES), [15]);
        assert_eq!(lines(&REPEATED_ELIF), [19]);
    }
}
