use autoreview_schema::{AgentFinding, Severity};
use tree_sitter::Node;

use super::{children, location, text, unparenthesized, Rule};

pub(super) const SELF_COMPARISON: Rule = Rule {
    id: "python-self-comparison",
    category: "correctness",
    subcategories: &["correctness.conditions"],
    title: "Python comparison uses the same name on both sides",
    message: "Check whether one operand should be a different value. For a floating-point NaN check, use math.isnan explicitly.",
    reference: "https://docs.python.org/3/reference/expressions.html#value-comparisons",
};

pub(super) const STRING_CONDITION: Rule = Rule {
    id: "python-literal-string-condition",
    title: "Python condition directly tests a string literal",
    message: "A literal string is tested by its truth value. If this is a value or membership check, write each comparison explicitly.",
    reference: "https://docs.python.org/3/library/stdtypes.html#truth-value-testing",
    ..SELF_COMPARISON
};

pub(super) const TRUTHINESS_REJECTS_ZERO: Rule = Rule {
    id: "python-truthiness-rejects-zero",
    title: "Python truthiness guard rejects numeric zero",
    message: "For a numeric value, the truthiness test rejects zero before the equality check. Compare with None explicitly when you need to distinguish missing values from zero.",
    reference: "https://docs.python.org/3/library/stdtypes.html#truth-value-testing",
    ..SELF_COMPARISON
};

pub(super) fn self_comparison(path: &str, source: &str, node: Node<'_>) -> Option<AgentFinding> {
    let (left, "==" | "!=", right) = binary(node)? else {
        return None;
    };
    let (left, right) = (unwrapped(left), unwrapped(right));
    if left.kind() != "identifier"
        || right.kind() != "identifier"
        || text(left, source) != text(right, source)
    {
        return None;
    }
    if std::iter::successors(node.parent(), |parent| parent.parent()).any(|parent| {
        match parent.kind() {
            "assert_statement" => true,
            "call" => parent
                .child_by_field_name("function")
                .is_some_and(|callee| {
                    let name = callee.child_by_field_name("attribute").unwrap_or(callee);
                    matches!(text(name, source), "assertTrue" | "assertFalse")
                }),
            "function_definition" => parent
                .child_by_field_name("name")
                .is_some_and(|name| matches!(text(name, source), "__eq__" | "__ne__" | "__cmp__")),
            _ => false,
        }
    }) {
        return None;
    }
    let mut finding = SELF_COMPARISON.finding(location(path, node, source), Vec::new());
    finding.severity = Severity::Low;
    Some(finding)
}

pub(super) fn branch(path: &str, source: &str, node: Node<'_>) -> Option<AgentFinding> {
    let condition = node.child_by_field_name("condition")?;
    let mut operands = vec![condition];
    while let Some(node) = operands.pop() {
        let node = unwrapped(node);
        match node.kind() {
            "boolean_operator" => {
                operands.extend(node.child_by_field_name("right"));
                operands.extend(node.child_by_field_name("left"));
            }
            "string" if plain_string(node, source) => {
                return Some(STRING_CONDITION.finding(location(path, node, source), Vec::new()));
            }
            _ => {}
        }
    }
    None
}

pub(super) fn zero_guard(path: &str, source: &str, node: Node<'_>) -> Option<AgentFinding> {
    if node.child_by_field_name("operator")?.kind() != "and" {
        return None;
    }
    let guard = unwrapped(node.child_by_field_name("left")?);
    let comparison = unwrapped(node.child_by_field_name("right")?);
    let (left, "==", right) = binary(comparison)? else {
        return None;
    };
    let (left, right) = (unwrapped(left), unwrapped(right));
    let guarded = match (literal_zero(left, source), literal_zero(right, source)) {
        (true, false) => right,
        (false, true) => left,
        _ => return None,
    };
    if !same_value(guard, guarded, source) && !same_mapping_value(guard, guarded, source) {
        return None;
    }
    Some(TRUTHINESS_REJECTS_ZERO.finding(location(path, node, source), Vec::new()))
}

pub(super) fn binary(node: Node<'_>) -> Option<(Node<'_>, &'static str, Node<'_>)> {
    if node.kind() != "comparison_operator" {
        return None;
    }
    let mut cursor = node.walk();
    let mut parts = node.children(&mut cursor).filter(|child| !child.is_extra());
    let (left, operator, right) = (parts.next()?, parts.next()?, parts.next()?);
    parts
        .next()
        .is_none()
        .then_some((left, operator.kind(), right))
}

pub(super) fn os_name_comparison<'source, 'tree>(
    file: &super::PythonBindings<'source, 'tree>,
    node: Node<'tree>,
) -> Option<(&'source str, &'static str)> {
    let (left, operator, right) = binary(unparenthesized(node))?;
    let is_os_name = |node| {
        super::path_literals::stock_target(file, unparenthesized(node))
            .is_some_and(|target| target.name == "os.name")
    };
    let value = if is_os_name(left) {
        right
    } else if is_os_name(right) {
        left
    } else {
        return None;
    };
    Some((super::arguments::plain_string(value, file.source)?, operator))
}

pub(super) fn literal_truth(node: Node<'_>) -> Option<bool> {
    let node = unparenthesized(node);
    match node.kind() {
        "true" => Some(true),
        "false" | "none" => Some(false),
        "not_operator" => literal_truth(node.child_by_field_name("argument")?).map(|value| !value),
        _ => None,
    }
}

pub(super) fn in_unreachable_suite(mut node: Node<'_>) -> bool {
    while let Some(parent) = node.parent() {
        let condition = || {
            parent
                .child_by_field_name("condition")
                .and_then(literal_truth)
        };
        let unreachable = match parent.kind() {
            "if_statement" | "elif_clause"
                if parent.child_by_field_name("consequence") == Some(node) =>
            {
                condition() == Some(false)
            }
            "while_statement" if parent.child_by_field_name("body") == Some(node) => {
                condition() == Some(false)
            }
            "if_statement" if matches!(node.kind(), "elif_clause" | "else_clause") => {
                let mut cursor = parent.walk();
                condition() == Some(true)
                    || parent
                        .children_by_field_name("alternative", &mut cursor)
                        .take_while(|alternative| *alternative != node)
                        .any(|alternative| {
                            alternative
                                .child_by_field_name("condition")
                                .and_then(literal_truth)
                                == Some(true)
                        })
            }
            _ => false,
        };
        if unreachable {
            return true;
        }
        node = parent;
    }
    false
}

fn unwrapped(mut node: Node<'_>) -> Node<'_> {
    while node.kind() == "parenthesized_expression" {
        let Some(value) = children(node).find(|child| !child.is_extra()) else {
            break;
        };
        node = value;
    }
    node
}

fn plain_string(node: Node<'_>, source: &str) -> bool {
    let mut children = children(node).filter(|child| !child.is_extra());
    children.next().is_some_and(|start| {
        start.kind() == "string_start"
            && text(start, source).starts_with(['"', '\'', 'r', 'R', 'u', 'U'])
            && children.all(|child| child.kind() != "interpolation")
    })
}

fn literal_zero(node: Node<'_>, source: &str) -> bool {
    node.kind() == "integer" && text(node, source) == "0"
}

fn same_value(mut first: Node<'_>, mut second: Node<'_>, source: &str) -> bool {
    loop {
        if first.kind() != second.kind() {
            return false;
        }
        match first.kind() {
            "identifier" => return text(first, source) == text(second, source),
            "attribute" => {
                let (Some(first_name), Some(second_name)) = (
                    first.child_by_field_name("attribute"),
                    second.child_by_field_name("attribute"),
                ) else {
                    return false;
                };
                if text(first_name, source) != text(second_name, source) {
                    return false;
                }
                let (Some(object), Some(other)) = (
                    first.child_by_field_name("object"),
                    second.child_by_field_name("object"),
                ) else {
                    return false;
                };
                (first, second) = (unwrapped(object), unwrapped(other));
            }
            _ => return false,
        }
    }
}

fn same_mapping_value(get: Node<'_>, value: Node<'_>, source: &str) -> bool {
    let matched = || {
        if get.kind() != "call" || value.kind() != "subscript" {
            return None;
        }
        let member = get.child_by_field_name("function")?;
        if member.kind() != "attribute"
            || text(member.child_by_field_name("attribute")?, source) != "get"
        {
            return None;
        }
        let arguments = get.child_by_field_name("arguments")?;
        let mut arguments = children(arguments).filter(|argument| !argument.is_extra());
        let arg = unwrapped(arguments.next()?);
        if arguments.next().is_some() {
            return None;
        }
        let mut cursor = value.walk();
        let mut keys = value.children_by_field_name("subscript", &mut cursor);
        let key = unwrapped(keys.next()?);
        if keys.next().is_some() {
            return None;
        }
        let matching_key = (arg.kind() == "string"
            && key.kind() == "string"
            && plain_string(arg, source)
            && plain_string(key, source)
            && text(arg, source) == text(key, source))
            || same_value(arg, key, source);
        Some(
            matching_key
                && same_value(
                    unwrapped(member.child_by_field_name("object")?),
                    unwrapped(value.child_by_field_name("value")?),
                    source,
                ),
        )
    };
    matched().unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinguishes_literal_conditions_same_operands_and_zero_guard() {
        let source = r#"
x == x
print(x != x)
assert x == x
test.assertFalse(x == x)
def __eq__(self, other):
    return self == self
factory() == factory()
x == x == other
array[0] == array[0]
if ("detached" or "master" in branch):
    pass
elif "release" in branch and "nightly":
    pass
if "":
    pass
if b"payload":
    pass
if f"{branch}":
    pass
if "release" in branch and "nightly" in branch:
    pass
if value and (value == 0):
    pass
if record.n and 0 == record.n:
    pass
if record.options.get("key") and record.options["key"] == 0:
    pass
if record.options.get("x") and record.options["y"] == 0:
    pass
if value is not None and value == 0:
    pass
if read() and read() == 0:
    pass
"#;
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(temp.path().join("conditions.py"), source).unwrap();
        let findings = super::super::run(temp.path(), &["conditions.py".into()]);
        let lines = |rule: &Rule| {
            findings
                .iter()
                .filter(|finding| finding.source.rule_id.as_deref() == Some(rule.id))
                .map(|finding| finding.location.range.start_line)
                .collect::<Vec<_>>()
        };
        assert_eq!(lines(&SELF_COMPARISON), [2, 3]);
        assert_eq!(lines(&STRING_CONDITION), [11, 13, 15]);
        assert_eq!(lines(&TRUTHINESS_REJECTS_ZERO), [23, 25, 27]);
    }
}
