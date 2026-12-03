use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{
    children, descendants, location,
    ruby_syntax::{modifies_namespace, stable_value},
    Rule,
};

pub(super) const RULE: Rule = Rule {
    id: "ruby-integer-division-by-zero",
    category: "correctness",
    subcategories: &["correctness.numeric-conversion"],
    title: "Ruby divides an integer by zero",
    message: "Check that the divisor is nonzero before dividing integers.",
    reference: "https://docs.ruby-lang.org/en/3.3/ZeroDivisionError.html",
};

pub(super) fn inspect(path: &str, source: &str, root: Node<'_>) -> Vec<AgentFinding> {
    if !source.contains('/') || modifies_namespace(root, source, "Integer") {
        return Vec::new();
    }
    descendants(root)
        .filter(|node| node.kind() == "binary" && !node.has_error())
        .filter_map(|node| {
            let operator = node.child_by_field_name("operator")?;
            if operator.kind() != "/" || has_rescue(node) {
                return None;
            }
            let left = integer_origin(source, node.child_by_field_name("left")?, node)?;
            let right = integer_origin(source, node.child_by_field_name("right")?, node)?;
            let value = super::text(right, source);
            let digits = value
                .get(2..)
                .filter(|_| {
                    ["0x", "0X", "0b", "0B", "0o", "0O", "0d", "0D"]
                        .iter()
                        .any(|prefix| value.starts_with(prefix))
                })
                .unwrap_or(value);
            if !digits.bytes().any(|byte| byte == b'0')
                || !digits.bytes().all(|byte| matches!(byte, b'0' | b'_'))
            {
                return None;
            }
            Some(
                RULE.finding(
                    location(path, node, source),
                    [left, right]
                        .into_iter()
                        .filter(|origin| origin.start_position().row != node.start_position().row)
                        .map(|origin| location(path, origin, source))
                        .collect(),
                ),
            )
        })
        .collect()
}

fn integer_origin<'tree>(
    source: &str,
    mut value: Node<'tree>,
    mut site: Node<'tree>,
) -> Option<Node<'tree>> {
    for _ in 0..12 {
        match value.kind() {
            "integer" => return Some(value),
            "parenthesized_statements" | "unary" => {
                if value.kind() == "unary"
                    && !value
                        .child_by_field_name("operator")
                        .is_some_and(|op| matches!(op.kind(), "+" | "-"))
                {
                    return None;
                }
                let mut parts = children(value).filter(|part| !part.is_extra());
                value = parts.next()?;
                if parts.next().is_some() {
                    return None;
                }
            }
            "identifier" => {
                let origin = stable_value(value, site, source);
                if origin == value {
                    return None;
                }
                value = origin;
                site = origin;
            }
            _ => return None,
        }
    }
    None
}

fn has_rescue(node: Node<'_>) -> bool {
    std::iter::successors(node.parent(), Node::parent)
        .take_while(|parent| !matches!(parent.kind(), "method" | "singleton_method" | "class"))
        .any(|parent| {
            matches!(parent.kind(), "begin" | "body_statement")
                && children(parent).any(|clause| clause.kind() == "rescue")
        })
}
