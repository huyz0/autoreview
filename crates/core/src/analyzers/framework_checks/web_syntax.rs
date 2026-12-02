use autoreview_schema::{AgentFinding, Severity};
use tree_sitter::Node;

use super::{descendants, location, same_syntax, text, Rule};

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
