use autoreview_schema::{AgentFinding, Severity};
use tree_sitter::Node;

use super::super::{children, descendants, location, text, Rule};
use super::package::{local_names, File};

pub(in crate::analyzers::framework_checks) const LITERAL_CONDITION: Rule = Rule {
    id: "go-literal-boolean-condition",
    category: "correctness",
    subcategories: &["correctness.conditions"],
    title: "Go if tests a constant boolean",
    message: "Check whether this branch should test a runtime value. Preserve any initializer effects when simplifying a constant branch.",
    reference: "https://go.dev/ref/spec#If_statements",
};

pub(in crate::analyzers::framework_checks) const REPEATED_ELSE_IF: Rule = Rule {
    id: "go-redundant-else-if-condition",
    title: "Go else-if repeats the preceding condition",
    message: "The previous branch already tested this condition. Check whether the else-if should test a different value.",
    ..LITERAL_CONDITION
};

pub(in crate::analyzers::framework_checks) const IDENTICAL_BRANCHES: Rule = Rule {
    id: "go-identical-if-branches",
    category: "maintainability",
    title: "Both Go branches contain the same statement",
    message: "Check whether a branch should do something different. Preserve evaluation of the condition and any initializer effects if you consolidate the statements.",
    ..LITERAL_CONDITION
};

pub(super) fn findings(file: &File, peers: &[&File]) -> Vec<AgentFinding> {
    if !file.source.contains("if") {
        return Vec::new();
    }
    let source = &file.source;
    let mut results = Vec::new();
    let package_mask = peers
        .iter()
        .fold(0, |mask, file| mask | package_shadow(file))
        | declaration_shadow(
            children(file.root())
                .filter(|node| node.kind() == "import_declaration")
                .flat_map(descendants)
                .filter(|node| node.kind() == "import_spec"),
            source,
        );
    for function in file.functions() {
        let locals = local_names(function, source);
        let shadow = package_mask
            | locals
                .iter()
                .fold(0, |mask, name| mask | boolean_name(name))
            | declaration_shadow(
                descendants(function).filter(|node| {
                    matches!(
                        node.kind(),
                        "type_spec" | "type_alias" | "type_parameter_declaration"
                    )
                }),
                source,
            );

        for node in descendants(function).filter(|node| node.kind() == "if_statement") {
            let Some(condition) = node.child_by_field_name("condition").map(unwrapped) else {
                continue;
            };
            if matches!(condition.kind(), "true" | "false")
                && shadow & boolean_name(text(condition, source)) == 0
            {
                let mut finding =
                    LITERAL_CONDITION.finding(location(&file.path, condition, source), Vec::new());
                finding.severity = Severity::Low;
                results.push(finding);
            }
            let Some(alternative) = node.child_by_field_name("alternative") else {
                continue;
            };
            if alternative.kind() == "if_statement" {
                if node.child_by_field_name("initializer").is_none()
                    && alternative.child_by_field_name("initializer").is_none()
                    && stable_value(condition, 0)
                {
                    if let Some(repeated) = alternative
                        .child_by_field_name("condition")
                        .map(unwrapped)
                        .filter(|repeated| same_syntax(condition, *repeated, source))
                    {
                        results.push(REPEATED_ELSE_IF.finding(
                            location(&file.path, repeated, source),
                            vec![location(&file.path, condition, source)],
                        ));
                    }
                }
                continue;
            }
            if let Some((first, second)) = node
                .child_by_field_name("consequence")
                .and_then(single_statement)
                .zip(single_statement(alternative))
            {
                if same_syntax(first, second, source) {
                    results.push(IDENTICAL_BRANCHES.finding(
                        location(&file.path, second, source),
                        vec![location(&file.path, first, source)],
                    ));
                }
            }
        }
    }
    results
}

fn boolean_name(name: &str) -> u8 {
    match name {
        "true" => 1,
        "false" => 2,
        _ => 0,
    }
}

fn package_shadow(file: &File) -> u8 {
    let source = &file.source;
    children(file.root()).fold(0, |mask, item| {
        let bound = match item.kind() {
            "function_declaration" => declaration_shadow(std::iter::once(item), source),
            "var_declaration" | "const_declaration" | "type_declaration" => declaration_shadow(
                descendants(item).filter(|node| {
                    matches!(
                        node.kind(),
                        "var_spec" | "const_spec" | "type_spec" | "type_alias"
                    )
                }),
                source,
            ),
            _ => 0,
        };
        mask | bound
    })
}

fn declaration_shadow<'tree>(items: impl Iterator<Item = Node<'tree>>, source: &str) -> u8 {
    items.fold(0, |mask, node| {
        node.children_by_field_name("name", &mut node.walk())
            .fold(mask, |mask, name| mask | boolean_name(text(name, source)))
    })
}

fn unwrapped(mut node: Node<'_>) -> Node<'_> {
    while node.kind() == "parenthesized_expression" {
        let Some(inner) = children(node).find(|child| !child.is_extra()) else {
            break;
        };
        node = inner;
    }
    node
}

fn stable_value(node: Node<'_>, depth: usize) -> bool {
    if depth >= 12 {
        return false;
    }
    let node = unwrapped(node);
    match node.kind() {
        "identifier"
        | "true"
        | "false"
        | "int_literal"
        | "float_literal"
        | "rune_literal"
        | "interpreted_string_literal"
        | "raw_string_literal"
        | "nil" => true,
        "unary_expression" => {
            node.child_by_field_name("operator")
                .is_some_and(|op| op.kind() == "!")
                && node
                    .child_by_field_name("operand")
                    .is_some_and(|value| stable_value(value, depth + 1))
        }
        "binary_expression" => {
            node.child_by_field_name("operator").is_some_and(|op| {
                matches!(
                    op.kind(),
                    "==" | "!=" | "<" | "<=" | ">" | ">=" | "&&" | "||"
                )
            }) && ["left", "right"].into_iter().all(|field| {
                node.child_by_field_name(field)
                    .is_some_and(|value| stable_value(value, depth + 1))
            })
        }
        _ => false,
    }
}

fn single_statement(block: Node<'_>) -> Option<Node<'_>> {
    let list = children(block).find(|child| child.kind() == "statement_list")?;
    let mut statements = children(list).filter(|node| !node.is_extra());
    let statement = statements.next()?;
    (statements.next().is_none()
        && matches!(
            statement.kind(),
            "expression_statement" | "return_statement" | "assignment_statement"
        ))
    .then_some(statement)
}

fn same_syntax(left: Node<'_>, right: Node<'_>, source: &str) -> bool {
    let mut pairs = vec![(left, right)];
    while let Some((left, right)) = pairs.pop() {
        if left.kind() != right.kind() {
            return false;
        }
        if left.child_count() == 0 && right.child_count() == 0 {
            if text(left, source) != text(right, source) {
                return false;
            }
            continue;
        }
        let (mut left_cursor, mut right_cursor) = (left.walk(), right.walk());
        let mut left_children = left
            .children(&mut left_cursor)
            .filter(|node| !node.is_extra());
        let mut right_children = right
            .children(&mut right_cursor)
            .filter(|node| !node.is_extra());
        loop {
            match (left_children.next(), right_children.next()) {
                (Some(left), Some(right)) => pairs.push((left, right)),
                (None, None) => break,
                _ => return false,
            }
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_go_branch_shapes_and_preserves_initializer_and_shadowing_evidence() {
        let source = r#"package checks
func checks(flag bool, n int, sideEffect func() bool, report func(string)) {
    if (true) { report("constant") }
    if flag { report("first") } else if
        (flag) { report("second") }
    if n == 1 { report("first") } else if n == 1 { report("second") }
    if sideEffect() { report("one") } else if sideEffect() { report("two") }
    if flag { report("one") } else if flag := sideEffect(); flag { report("two") }
    if sideEffect() {
        report("same")
    } else {
        report( /* formatting */ "same" )
    }
    if n > 0 { report("other") } else { report("different") }
    if false { report("name comes from peer") }
}
func shadow(true bool) { if true {} }
"#;
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(directory.path().join("branch.go"), source).unwrap();
        std::fs::write(
            directory.path().join("constants.go"),
            "package checks\nvar false bool\n",
        )
        .unwrap();
        let findings = super::super::run(directory.path(), &["branch.go".to_owned()]);
        let lines = |rule: &Rule| {
            findings
                .iter()
                .filter(|finding| finding.source.rule_id.as_deref() == Some(rule.id))
                .map(|finding| finding.location.range.start_line)
                .collect::<Vec<_>>()
        };
        assert_eq!(lines(&LITERAL_CONDITION), [3]);
        assert_eq!(lines(&REPEATED_ELSE_IF), [5, 6]);
        assert_eq!(lines(&IDENTICAL_BRANCHES), [12]);
    }
}
