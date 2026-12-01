use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::super::{children, descendants, location, text, Rule};
use super::package::{declaration_names, local_names, File};

pub(in crate::analyzers::framework_checks) const RULE: Rule = Rule {
    id: "go-stored-loop-closure-captures-reused-variable",
    category: "correctness",
    subcategories: &["correctness.loop-variables"],
    title: "Go stores a closure that shares a reused range variable",
    message: "Copy this range value into a new local inside the loop before storing a callback that takes its address.",
    reference: "https://go.dev/ref/spec#For_range",
};

pub(super) fn findings(file: &File, peers: &[&File], pre_1_22: bool) -> Vec<AgentFinding> {
    let source = &file.source;
    if !source.contains("append")
        || peers
            .iter()
            .any(|peer| shadows_append(peer, peer.path == file.path))
    {
        return Vec::new();
    }
    let legacy = pre_1_22
        && !children(file.root())
            .find(|node| node.kind() == "package_clause")
            .is_some_and(|package| {
                source[..package.start_byte()].lines().any(|line| {
                    let line = line.trim_start();
                    let constraint = line
                        .strip_prefix("//go:build")
                        .or_else(|| line.strip_prefix("// +build"));
                    constraint.is_some_and(|constraint| {
                        constraint
                            .split(|ch: char| !ch.is_ascii_alphanumeric() && ch != '.')
                            .filter_map(|word| word.strip_prefix("go1."))
                            .filter_map(|minor| minor.parse::<u32>().ok())
                            .any(|minor| minor >= 22)
                    })
                })
            });
    let mut findings = Vec::new();
    for function in file.functions() {
        if local_names(function, source).contains("append")
            || declaration_names(function)
                .into_iter()
                .any(|name| text(name, source) == "append")
        {
            continue;
        }
        let Some(block) = function
            .child_by_field_name("body")
            .and_then(statement_list)
        else {
            continue;
        };
        let statements: Vec<_> = non_comment_children(block).collect();
        for pair in statements.windows(2) {
            if let Some((binding, capture)) = stored_capture(pair[0], pair[1], source, legacy) {
                findings.push(RULE.finding(
                    location(&file.path, capture, source),
                    vec![location(&file.path, binding, source)],
                ));
            }
        }
    }
    findings
}

fn shadows_append(file: &File, include_imports: bool) -> bool {
    children(file.root()).any(|node| match node.kind() {
        "function_declaration" => node
            .child_by_field_name("name")
            .is_some_and(|name| text(name, &file.source) == "append"),
        "var_declaration" | "const_declaration" | "type_declaration" => declaration_names(node)
            .into_iter()
            .any(|name| text(name, &file.source) == "append"),
        "import_declaration" if include_imports => descendants(node).any(|part| {
            part.kind() == "import_spec"
                && part
                    .child_by_field_name("name")
                    .map(|name| text(name, &file.source) == "append")
                    .or_else(|| {
                        let path = part.child_by_field_name("path")?;
                        Some(
                            text(path, &file.source)
                                .trim_matches(['"', '\x60'])
                                .rsplit('/')
                                .next()
                                == Some("append"),
                        )
                    })
                    .unwrap_or(false)
        }),
        _ => false,
    })
}

fn stored_capture<'tree>(
    loop_node: Node<'tree>,
    exit: Node<'tree>,
    source: &str,
    legacy: bool,
) -> Option<(Node<'tree>, Node<'tree>)> {
    if loop_node.kind() != "for_statement" || exit.kind() != "return_statement" {
        return None;
    }
    let range = children(loop_node).find(|node| node.kind() == "range_clause")?;
    let mut cursor = range.walk();
    if !range
        .children(&mut cursor)
        .any(|node| node.kind() == "=" || (legacy && node.kind() == ":="))
    {
        return None;
    }
    let mut variables = non_comment_children(range.child_by_field_name("left")?);
    let key = variables.next()?;
    let binding = variables
        .next()
        .filter(|node| node.kind() == "identifier")?;
    let name = text(binding, source);
    if text(key, source) != "_" || name == "_" || variables.next().is_some() {
        return None;
    }
    let result = only_child(only_child(exit)?)?;
    let assignment = only_child(statement_list(loop_node.child_by_field_name("body")?)?)?;
    if assignment.kind() != "assignment_statement"
        || assignment.child_by_field_name("operator")?.kind() != "="
    {
        return None;
    }
    let output = only_child(assignment.child_by_field_name("left")?)?;
    if output.kind() != "identifier"
        || !same_identifier(result, output, source)
        || text(output, source) == name
    {
        return None;
    }
    let append = only_child(assignment.child_by_field_name("right")?)?;
    let append_name = append.child_by_field_name("function")?;
    if append_name.kind() != "identifier" || text(append_name, source) != "append" {
        return None;
    }
    let mut arguments = non_comment_children(append.child_by_field_name("arguments")?);
    if !same_identifier(arguments.next()?, output, source) {
        return None;
    }
    let closure = arguments
        .next()
        .filter(|node| node.kind() == "func_literal")?;
    if arguments.next().is_some() || local_names(closure, source).contains(name) {
        return None;
    }
    let statement = only_child(statement_list(closure.child_by_field_name("body")?)?)?;
    let expression = only_child(statement)?;
    let values = match statement.kind() {
        "return_statement" => expression,
        "expression_statement" if expression.kind() == "call_expression" => {
            expression.child_by_field_name("arguments")?
        }
        _ => return None,
    };
    let capture = non_comment_children(values).find(|node| {
        node.kind() == "unary_expression"
            && node
                .child_by_field_name("operator")
                .is_some_and(|op| op.kind() == "&")
            && node
                .child_by_field_name("operand")
                .is_some_and(|operand| same_identifier(operand, binding, source))
    })?;
    Some((binding, capture))
}

fn same_identifier(left: Node<'_>, right: Node<'_>, source: &str) -> bool {
    left.kind() == "identifier"
        && right.kind() == "identifier"
        && text(left, source) == text(right, source)
}

fn non_comment_children(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    children(node).filter(|child| !child.is_extra())
}

fn only_child(node: Node<'_>) -> Option<Node<'_>> {
    let mut children = non_comment_children(node);
    let only = children.next()?;
    children.next().is_none().then_some(only)
}

fn statement_list(block: Node<'_>) -> Option<Node<'_>> {
    children(block).find(|node| node.kind() == "statement_list")
}
