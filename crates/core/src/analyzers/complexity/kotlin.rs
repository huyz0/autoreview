use autoreview_langsupport::{parser_for, Language};
use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{append_function_findings, ComplexityThresholds, FunctionMetrics, MakeFinding};

pub(super) fn findings(
    path: &str,
    content: &str,
    limits: &ComplexityThresholds,
    make_finding: &MakeFinding<'_>,
) -> Vec<AgentFinding> {
    let Some(tree) =
        parser_for(Language::Kotlin).and_then(|mut parser| parser.parse(content, None))
    else {
        return Vec::new();
    };
    let mut findings = Vec::new();
    let mut nodes = vec![tree.root_node()];
    while let Some(node) = nodes.pop() {
        let offset = nodes.len();
        let mut cursor = node.walk();
        nodes.extend(node.named_children(&mut cursor));
        nodes[offset..].reverse();
        if node.has_error() {
            continue;
        }
        match node.kind() {
            "function_declaration" => {
                if let Some(body) = child(node, "function_body") {
                    append_function_findings(
                        &mut findings,
                        path,
                        measure_function(node, body),
                        limits,
                        make_finding,
                    );
                }
            }
            "when_expression" => {
                let arms = when_arms(node);
                if arms > limits.large_switch {
                    findings.push(make_finding(
                        "large-switch",
                        path,
                        start(node),
                        end(node),
                        format!("Large when expression ({arms} non-else arms)"),
                        format!(
                            "This when expression has {arms} non-else arms, above the configured limit of {}.",
                            limits.large_switch
                        ),
                    ));
                }
            }
            "class_declaration" => {
                if let Some(body) = child(node, "class_body") {
                    let is_interface = node
                        .children(&mut cursor)
                        .any(|child| child.kind() == "interface");
                    let methods = body
                        .named_children(&mut body.walk())
                        .filter(|member| member.kind() == "function_declaration")
                        .count();
                    let (rule, limit, title) = if is_interface {
                        (
                            "complex-interface",
                            limits.complex_interface,
                            "Complex interface",
                        )
                    } else {
                        ("god-class", limits.god_class, "Large class")
                    };
                    if methods > limit {
                        findings.push(make_finding(
                            rule,
                            path,
                            start(node),
                            end(node),
                            format!("{title} ({methods} methods)"),
                            format!("This declaration has {methods} direct methods, above the configured limit of {limit}."),
                        ));
                    }
                }
            }
            _ => {}
        }
    }
    findings
}

fn child<'tree>(node: Node<'tree>, kind: &str) -> Option<Node<'tree>> {
    let mut cursor = node.walk();
    let found = node
        .named_children(&mut cursor)
        .find(|node| node.kind() == kind);
    found
}

fn start(node: Node<'_>) -> u32 {
    node.start_position().row as u32 + 1
}

fn end(node: Node<'_>) -> u32 {
    node.end_position().row as u32 + 1
}

fn when_arms(node: Node<'_>) -> usize {
    node.named_children(&mut node.walk())
        .filter(|entry| {
            entry.kind() == "when_entry"
                && !entry.child(0).is_some_and(|first| first.kind() == "else")
        })
        .count()
}

fn measure_function(node: Node<'_>, body: Node<'_>) -> FunctionMetrics {
    let param_count = child(node, "function_value_parameters").map_or(0, |params| {
        params
            .named_children(&mut params.walk())
            .filter(|param| param.kind() == "parameter")
            .count()
    });
    let mut metrics = FunctionMetrics {
        start_line: start(node),
        end_line: end(node),
        line_count: (end(body) - start(body) + 1) as usize,
        param_count,
        max_nesting: 0,
        branch_count: 0,
        return_count: 0,
        cognitive_score: 0,
    };
    let mut nodes = vec![(body, 0)];
    while let Some((part, depth)) = nodes.pop() {
        let kind = part.kind();
        if matches!(
            kind,
            "function_declaration"
                | "lambda_literal"
                | "anonymous_function"
                | "class_declaration"
                | "object_literal"
        ) {
            continue;
        }
        let control = matches!(
            kind,
            "if_expression"
                | "when_expression"
                | "for_statement"
                | "while_statement"
                | "do_while_statement"
                | "catch_block"
        );
        if control {
            metrics.branch_count += if kind == "when_expression" {
                when_arms(part)
            } else {
                1
            };
            metrics.cognitive_score += depth + 1;
            metrics.max_nesting = metrics.max_nesting.max(depth + 1);
        } else if kind == "return_expression" {
            metrics.return_count += 1;
        } else if kind == "binary_expression"
            && part
                .children(&mut part.walk())
                .any(|token| matches!(token.kind(), "&&" | "||" | "?:"))
        {
            metrics.branch_count += 1;
        }
        let alternative = (kind == "if_expression")
            .then(|| part.child_by_field_name("alternative"))
            .flatten();
        for child in part.named_children(&mut part.walk()) {
            let else_if = alternative == Some(child) && child.kind() == "if_expression";
            nodes.push((child, depth + usize::from(control && !else_if)));
        }
    }
    metrics
}
