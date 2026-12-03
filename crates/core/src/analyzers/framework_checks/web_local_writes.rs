use autoreview_schema::{AgentFinding, Severity};
use tree_sitter::Node;

use super::web::node_calls::NodeCalls;
use super::{children, descendants, location, text, web, Rule};

pub(super) const RULE: Rule = Rule {
    id: "javascript-overwritten-local-assignment",
    category: "maintainability",
    subcategories: &["maintainability.locals"],
    title: "JavaScript overwrites this local value before any read",
    message:
        "Remove the unused value assignment. Preserve the local declaration if later code needs it.",
    reference: "https://eslint.org/docs/latest/rules/no-useless-assignment",
};

pub(super) fn inspect(path: &str, source: &str, root: Node<'_>) -> Vec<AgentFinding> {
    if !source.contains('=') {
        return Vec::new();
    }
    let mut calls = None;
    let mut findings = Vec::new();
    let function_bodies = descendants(root)
        .filter(|node| {
            web::is_function(*node)
                || matches!(
                    node.kind(),
                    "generator_function" | "generator_function_declaration"
                )
        })
        .filter_map(|function| {
            function
                .child_by_field_name("body")
                .filter(|node| node.kind() == "statement_block")
        });
    for body in function_bodies.chain(private_module_body(root)) {
        let statements: Vec<_> = children(body).filter(|node| !node.is_extra()).collect();
        for pair in statements.windows(2) {
            let first = pair[0];
            let second = pair[1];
            let Some((earlier, later)) = literal_write(first, source)
                .zip(assigned_literal(second))
                .filter(|(earlier, later)| text(*earlier, source) == text(*later, source))
            else {
                continue;
            };
            let calls = calls.get_or_insert_with(|| NodeCalls::new(root, source));
            let Some(binding) = calls.unique_binding(later) else {
                continue;
            };
            if (earlier != binding && calls.unique_binding(earlier) != Some(binding))
                || !mutable_local(binding, body, first, source)
            {
                continue;
            }
            let mut finding = RULE.finding(
                location(path, first, source),
                vec![location(path, second, source)],
            );
            finding.severity = Severity::Low;
            findings.push(finding);
        }
    }
    findings
}

fn private_module_body(root: Node<'_>) -> Option<Node<'_>> {
    let mut module = false;
    for statement in children(root) {
        match statement.kind() {
            "import_statement" => module = true,
            "export_statement" => {
                let mut parts = children(statement).filter(|part| !part.is_extra());
                let clause = parts.next().filter(|part| part.kind() == "export_clause")?;
                if parts.next().is_some() || children(clause).any(|part| !part.is_extra()) {
                    return None;
                }
                module = true;
            }
            _ => {}
        }
    }
    module.then_some(root)
}

fn literal_write<'tree>(statement: Node<'tree>, source: &str) -> Option<Node<'tree>> {
    if is_mutable_declaration(statement, source) {
        let mut parts = children(statement).filter(|node| !node.is_extra());
        let item = parts
            .next()
            .filter(|part| part.kind() == "variable_declarator")?;
        if parts.next().is_some() {
            return None;
        }
        let name = item
            .child_by_field_name("name")
            .filter(|name| name.kind() == "identifier")?;
        return simple_literal(item.child_by_field_name("value")?).then_some(name);
    }
    assigned_literal(statement)
}

fn assigned_literal(statement: Node<'_>) -> Option<Node<'_>> {
    if statement.kind() != "expression_statement" {
        return None;
    }
    let write = children(statement).find(|node| !node.is_extra())?;
    if write.kind() != "assignment_expression" || write.has_error() {
        return None;
    }
    let target = write
        .child_by_field_name("left")
        .filter(|left| left.kind() == "identifier")?;
    simple_literal(write.child_by_field_name("right")?).then_some(target)
}

fn mutable_local(binding: Node<'_>, body: Node<'_>, write: Node<'_>, source: &str) -> bool {
    binding.start_byte() <= write.end_byte()
        && binding.parent().is_some_and(|declarator| {
            declarator.kind() == "variable_declarator"
                && declarator.child_by_field_name("name") == Some(binding)
                && declarator.parent().is_some_and(|declaration| {
                    declaration.parent() == Some(body)
                        && is_mutable_declaration(declaration, source)
                })
        })
}

fn is_mutable_declaration(node: Node<'_>, source: &str) -> bool {
    node.kind() == "variable_declaration"
        || (node.kind() == "lexical_declaration"
            && node
                .child_by_field_name("kind")
                .is_some_and(|kind| text(kind, source) == "let"))
}

fn simple_literal(node: Node<'_>) -> bool {
    !node.has_error() && matches!(node.kind(), "number" | "string" | "true" | "false" | "null")
}
