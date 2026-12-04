use std::collections::HashMap;

use super::{Java, Node, bindings, children, descendants};
use crate::analyzers::framework_checks::Rule;
use autoreview_schema::AgentFinding;

pub(in crate::analyzers::framework_checks) const ASSIGNED_CONDITION_RULE: Rule = Rule {
    id: "java-boolean-assignment-in-condition",
    category: "correctness",
    subcategories: &["correctness.control-flow"],
    title: "Java condition assigns a Boolean literal",
    message: "This condition sets the variable and uses the assigned literal as its result. Use a comparison if you meant to test the prior value, or move the intentional assignment outside the condition.",
    reference: "https://docs.oracle.com/javase/specs/jls/se25/html/jls-15.html#jls-15.26",
};

pub(in crate::analyzers::framework_checks) const CONSTANT_CONDITION_RULE: Rule = Rule {
    id: "java-if-condition-always-same",
    category: "correctness",
    subcategories: &["correctness.control-flow"],
    title: "Java if condition has a fixed result",
    message: "When this condition finishes evaluating, it always takes the same branch. Check the operands and preserve any side effects when correcting the condition.",
    reference: "https://docs.oracle.com/javase/specs/jls/se25/html/jls-14.html#jls-14.9",
};

pub(in crate::analyzers::framework_checks) const SELF_COMPARISON_RULE: Rule = Rule {
    id: "java-self-comparison",
    category: "correctness",
    subcategories: &["correctness.control-flow"],
    title: "Java compares a stable value with itself",
    message: "Check that the comparison uses the intended values.",
    reference: "https://docs.oracle.com/javase/specs/jls/se25/html/jls-15.html#jls-15.21",
};

// Presence proves that this is a primitive local. The value is unknown
// after any write whose effect cannot be established in the current block.
type Locals<'source> = HashMap<&'source str, Option<bool>>;

pub(super) fn findings(java: &Java<'_>) -> Vec<AgentFinding> {
    let mut findings = Vec::new();
    let unknown = Locals::new();
    for node in descendants(java.root) {
        if node.kind() == "block" {
            let mut locals = Locals::new();
            for statement in children(node) {
                inspect(java, statement, &locals, &mut findings);
                advance(java, statement, &mut locals);
            }
        } else if is_condition_statement(node)
            && !node.parent().is_some_and(|parent| parent.kind() == "block")
        {
            inspect(java, node, &unknown, &mut findings);
        } else if node.kind() == "binary_expression" {
            findings.extend(self_comparison(java, node));
        }
    }
    findings
}

fn self_comparison<'tree>(java: &Java<'tree>, node: Node<'tree>) -> Option<AgentFinding> {
    let result = match node.child_by_field_name("operator")?.kind() {
        "==" => true,
        "!=" => false,
        _ => return None,
    };
    let left = unwrapped(node.child_by_field_name("left")?);
    let right = unwrapped(node.child_by_field_name("right")?);
    if left.kind() != "identifier"
        || right.kind() != "identifier"
        || java.text(left) != java.text(right)
        || super::containing(node, "assert_statement").is_some()
    {
        return None;
    }
    let name = java.text(left);
    let (binding, ty) = bindings::visible_value(java, left, name)?;
    if bindings::visible_value(java, right, name) != Some((binding, ty))
        || !matches!(
            binding.parent()?.kind(),
            "local_variable_declaration" | "formal_parameter" | "enhanced_for_statement"
        )
        || !matches!(
            ty.kind(),
            "boolean_type"
                | "integral_type"
                | "type_identifier"
                | "scoped_type_identifier"
                | "generic_type"
                | "array_type"
        )
        || java.text(ty) == "var"
    {
        return None;
    }
    let mut finding =
        SELF_COMPARISON_RULE.finding(java.location(node), vec![java.location(binding)]);
    finding.message = format!(
        "Both operands resolve to the same stable local value, so this comparison is always {result}. {}",
        SELF_COMPARISON_RULE.message,
    );
    Some(finding)
}

fn is_condition_statement(node: Node<'_>) -> bool {
    matches!(
        node.kind(),
        "if_statement" | "while_statement" | "do_statement" | "for_statement"
    )
}

fn inspect(
    java: &Java<'_>,
    statement: Node<'_>,
    locals: &Locals<'_>,
    findings: &mut Vec<AgentFinding>,
) {
    if !is_condition_statement(statement) {
        return;
    }
    let Some(condition) = statement.child_by_field_name("condition").map(unwrapped) else {
        return;
    };
    let assignment = plain_assignment(condition);
    if assignment.is_some_and(|(_, value)| literal(value).is_some()) {
        findings.push(ASSIGNED_CONDITION_RULE.finding(java.location(condition), Vec::new()));
        return;
    }
    if statement.kind() != "if_statement" {
        return;
    }
    let unknown = Locals::new();
    let known = if has_assignment(condition) {
        &unknown
    } else {
        locals
    };
    if let Some(value) = boolean_value(java, condition, known, 128) {
        let mut finding = CONSTANT_CONDITION_RULE.finding(java.location(condition), Vec::new());
        finding.message = format!(
            "This condition is always {value} when evaluation completes. Check the operands and preserve any side effects when correcting the condition."
        );
        findings.push(finding);
    }
}

fn advance<'source>(java: &Java<'source>, statement: Node<'_>, locals: &mut Locals<'source>) {
    let assigned = match statement.kind() {
        "expression_statement" => children(statement).find(|child| !child.is_extra()),
        "if_statement" => statement.child_by_field_name("condition"),
        _ => None,
    }
    .map(unwrapped);
    let mut proven = assigned.and_then(|assignment| {
        let (target, value) = plain_assignment(assignment)?;
        if target.kind() != "identifier" || has_assignment(value) {
            return None;
        }
        let name = java.text(target);
        let _ = locals.get(name)?;
        let result = if statement.kind() == "if_statement" {
            literal(value)
        } else {
            boolean_value(java, value, locals, 128)
        };
        Some((assignment, name, result))
    });
    if !locals.is_empty() {
        for node in descendants(statement).filter(|node| node.kind() == "assignment_expression") {
            if proven.is_some_and(|(assignment, _, _)| assignment == node) {
                continue;
            }
            if let Some(target) = node
                .child_by_field_name("left")
                .filter(|node| node.kind() == "identifier")
            {
                let name = java.text(target);
                if let Some(value) = locals.get_mut(name) {
                    *value = None;
                }
                if proven.is_some_and(|(_, target, _)| target == name) {
                    proven = None;
                }
            }
        }
    }
    if let Some((_, name, result)) = proven {
        locals.insert(name, result);
    }
    if statement.kind() == "local_variable_declaration"
        && statement
            .child_by_field_name("type")
            .is_some_and(|node| node.kind() == "boolean_type")
    {
        for declaration in children(statement).filter(|child| child.kind() == "variable_declarator")
        {
            if declaration.child_by_field_name("dimensions").is_some() {
                continue;
            }
            let Some(name) = declaration.child_by_field_name("name") else {
                continue;
            };
            let value = declaration
                .child_by_field_name("value")
                .filter(|value| !has_assignment(*value))
                .and_then(|value| boolean_value(java, value, locals, 128));
            locals.insert(java.text(name), value);
        }
    }
}

fn boolean_value(
    java: &Java<'_>,
    node: Node<'_>,
    locals: &Locals<'_>,
    depth: usize,
) -> Option<bool> {
    let next = depth.checked_sub(1)?;
    let node = unwrapped(node);
    match node.kind() {
        "true" | "false" => literal(node),
        "identifier" => locals.get(java.text(node)).copied().flatten(),
        "unary_expression" if node.child_by_field_name("operator")?.kind() == "!" => {
            boolean_value(java, node.child_by_field_name("operand")?, locals, next)
                .map(|value| !value)
        }
        "binary_expression" => {
            let operator = node.child_by_field_name("operator")?.kind();
            if !matches!(operator, "&&" | "&" | "||" | "|" | "^") {
                return None;
            }
            let left = boolean_value(java, node.child_by_field_name("left")?, locals, next);
            let right = boolean_value(java, node.child_by_field_name("right")?, locals, next);
            match operator {
                "&&" | "&" if left == Some(false) || right == Some(false) => Some(false),
                "||" | "|" if left == Some(true) || right == Some(true) => Some(true),
                "&&" | "&" => Some(left? && right?),
                "||" | "|" => Some(left? || right?),
                "^" => Some(left? ^ right?),
                _ => None,
            }
        }
        "ternary_expression" => {
            let condition =
                boolean_value(java, node.child_by_field_name("condition")?, locals, next);
            let yes = node.child_by_field_name("consequence")?;
            let no = node.child_by_field_name("alternative")?;
            match condition {
                Some(true) => boolean_value(java, yes, locals, next),
                Some(false) => boolean_value(java, no, locals, next),
                None => {
                    let yes = boolean_value(java, yes, locals, next)?;
                    (Some(yes) == boolean_value(java, no, locals, next)).then_some(yes)
                }
            }
        }
        _ => None,
    }
}

fn has_assignment(node: Node<'_>) -> bool {
    descendants(node).any(|node| node.kind() == "assignment_expression")
}

fn plain_assignment(node: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    if node.kind() != "assignment_expression" || node.child_by_field_name("operator")?.kind() != "="
    {
        return None;
    }
    Some((
        node.child_by_field_name("left")?,
        node.child_by_field_name("right")?,
    ))
}

fn literal(node: Node<'_>) -> Option<bool> {
    match unwrapped(node).kind() {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

fn unwrapped(mut node: Node<'_>) -> Node<'_> {
    while node.kind() == "parenthesized_expression" {
        let Some(child) = children(node).find(|child| !child.is_extra()) else {
            break;
        };
        node = child;
    }
    node
}
