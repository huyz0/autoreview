use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{
    Java,
    bindings::{declared_field, visible_declaration},
    children, descendants, modifiers,
};
use crate::analyzers::framework_checks::Rule;

pub(in crate::analyzers::framework_checks) const RULE: Rule = Rule {
    id: "java-spel-injection",
    category: "security",
    subcategories: &["injection.expression"],
    title: "Spring parses a dynamic expression",
    message: "Spring parses expression text assembled at runtime. If any part comes from an external source, use a fixed expression and bind the input as data, or map allowed inputs to fixed expressions.",
    reference: "https://docs.spring.io/spring-framework/reference/core/expressions/evaluation.html",
};

const PARSER_TYPES: &[&str] = &[
    "org.springframework.expression.ExpressionParser",
    "org.springframework.expression.common.TemplateAwareExpressionParser",
    "org.springframework.expression.spel.standard.SpelExpressionParser",
];

pub(super) fn findings(java: &Java<'_>) -> Vec<AgentFinding> {
    descendants(java.root)
        .filter_map(|call| {
            if call.kind() != "method_invocation"
                || java.field(call, "name") != Some("parseExpression")
            {
                return None;
            }
            let receiver = call.child_by_field_name("object")?;
            let parser = parser_evidence(java, receiver, 12)?;
            let expression =
                children(call.child_by_field_name("arguments")?).find(|node| !node.is_extra())?;
            if constant(java, expression, 20) {
                return None;
            }
            let mut related = vec![java.location(parser)];
            related.extend(parser_import(java, parser).map(|node| java.location(node)));
            let mut finding = RULE.finding(java.location(expression), related);
            finding.confidence = 0.6;
            finding
                .meta
                .get_or_insert_with(Default::default)
                .insert("cwe".into(), serde_json::json!(["CWE-94"]));
            Some(finding)
        })
        .collect()
}

fn parser_evidence<'t>(java: &Java<'t>, node: Node<'t>, budget: u8) -> Option<Node<'t>> {
    let budget = budget.checked_sub(1)?;
    let node = unwrapped(node)?;
    if node.kind() == "object_creation_expression" {
        let ty = node.child_by_field_name("type")?;
        return parser_type(java, ty).then_some(ty);
    }
    let (binding, ty) = declaration(java, node)?;
    if java.text(ty) == "var" {
        return parser_evidence(java, binding.child_by_field_name("value")?, budget);
    }
    parser_type(java, ty).then_some(ty)
}

fn parser_type(java: &Java<'_>, ty: Node<'_>) -> bool {
    let spelling = java.text(ty);
    PARSER_TYPES
        .iter()
        .any(|qualified| java.resolves(spelling, qualified))
        && (spelling.contains('.')
            || !descendants(java.root).any(|node| {
                matches!(
                    node.kind(),
                    "class_declaration" | "interface_declaration" | "record_declaration"
                ) && java.field(node, "name") == Some(spelling)
            }))
}

fn parser_import<'t>(java: &Java<'t>, parser: Node<'t>) -> Option<Node<'t>> {
    let name = java.text(parser);
    if name.contains('.') {
        return None;
    }
    let qualified = PARSER_TYPES
        .iter()
        .find(|qualified| java.resolves(name, qualified))?;
    let (package, _) = qualified.rsplit_once('.')?;
    children(java.root)
        .filter(|node| node.kind() == "import_declaration")
        .find(|node| {
            let path = java.import_name(*node);
            path == *qualified
                || !java.imports.contains_key(name) && path.strip_suffix(".*") == Some(package)
        })
}

pub(super) fn constant(java: &Java<'_>, node: Node<'_>, budget: u8) -> bool {
    let Some((node, budget)) = unwrapped(node).zip(budget.checked_sub(1)) else {
        return false;
    };
    match node.kind() {
        "string_literal"
        | "character_literal"
        | "decimal_integer_literal"
        | "hex_integer_literal"
        | "octal_integer_literal"
        | "binary_integer_literal"
        | "decimal_floating_point_literal"
        | "hex_floating_point_literal"
        | "true"
        | "false" => true,
        "binary_expression" => ["left", "right"]
            .into_iter()
            .all(|field| constant_child(java, node, field, budget)),
        "unary_expression" => constant_child(java, node, "operand", budget),
        "ternary_expression" => ["condition", "consequence", "alternative"]
            .into_iter()
            .all(|field| constant_child(java, node, field, budget)),
        "identifier" | "field_access" => declaration(java, node).is_some_and(|(binding, _)| {
            binding
                .parent()
                .is_some_and(|decl| modifiers(decl).any(|token| token.kind() == "final"))
                && constant_child(java, binding, "value", budget)
        }),
        _ => false,
    }
}

fn constant_child(java: &Java<'_>, node: Node<'_>, field: &str, budget: u8) -> bool {
    node.child_by_field_name(field)
        .is_some_and(|child| constant(java, child, budget))
}

fn declaration<'t>(java: &Java<'t>, node: Node<'t>) -> Option<(Node<'t>, Node<'t>)> {
    match node.kind() {
        "identifier" => visible_declaration(java, node, java.text(node)),
        "field_access" if java.field(node, "object") == Some("this") => {
            declared_field(java, node, java.field(node, "field")?)
        }
        _ => None,
    }
}

fn unwrapped(mut node: Node<'_>) -> Option<Node<'_>> {
    while node.kind() == "parenthesized_expression" {
        node = children(node).find(|child| !child.is_extra())?;
    }
    Some(node)
}
