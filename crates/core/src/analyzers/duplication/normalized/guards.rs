use autoreview_langsupport::Language;
use tree_sitter::Node;

use super::{direct_statements, MIN_STATEMENTS};

pub(super) fn single<'t>(language: Language, statements: &[Node<'t>]) -> Option<Node<'t>> {
    if statements.len() <= MIN_STATEMENTS
        || !matches!(
            language,
            Language::Go | Language::Java | Language::TypeScript | Language::Tsx
        )
    {
        return None;
    }
    let mut guards = statements
        .iter()
        .copied()
        .filter(|node| is_early_return(*node));
    let guard = guards.next()?;
    guards.next().is_none().then_some(guard)
}

fn is_early_return(node: Node<'_>) -> bool {
    if node.kind() != "if_statement"
        || node.child_by_field_name("alternative").is_some()
        || node.child_by_field_name("initializer").is_some()
    {
        return false;
    }
    let Some(condition) = node.child_by_field_name("condition") else {
        return false;
    };
    let condition = if condition.kind() == "parenthesized_expression" {
        condition.named_child(0).unwrap_or(condition)
    } else {
        condition
    };
    if condition.kind() != "identifier" {
        return false;
    }
    let Some(body) = node.child_by_field_name("consequence") else {
        return false;
    };
    match body.kind() {
        "return_statement" => bare_return(body),
        "block" | "statement_block" => match direct_statements(body).as_slice() {
            [statement] => bare_return(*statement),
            _ => false,
        },
        _ => false,
    }
}

fn bare_return(node: Node<'_>) -> bool {
    node.kind() == "return_statement" && node.named_child_count() == 0
}
