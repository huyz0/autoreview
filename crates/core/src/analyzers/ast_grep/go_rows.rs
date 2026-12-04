use std::{collections::HashMap, path::Path};

use autoreview_langsupport::{parser_for, Language};
use autoreview_schema::AgentFinding;
use tree_sitter::{Node, Point};

use crate::analyzers::framework_checks::{children, descendants, text};

const RULE: &str = "go-sql-rows-not-closed";

pub(super) fn filter(root: &Path, findings: &mut Vec<AgentFinding>) {
    let mut files = HashMap::new();
    findings.retain(|finding| {
        if finding.source.rule_id.as_deref() != Some(RULE)
            || finding
                .meta
                .as_ref()
                .is_some_and(|meta| meta.contains_key("rulePackId"))
        {
            return true;
        }
        let range = &finding.location.range;
        let Some(column) = range.start_col else {
            return true;
        };
        let source = files
            .entry(finding.location.path.clone())
            .or_insert_with(|| parse(&root.join(&finding.location.path)));
        let start = Point::new(
            range.start_line.saturating_sub(1) as usize,
            column.saturating_sub(1) as usize,
        );
        !source
            .as_ref()
            .is_some_and(|(source, tree)| checked_closure(tree.root_node(), source, start))
    });
}

fn parse(path: &Path) -> Option<(String, tree_sitter::Tree)> {
    let source = std::fs::read_to_string(path).ok()?;
    let syntax = parser_for(Language::Go)?.parse(&source, None)?;
    (!syntax.root_node().has_error()).then_some((source, syntax))
}

fn checked_closure(root: Node<'_>, source: &str, start: Point) -> bool {
    let Some(node) = root.descendant_for_point_range(start, start) else {
        return false;
    };
    let Some(statement) = std::iter::successors(Some(node), Node::parent)
        .find(|node| node.kind() == "short_var_declaration" && node.start_position() == start)
    else {
        return false;
    };
    checked_defer(statement, source).is_some()
}

fn checked_defer(statement: Node<'_>, source: &str) -> Option<()> {
    let lhs = statement.child_by_field_name("left")?;
    let names: Vec<_> = children(lhs).filter(|node| !node.is_extra()).collect();
    let [binding, error] = names.as_slice() else {
        return None;
    };
    let rows = text(*binding, source);
    let error = text(*error, source);
    if rows == "_" || error == "_" {
        return None;
    }
    let list = statement
        .parent()
        .filter(|node| node.kind() == "statement_list")?;
    let mut after = children(list)
        .filter(|node| !node.is_extra() && node.start_byte() > statement.start_byte());
    let guard = after.next()?;
    let defer = after.next()?;
    if !error_return(guard, source, error) || !closes_in_defer(defer, source, rows) {
        return None;
    }
    // A deferred closure reads the variable when the function exits.
    // Reject any use that could replace the captured binding or take its address.
    let function = std::iter::successors(statement.parent(), Node::parent).find(|node| {
        matches!(
            node.kind(),
            "function_declaration" | "method_declaration" | "func_literal"
        )
    })?;
    let stable = descendants(function)
        .filter(|node| {
            *node != *binding && node.kind() == "identifier" && text(*node, source) == rows
        })
        .all(|node| {
            node.parent().is_some_and(|parent| {
                node.start_byte() >= statement.end_byte()
                    && parent.kind() == "selector_expression"
                    && parent.child_by_field_name("operand") == Some(node)
            })
        });
    stable.then_some(())
}

fn error_return(node: Node<'_>, source: &str, error: &str) -> bool {
    if node.kind() != "if_statement"
        || node.child_by_field_name("initializer").is_some()
        || node.child_by_field_name("alternative").is_some()
    {
        return false;
    }
    let Some(test) = node
        .child_by_field_name("condition")
        .filter(|test| test.kind() == "binary_expression")
    else {
        return false;
    };
    let field = |name| {
        test.child_by_field_name(name)
            .map(|item| text(item, source))
    };
    field("left") == Some(error)
        && field("operator") == Some("!=")
        && field("right") == Some("nil")
        && node
            .child_by_field_name("consequence")
            .and_then(sole_statement)
            .is_some_and(|stmt| stmt.kind() == "return_statement")
}

fn closes_in_defer(defer: Node<'_>, source: &str, rows: &str) -> bool {
    if defer.kind() != "defer_statement" {
        return false;
    }
    let Some(call) = children(defer).find(|node| node.kind() == "call_expression") else {
        return false;
    };
    let Some(closure) = call
        .child_by_field_name("function")
        .filter(|node| node.kind() == "func_literal")
    else {
        return false;
    };
    if !empty_field(call, "arguments") || !empty_field(closure, "parameters") {
        return false;
    }
    let Some(statement) = closure.child_by_field_name("body").and_then(sole_statement) else {
        return false;
    };
    close_expression(statement).is_some_and(|query| {
        query.kind() == "call_expression"
            && empty_field(query, "arguments")
            && query
                .child_by_field_name("function")
                .is_some_and(|selector| {
                    selector.kind() == "selector_expression"
                        && selector
                            .child_by_field_name("operand")
                            .is_some_and(|operand| {
                                operand.kind() == "identifier" && text(operand, source) == rows
                            })
                        && selector
                            .child_by_field_name("field")
                            .is_some_and(|field| text(field, source) == "Close")
                })
    })
}

fn close_expression(statement: Node<'_>) -> Option<Node<'_>> {
    match statement.kind() {
        "expression_statement" => children(statement).find(|node| !node.is_extra()),
        "if_statement" => {
            let declaration = statement.child_by_field_name("initializer")?;
            let values = declaration.child_by_field_name("right")?;
            let mut values = children(values).filter(|node| !node.is_extra());
            let value = values.next()?;
            values.next().is_none().then_some(value)
        }
        _ => None,
    }
}

fn empty_field(node: Node<'_>, name: &str) -> bool {
    node.child_by_field_name(name)
        .is_some_and(|part| children(part).all(|node| node.is_extra()))
}

fn sole_statement(block: Node<'_>) -> Option<Node<'_>> {
    let list = children(block).find(|node| node.kind() == "statement_list")?;
    let mut statements = children(list).filter(|node| !node.is_extra());
    let first = statements.next()?;
    statements.next().is_none().then_some(first)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deferred_closure_must_close_the_stable_query_binding() {
        let test = |cleanup: &str, after: &str| {
            let source = format!("package p\nfunc use(db *sql.DB) (err error) {{\nrows, err := db.Query(\"SELECT id FROM task\")\nif err != nil {{ return err }}\n{cleanup}\n{after}\nreturn rows.Err()\n}}");
            let tree = parser_for(Language::Go)
                .unwrap()
                .parse(&source, None)
                .unwrap();
            assert!(!tree.root_node().has_error());
            checked_closure(tree.root_node(), &source, Point::new(2, 0))
        };
        let close = "defer func() { if closeErr := rows.Close(); err == nil { err = closeErr } }()";
        assert!(test(close, ""));
        assert!(test("defer func() { rows.Close() }()", ""));
        assert!(!test(close, "rows = other"));
        assert!(!test(close, "replace(&rows)"));
        assert!(!test("defer func() { if flag { rows.Close() } }()", ""));
        assert!(!test("defer func() { other.Close() }()", ""));
        assert!(!test(
            "if flag { return nil }; defer func() { rows.Close() }()",
            ""
        ));
    }
}
