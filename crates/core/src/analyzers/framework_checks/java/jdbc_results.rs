pub(super) mod kotlin;

use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::super::{adjacent_statement, Rule};
use super::{bindings, children, descendants, jdk, Hierarchy, Java};

pub(in crate::analyzers::framework_checks) const WRONG_COLUMN: Rule = Rule {
    id: "java-jdbc-was-null-checks-later-column",
    category: "correctness",
    subcategories: &["persistence.data-integrity"],
    title: "ResultSet.wasNull checks the later column",
    message: "The null test reflects the intervening getter on the same result set. Check wasNull immediately after reading the value being returned.",
    reference: "https://docs.oracle.com/en/java/javase/21/docs/api/java.sql/java/sql/ResultSet.html#wasNull()",
};

pub(in crate::analyzers::framework_checks) const REEXECUTED: Rule = Rule {
    id: "java-jdbc-statement-reexecution-closes-result",
    category: "correctness",
    subcategories: &["persistence.data-integrity"],
    title: "Statement reexecution closes the result set before use",
    message: "Executing the same JDBC statement closes its current result set. Finish reading it before reexecuting, or use a separate statement.",
    reference: "https://docs.oracle.com/en/java/javase/21/docs/api/java.sql/java/sql/Statement.html",
};

const RESULT_SET: &str = "java.sql.ResultSet";
const STATEMENT: &str = "java.sql.Statement";
const PREPARED: &str = "java.sql.PreparedStatement";

pub(super) fn findings(java: &Java<'_>, types: &Hierarchy) -> Vec<AgentFinding> {
    if java.root.has_error() {
        return Vec::new();
    }
    descendants(java.root)
        .filter(|node| node.kind() == "return_statement")
        .filter_map(|returned| {
            let value = only_child(returned)?;
            let (rule, primary, evidence) = match value.kind() {
                "ternary_expression" => {
                    let (check, first, later) = wrong_column(java, types, returned, value)?;
                    (&WRONG_COLUMN, check, [first, later])
                }
                "method_invocation" => {
                    let (first, execute) = reused_statement(java, types, returned, value)?;
                    (&REEXECUTED, value, [first, execute])
                }
                _ => return None,
            };
            Some(
                rule.finding(
                    java.location(primary),
                    evidence
                        .into_iter()
                        .map(|node| java.location(node))
                        .collect(),
                ),
            )
        })
        .collect()
}

fn wrong_column<'t>(
    java: &Java<'t>,
    types: &Hierarchy,
    returned: Node<'t>,
    selected: Node<'t>,
) -> Option<(Node<'t>, Node<'t>, Node<'t>)> {
    let check = selected.child_by_field_name("condition")?;
    if java.field(check, "name") != Some("wasNull")
        || args(check)?.next().is_some()
        || selected.child_by_field_name("consequence")?.kind() != "null_literal"
    {
        return None;
    }
    let result = typed_receiver(java, types, check, RESULT_SET)?;
    let intervening = adjacent_statement(returned, Node::prev_named_sibling)?;
    let later = statement_call(intervening)?;
    let (binding, first) =
        local_initializer(adjacent_statement(intervening, Node::prev_named_sibling)?)?;
    if call_binding(java, selected.child_by_field_name("alternative")?)?.0 != binding
        || !primitive_getter(java.field(first, "name")?)
        || typed_receiver(java, types, first, RESULT_SET)? != result
        || typed_receiver(java, types, later, RESULT_SET)? != result
        || !column_getter(java.field(later, "name")?)
        || !distinct_columns(java, only_argument(first)?, only_argument(later)?)?
    {
        return None;
    }
    Some((check, first, later))
}

fn distinct_columns(java: &Java<'_>, left: Node<'_>, right: Node<'_>) -> Option<bool> {
    Some(match (left.kind(), right.kind()) {
        ("string_literal", "string_literal") => {
            !jdk::literal(java, left)?.eq_ignore_ascii_case(jdk::literal(java, right)?)
        }
        ("decimal_integer_literal", "decimal_integer_literal") => {
            let left = java.text(left).parse::<i32>().ok()?;
            let right = java.text(right).parse::<i32>().ok()?;
            left > 0 && right > 0 && left != right
        }
        _ => false,
    })
}

fn reused_statement<'t>(
    java: &Java<'t>,
    types: &Hierarchy,
    returned: Node<'t>,
    read: Node<'t>,
) -> Option<(Node<'t>, Node<'t>)> {
    let name = java.field(read, "name")?;
    if !(matches!(name, "next" | "getString" | "getBytes" | "getObject") || primitive_getter(name))
    {
        return None;
    }
    let result = typed_receiver(java, types, read, RESULT_SET)?;
    let intervening = adjacent_statement(returned, Node::prev_named_sibling)?;
    let execute = statement_call(intervening)?;
    let (binding, first) =
        local_initializer(adjacent_statement(intervening, Node::prev_named_sibling)?)?;
    if binding != result
        || java.field(first, "name") != Some("executeQuery")
        || !matches!(
            java.field(execute, "name")?,
            "execute" | "executeQuery" | "executeUpdate" | "executeLargeUpdate"
        )
    {
        return None;
    }
    [STATEMENT, PREPARED].into_iter().find_map(|api| {
        (stable_query_arguments(first, api)?
            && typed_receiver(java, types, first, api)?
                == typed_receiver(java, types, execute, api)?)
        .then_some((first, execute))
    })
}

fn stable_query_arguments(call: Node<'_>, api: &str) -> Option<bool> {
    let mut input = args(call)?;
    // Arguments of the first invocation can reassign its receiver before the second invocation.
    let direct = match input.next() {
        None => api == PREPARED,
        Some(value) => matches!(value.kind(), "identifier" | "string_literal"),
    };
    Some(direct && input.next().is_none())
}

fn typed_receiver<'t>(
    java: &Java<'t>,
    types: &Hierarchy,
    call: Node<'t>,
    qualified: &str,
) -> Option<Node<'t>> {
    if call.kind() != "method_invocation" {
        return None;
    }
    let (binding, ty) = call_binding(java, call.child_by_field_name("object")?)?;
    let is_field = binding
        .parent()?
        .parent()
        .is_some_and(|node| node.kind() == "field_declaration");
    (!is_field && jdk::type_name_is(java, types, ty, qualified)).then_some(binding)
}

fn call_binding<'t>(java: &Java<'t>, reference: Node<'t>) -> Option<(Node<'t>, Node<'t>)> {
    if reference.kind() != "identifier" {
        return None;
    }
    bindings::visible_value(java, reference, java.text(reference))
}

fn primitive_getter(name: &str) -> bool {
    matches!(
        name,
        "getBoolean" | "getByte" | "getShort" | "getInt" | "getLong" | "getFloat" | "getDouble"
    )
}

fn column_getter(name: &str) -> bool {
    primitive_getter(name)
        || matches!(
            name,
            "getString" | "getBytes" | "getObject" | "getBigDecimal"
        )
}

fn local_initializer(statement: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    if statement.kind() != "local_variable_declaration" {
        return None;
    }
    let mut items = children(statement).filter(|node| node.kind() == "variable_declarator");
    let binding = items.next()?;
    items
        .next()
        .is_none()
        .then_some((binding, binding.child_by_field_name("value")?))
}

fn statement_call(statement: Node<'_>) -> Option<Node<'_>> {
    let value = match statement.kind() {
        "expression_statement" => only_child(statement)?,
        "local_variable_declaration" => local_initializer(statement)?.1,
        _ => return None,
    };
    (value.kind() == "method_invocation").then_some(value)
}

fn args(node: Node<'_>) -> Option<impl Iterator<Item = Node<'_>>> {
    Some(children(node.child_by_field_name("arguments")?).filter(|part| !part.is_extra()))
}

fn only_argument(node: Node<'_>) -> Option<Node<'_>> {
    only_child(node.child_by_field_name("arguments")?)
}

fn only_child(node: Node<'_>) -> Option<Node<'_>> {
    let mut parts = children(node).filter(|part| !part.is_extra());
    let part = parts.next()?;
    parts.next().is_none().then_some(part)
}
