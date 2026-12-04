use tree_sitter::Node;

use super::super::arguments::{argument_at, plain_string, Argument};
use super::{
    children, imported_call, is_query, member, stable_call, table_origin, text, unparenthesized,
    PythonBindings, QueryOwner, Rule,
};

pub(in crate::analyzers::framework_checks::python) const PYTHON_OPERATOR_IN_FILTER: Rule = Rule {
    id: "python-sqlalchemy-python-operator-in-filter",
    category: "correctness",
    subcategories: &["correctness.database"],
    title: "SQLAlchemy filter uses a Python operator on SQL expressions",
    message: "Use SQLAlchemy comparison methods such as in_ or is_, or combine SQL expressions with and_, or_, or not_.",
    reference: "https://docs.sqlalchemy.org/en/20/core/operators.html",
};

pub(super) fn python_filter_operator<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
) -> Option<Node<'tree>> {
    let (receiver, method) = member(file, call)?;
    if method != "filter" || !is_query(file, receiver, QueryOwner::SessionOrFactory) {
        return None;
    }
    children(call.child_by_field_name("arguments")?)
        .filter(|argument| !argument.is_extra())
        .find_map(|argument| match criterion(file, argument, 8) {
            Criterion::PythonOperator(node) => Some(node),
            _ => None,
        })
}

enum Criterion<'tree> {
    Sql,
    PythonOperator(Node<'tree>),
    Unknown,
}

fn criterion<'tree>(
    file: &PythonBindings<'_, 'tree>,
    expression: Node<'tree>,
    budget: usize,
) -> Criterion<'tree> {
    let expression = unparenthesized(expression);
    if budget == 0 || expression.has_error() {
        return Criterion::Unknown;
    }
    match expression.kind() {
        "comparison_operator" => comparison(file, expression),
        "boolean_operator" => {
            let (Some(left), Some(right)) = (
                expression.child_by_field_name("left"),
                expression.child_by_field_name("right"),
            ) else {
                return Criterion::Unknown;
            };
            match (
                criterion(file, left, budget - 1),
                criterion(file, right, budget - 1),
            ) {
                (Criterion::PythonOperator(node), _) | (_, Criterion::PythonOperator(node)) => {
                    Criterion::PythonOperator(node)
                }
                (Criterion::Sql, Criterion::Sql) => Criterion::PythonOperator(expression),
                _ => Criterion::Unknown,
            }
        }
        "not_operator" => match expression.child_by_field_name("argument") {
            Some(argument) => match criterion(file, argument, budget - 1) {
                Criterion::Sql => Criterion::PythonOperator(expression),
                other => other,
            },
            None => Criterion::Unknown,
        },
        "call"
            if member(file, expression).is_some_and(|(receiver, method)| {
                matches!(
                    method,
                    "is_"
                        | "is_not"
                        | "isnot"
                        | "in_"
                        | "not_in"
                        | "notin_"
                        | "between"
                        | "like"
                        | "ilike"
                ) && is_column(file, receiver)
            }) =>
        {
            Criterion::Sql
        }
        _ if is_column(file, expression) => Criterion::Sql,
        _ => Criterion::Unknown,
    }
}

fn comparison<'tree>(
    file: &PythonBindings<'_, 'tree>,
    expression: Node<'tree>,
) -> Criterion<'tree> {
    let mut cursor = expression.walk();
    let mut operators = expression.children_by_field_name("operators", &mut cursor);
    let Some(operator) = operators.next() else {
        return Criterion::Unknown;
    };
    if operators.next().is_some() {
        return Criterion::Unknown;
    }
    let mut operands = children(expression)
        .filter(|part| !part.is_extra())
        .map(unparenthesized);
    let (Some(left), Some(right)) = (operands.next(), operands.next()) else {
        return Criterion::Unknown;
    };

    match operator.kind() {
        "is" | "is not"
            if (identity_literal(right) && is_column(file, left))
                || (identity_literal(left) && is_column(file, right)) =>
        {
            Criterion::PythonOperator(expression)
        }
        "in" | "not in"
            if matches!(right.kind(), "list" | "tuple" | "set") && is_column(file, left) =>
        {
            Criterion::PythonOperator(expression)
        }
        "==" | "!=" | "<" | "<=" | ">" | ">="
            if is_column(file, left) || is_column(file, right) =>
        {
            Criterion::Sql
        }
        _ => Criterion::Unknown,
    }
}

fn identity_literal(expression: Node<'_>) -> bool {
    matches!(
        expression.kind(),
        "none" | "true" | "false" | "integer" | "float"
    )
}

fn is_column<'tree>(file: &PythonBindings<'_, 'tree>, expression: Node<'tree>) -> bool {
    let expression = unparenthesized(expression);
    let referent = file
        .bindings
        .module_value_with_member_writes(expression, |_| false)
        .map_or(expression, |(value, _)| unparenthesized(value));
    if referent.kind() == "attribute" && declared_table_column(file, referent) {
        return true;
    }
    stable_call(file, expression).is_some_and(|call| {
        imported_call(
            file,
            call,
            &[
                "sqlalchemy.column",
                "sqlalchemy.sql.column",
                "sqlalchemy.sql.expression.column",
            ],
        )
    })
}

fn declared_table_column<'tree>(file: &PythonBindings<'_, 'tree>, node: Node<'tree>) -> bool {
    let Some(access) = node.child_by_field_name("attribute") else {
        return false;
    };
    let name = text(access, file.source);
    if name.starts_with('_')
        || matches!(
            name,
            "add"
                | "as_immutable"
                | "as_readonly"
                | "clear"
                | "compare"
                | "contains_column"
                | "corresponding_column"
                | "extend"
                | "get"
                | "items"
                | "keys"
                | "remove"
                | "replace"
                | "update"
                | "values"
        )
    {
        return false;
    }
    let Some(collection) = node.child_by_field_name("object").map(unparenthesized) else {
        return false;
    };
    if !collection
        .child_by_field_name("attribute")
        .is_some_and(|part| text(part, file.source) == "c")
    {
        return false;
    }
    let Some(args) = collection
        .child_by_field_name("object")
        .and_then(|table| table_origin(file, table))
        .and_then(|constructor| constructor.child_by_field_name("arguments"))
    else {
        return false;
    };
    children(args).any(|declaration| {
        let Some(column) = stable_call(file, declaration) else {
            return false;
        };
        if !imported_call(
            file,
            column,
            &[
                "sqlalchemy.Column",
                "sqlalchemy.schema.Column",
                "sqlalchemy.sql.schema.Column",
            ],
        ) {
            return false;
        }
        // Column accepts variadic positional constraints, but key is keyword-only.
        let key = match argument_at(column, usize::MAX, "key", file.source) {
            Some(Argument::Value(key)) => Some(key),
            Some(Argument::Omitted) => match argument_at(column, 0, "name", file.source) {
                Some(Argument::Value(name)) => Some(name),
                _ => None,
            },
            None => None,
        };
        key.and_then(|key| plain_string(key, file.source)) == Some(name)
    })
}
