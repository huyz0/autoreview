use tree_sitter::Node;

use super::super::arguments::{argument_at, literal_has_content, plain_string, Argument};
use super::super::django_fields::stable_members;
use super::{
    children, imported_call, is_query, member, select_origin, stable_call, table_origin, text,
    unparenthesized, PythonBindings, QueryOwner, Rule,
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
) -> Option<(Node<'tree>, Option<Node<'tree>>)> {
    let (receiver, method) = member(file, call)?;
    if !matches!(method, "where" | "filter") {
        return None;
    }
    let origin = select_origin(file, receiver);
    if origin.is_none()
        && !(method == "filter" && is_query(file, receiver, QueryOwner::SessionOrFactory))
    {
        return None;
    }
    children(call.child_by_field_name("arguments")?)
        .filter(|argument| !argument.is_extra())
        .find_map(|argument| match criterion(file, argument, 8) {
            Criterion::PythonOperator(node) => Some((node, origin)),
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
    if referent.kind() == "attribute"
        && (declared_table_column(file, referent) || mapped_column(file, referent))
    {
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

fn mapped_column<'tree>(file: &PythonBindings<'_, 'tree>, expression: Node<'tree>) -> bool {
    let Some(receiver) = expression
        .child_by_field_name("object")
        .map(unparenthesized)
    else {
        return false;
    };
    let Some(model) = file.bindings.class_definition(receiver) else {
        return false;
    };
    let Some(members) = stable_members(file, model) else {
        return false;
    };
    if [
        "__abstract__",
        "__getattr__",
        "__getattribute__",
        "__init_subclass__",
        "__mapper_args__",
        "__table__",
    ]
    .iter()
    .any(|name| members.contains_key(name))
        || !members
            .get("__tablename__")
            .and_then(|member| member.value)
            .and_then(|value| plain_string(value, file.source))
            .is_some_and(|name| !name.is_empty())
        || !inherits_declarative_base(file, model)
    {
        return false;
    }
    expression
        .child_by_field_name("attribute")
        .and_then(|attribute| members.get(text(attribute, file.source)))
        .and_then(|member| member.value)
        .map(unparenthesized)
        .is_some_and(|call| {
            matches!(call.kind(), "call")
                && imported_call(
                    file,
                    call,
                    &[
                        "sqlalchemy.orm.mapped_column",
                        "sqlalchemy.orm._orm_constructors.mapped_column",
                        "sqlalchemy.Column",
                        "sqlalchemy.schema.Column",
                        "sqlalchemy.sql.schema.Column",
                    ],
                )
        })
}

fn inherits_declarative_base<'tree>(file: &PythonBindings<'_, 'tree>, model: Node<'tree>) -> bool {
    let sole_base = |class: Node<'tree>| {
        let mut bases =
            children(class.child_by_field_name("superclasses")?).filter(|node| !node.is_extra());
        let base = bases.next()?;
        bases.next().is_none().then_some(base)
    };
    let Some(base) = sole_base(model) else {
        return false;
    };
    let declarative = |name| {
        file.bindings.resolve_aliases(name).is_some_and(|target| {
            target.import.is_some()
                && matches!(
                    target.name.as_str(),
                    "sqlalchemy.orm.DeclarativeBase" | "sqlalchemy.orm.decl_api.DeclarativeBase"
                )
                && !super::calls::local_module(file.project, file.path, &target.name)
        })
    };
    if declarative(base) {
        return true;
    }
    let Some(parent) = file.bindings.class_definition(base) else {
        return false;
    };
    let Some(members) = stable_members(file, parent) else {
        return false;
    };
    // The common generated base contributes SQLAlchemy mapping without custom hooks.
    members.is_empty()
        && parent.child_by_field_name("body").is_some_and(|body| {
            children(body)
                .filter(|node| !node.is_extra())
                .all(|statement| {
                    statement.kind() == "pass_statement"
                        || super::super::single_statement_expression(statement).is_some_and(
                            |node| {
                                node.kind() == "string"
                                    && literal_has_content(node, file.source).is_some()
                            },
                        )
                })
        })
        && sole_base(parent).is_some_and(declarative)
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
