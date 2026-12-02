use std::path::Path;

use autoreview_dataflow::lower::python::CallModel;
use autoreview_schema::{Location, LocationRange, Side};
use tree_sitter::Node;

use super::arguments::{argument_at, static_value, Argument};
use super::bindings::{scopes, Scope};
use super::{calls, parameter_name};
use crate::analyzers::artifact_policy::read_snapshot_file;

use super::{children, descendants, text, unparenthesized, PythonBindings};

enum Value {
    DriverConnection(&'static str),
    Cursor(&'static str),
    AsyncConnection(&'static str),
    AsyncCursor(&'static str),
    AsyncPool(&'static str),
    PgNative,
    Engine(bool),
    SqlAlchemyConnection(bool),
    TextClause,
}

pub(super) fn member_call<'tree>(
    file: &PythonBindings<'_, 'tree>,
    callee: Node<'tree>,
) -> Option<String> {
    let callee = unparenthesized(callee);
    let method = text(callee.child_by_field_name("attribute")?, file.source);
    if !matches!(
        method,
        "cursor"
            | "connect"
            | "begin"
            | "execute"
            | "executemany"
            | "exec_driver_sql"
            | "bindparams"
            | "run"
            | "prepare"
            | "acquire"
            | "release"
            | "transaction"
            | "fetch"
            | "fetchrow"
            | "fetchval"
            | "fetchmany"
            | "copy_from_query"
    ) {
        return None;
    }
    let receiver = callee.child_by_field_name("object")?;
    let value = value_origin(file, receiver, 10)?;
    match (value, method) {
        (Value::DriverConnection(driver), "cursor") => Some(format!("{driver}.connection.cursor")),
        (Value::DriverConnection("psycopg"), "execute") => {
            Some("psycopg.connection.execute".into())
        }
        (Value::Cursor(driver), "execute" | "executemany") => {
            Some(format!("{driver}.cursor.{method}"))
        }
        (Value::PgNative, "run" | "prepare") => Some(format!("pg8000.native.connection.{method}")),
        (Value::AsyncConnection("aiopg"), "cursor") => Some("aiopg.connection.cursor".into()),
        (Value::AsyncConnection("psycopg"), "cursor") => {
            Some("psycopg.async_connection.cursor".into())
        }
        (Value::AsyncConnection("psycopg"), "execute") if awaited_callee(callee) => {
            Some("psycopg.async_connection.execute".into())
        }
        (Value::AsyncCursor(driver), "execute" | "executemany")
            if awaited_callee(callee) && (driver != "aiopg" || method == "execute") =>
        {
            Some(format!("{driver}.async_cursor.{method}"))
        }
        (Value::AsyncPool(driver), "acquire") => Some(format!("{driver}.pool.acquire")),
        (Value::AsyncPool("aiopg"), "cursor") => Some("aiopg.pool.cursor".into()),
        (Value::AsyncPool("asyncpg"), "release") if awaited_callee(callee) => {
            Some("asyncpg.pool.release".into())
        }
        (Value::AsyncConnection("asyncpg"), "transaction") => {
            Some("asyncpg.connection.transaction".into())
        }
        (
            Value::AsyncConnection("asyncpg"),
            "execute" | "executemany" | "fetch" | "fetchrow" | "fetchval" | "fetchmany" | "prepare"
            | "cursor" | "copy_from_query",
        ) if awaited_callee(callee) || method == "cursor" && asynchronously_iterated(callee) => {
            Some(format!("asyncpg.connection.{method}"))
        }
        (
            Value::AsyncPool("asyncpg"),
            "execute" | "executemany" | "fetch" | "fetchrow" | "fetchval" | "fetchmany"
            | "copy_from_query",
        ) if awaited_callee(callee) => Some(format!("asyncpg.pool.{method}")),
        (Value::Engine(_), "connect" | "begin") => Some(format!("sqlalchemy.engine.{method}")),
        (Value::Engine(true), "execute") if raw_statement(file, callee) => {
            Some("sqlalchemy.legacy_engine.execute".into())
        }
        (Value::SqlAlchemyConnection(_), "execute") if raw_statement(file, callee) => {
            Some("sqlalchemy.connection.execute".into())
        }
        (Value::SqlAlchemyConnection(_), "exec_driver_sql") => {
            Some("sqlalchemy.connection.exec_driver_sql".into())
        }
        (Value::TextClause, "bindparams") => Some("sqlalchemy.text_clause.bindparams".into()),
        _ => None,
    }
}

fn enclosing_call(callee: Node<'_>) -> Option<Node<'_>> {
    let expression = std::iter::successors(Some(callee), Node::parent)
        .take_while(|node| *node == callee || node.kind() == "parenthesized_expression")
        .last()?;
    expression.parent().filter(|call| {
        call.kind() == "call" && call.child_by_field_name("function") == Some(expression)
    })
}

fn awaited_callee(callee: Node<'_>) -> bool {
    enclosing_call(callee).is_some_and(|call| {
        let parent = std::iter::successors(call.parent(), Node::parent)
            .find(|node| node.kind() != "parenthesized_expression");
        parent.is_some_and(|node| node.kind() == "await") && in_async_function(call)
    })
}

fn asynchronously_iterated(callee: Node<'_>) -> bool {
    enclosing_call(callee).is_some_and(|call| {
        let value = std::iter::successors(Some(call), Node::parent)
            .take_while(|node| *node == call || node.kind() == "parenthesized_expression")
            .last()
            .unwrap_or(call);
        in_async_function(value)
            && value.parent().is_some_and(|node| {
                node.kind() == "for_statement"
                    && node.child_by_field_name("right") == Some(value)
                    && node
                        .children(&mut node.walk())
                        .any(|part| part.kind() == "async")
            })
    })
}

fn in_async_function(node: Node<'_>) -> bool {
    matches!(scopes(node).next(), Some((_, Scope::Function(function))) if calls::is_async(function))
}

fn raw_statement<'tree>(file: &PythonBindings<'_, 'tree>, callee: Node<'tree>) -> bool {
    let Some(call) = enclosing_call(callee) else {
        return false;
    };
    let Some(Argument::Value(query)) = argument_at(call, 0, "statement", file.source) else {
        return false;
    };
    let query = Some(query);
    query.is_some_and(|query| {
        // SQLAlchemy Core's expression builder binds ordinary values automatically.
        matches!(value_origin(file, query, 8), Some(Value::TextClause))
            || string_origin(file, query)
    })
}

fn string_origin<'tree>(file: &PythonBindings<'_, 'tree>, query: Node<'tree>) -> bool {
    let mut node = unparenthesized(query);
    loop {
        let next = match node.kind() {
            "string" | "concatenated_string" => return true,
            "identifier" => file
                .bindings
                .value_with_module_scope(node)
                .map(|(value, _)| value),
            "binary_operator"
                if node
                    .child_by_field_name("operator")
                    .is_some_and(|operator| matches!(operator.kind(), "+" | "%")) =>
            {
                node.child_by_field_name("left")
            }
            "call" => node.child_by_field_name("function").and_then(|callee| {
                let method = callee.child_by_field_name("attribute")?;
                matches!(text(method, file.source), "format" | "format_map")
                    .then(|| callee.child_by_field_name("object"))?
            }),
            _ => None,
        };
        let Some(next) = next else { return false };
        node = unparenthesized(next);
    }
}

fn value_origin<'t>(
    file: &PythonBindings<'_, 't>,
    expression: Node<'t>,
    fuel: u8,
) -> Option<Value> {
    let fuel = fuel.checked_sub(1)?;
    let mut node = unparenthesized(expression);
    let mut context = None;
    while node.kind() == "identifier" {
        if let Some((manager, asynchronous)) = active_context_binding(file, node) {
            context = Some(asynchronous);
            node = unparenthesized(manager);
            continue;
        }
        let Some((initializer, declaration)) = file.bindings.value_with_module_scope(node) else {
            return annotated_value(file, node);
        };
        if declaration.kind() == "as_pattern" {
            // A connection or cursor entered in a with statement must still be in that body.
            return None;
        }
        node = initializer;
    }
    let awaited = node.kind() == "await" && in_async_function(node);
    if awaited {
        node = unparenthesized(children(node).find(|part| !part.is_extra())?);
    }
    if node.kind() != "call" {
        return None;
    }
    let callee = unparenthesized(node.child_by_field_name("function")?);
    let entered_async = context == Some(true);
    if let Some(target) = file.bindings.resolve(callee) {
        if calls::local_module(file.project, file.path, &target.name) {
            return None;
        }
        return match target.name.as_str() {
            "mysql.connector.connect" => Some(Value::DriverConnection("mysql.connector")),
            "MySQLdb.connect" => Some(Value::DriverConnection("MySQLdb")),
            "psycopg.connect" => Some(Value::DriverConnection("psycopg")),
            "psycopg2.connect" => Some(Value::DriverConnection("psycopg2")),
            "pymssql.connect" => Some(Value::DriverConnection("pymssql")),
            "pymysql.connect" => Some(Value::DriverConnection("pymysql")),
            "pg8000.connect" | "pg8000.dbapi.connect" => Some(Value::DriverConnection("pg8000")),
            "pg8000.native.Connection" => Some(Value::PgNative),
            "psycopg.AsyncConnection.connect"
            | "psycopg.connection_async.AsyncConnection.connect"
                if awaited =>
            {
                Some(Value::AsyncConnection("psycopg"))
            }
            "aiopg.connect" | "aiopg.connection.connect" if awaited || entered_async => {
                Some(Value::AsyncConnection("aiopg"))
            }
            "aiopg.create_pool" | "aiopg.pool.create_pool" if awaited || entered_async => {
                Some(Value::AsyncPool("aiopg"))
            }
            "asyncpg.connect" | "asyncpg.connection.connect"
                if awaited && stock_asyncpg(file, node) =>
            {
                Some(Value::AsyncConnection("asyncpg"))
            }
            "asyncpg.create_pool" | "asyncpg.pool.create_pool"
                if (awaited || entered_async) && stock_asyncpg(file, node) =>
            {
                Some(Value::AsyncPool("asyncpg"))
            }
            "django.db.connection.cursor" => Some(Value::Cursor("django.db")),
            "sqlalchemy.create_engine" | "sqlalchemy.engine.create_engine" if context.is_none() => {
                let legacy = match argument_at(node, usize::MAX, "future", file.source) {
                    Some(Argument::Omitted) => legacy_requirements(file).is_some(),
                    Some(Argument::Value(flag)) => {
                        flag.kind() == "false" && legacy_requirements(file).is_some()
                    }
                    None => false,
                };
                Some(Value::Engine(legacy))
            }
            "sqlalchemy.text" | "sqlalchemy.sql.text" | "sqlalchemy.sql.expression.text"
                if context.is_none() =>
            {
                Some(Value::TextClause)
            }
            _ => None,
        };
    }
    let method = text(callee.child_by_field_name("attribute")?, file.source);
    let receiver = callee.child_by_field_name("object")?;
    match (value_origin(file, receiver, fuel)?, method) {
        (Value::DriverConnection(driver), "cursor") => Some(Value::Cursor(driver)),
        (Value::AsyncConnection("psycopg"), "cursor") => Some(Value::AsyncCursor("psycopg")),
        (Value::AsyncConnection("aiopg") | Value::AsyncPool("aiopg"), "cursor")
            if awaited || entered_async =>
        {
            Some(Value::AsyncCursor("aiopg"))
        }
        (Value::AsyncPool(driver), "acquire") if awaited || entered_async => {
            Some(Value::AsyncConnection(driver))
        }
        (Value::Engine(legacy), "connect") => Some(Value::SqlAlchemyConnection(legacy)),
        (Value::Engine(legacy), "begin") if context.is_some() => {
            Some(Value::SqlAlchemyConnection(legacy))
        }
        (Value::TextClause, "bindparams") if context.is_none() => Some(Value::TextClause),
        _ => None,
    }
}

pub(super) fn active_context_binding<'t>(
    file: &PythonBindings<'_, 't>,
    reference: Node<'t>,
) -> Option<(Node<'t>, bool)> {
    if file.bindings.redirected(reference) {
        return None;
    }
    let name = text(reference, file.source);
    let owners = std::iter::successors(reference.parent(), Node::parent).take_while(|node| {
        !matches!(
            node.kind(),
            "function_definition" | "lambda" | "class_definition"
        )
    });
    for statement in owners.filter(|node| node.kind() == "with_statement") {
        let body = statement.child_by_field_name("body")?;
        if !body.byte_range().contains(&reference.start_byte()) {
            continue;
        }
        let clause = children(statement).find(|node| node.kind() == "with_clause")?;
        let mut aliases = children(clause).filter_map(|item| {
            let value = item.child_by_field_name("value")?;
            let alias = value.child_by_field_name("alias")?;
            (text(alias, file.source) == name)
                .then(|| children(value).find(|part| *part != alias && !part.is_extra()))?
        });
        let Some(manager) = aliases.next() else {
            continue;
        };
        if aliases.next().is_some()
            || descendants(body).any(|node| alters_binding(node, name, file.source))
        {
            return None;
        }
        let asynchronous = statement
            .children(&mut statement.walk())
            .any(|part| part.kind() == "async");
        return Some((manager, asynchronous));
    }
    None
}

fn alters_binding(node: Node<'_>, name: &str, source: &str) -> bool {
    let touches = |target| {
        descendants(target).any(|part| part.kind() == "identifier" && text(part, source) == name)
    };
    let field = match node.kind() {
        "assignment" | "augmented_assignment" | "for_statement" => "left",
        "named_expression" | "class_definition" | "function_definition" => "name",
        "as_pattern" | "except_clause" => "alias",
        "delete_statement" | "import_statement" | "import_from_statement" => return touches(node),
        _ => return false,
    };
    node.child_by_field_name(field).is_some_and(touches)
}

fn stock_asyncpg<'t>(file: &PythonBindings<'_, 't>, call: Node<'t>) -> bool {
    let builtin_class = match argument_at(call, usize::MAX, "connection_class", file.source) {
        Some(Argument::Omitted) => true,
        Some(Argument::Value(class)) => file.resolve(class).is_some_and(|name| {
            matches!(
                name.as_str(),
                "asyncpg.Connection" | "asyncpg.connection.Connection"
            )
        }),
        None => false,
    };
    builtin_class
        && match argument_at(call, usize::MAX, "connect", file.source) {
            Some(Argument::Omitted) => true,
            Some(Argument::Value(value)) => value.kind() == "none",
            None => false,
        }
}

fn annotated_value<'t>(file: &PythonBindings<'_, 't>, node: Node<'t>) -> Option<Value> {
    if !file.bindings.is_unchanged_parameter(node) {
        return None;
    }
    let name = text(node, file.source);
    let (_, Scope::Function(function)) = scopes(node).next()? else {
        return None;
    };
    let parameter = children(function.child_by_field_name("parameters")?).find(|parameter| {
        parameter_name(*parameter).is_some_and(|part| text(part, file.source) == name)
    })?;
    let annotation = parameter.child_by_field_name("type")?;
    let mut parts = children(annotation).filter(|part| !part.is_extra());
    let target = file.resolve(parts.next()?)?;
    if parts.next().is_some() {
        return None;
    }
    match target.as_str() {
        "asyncpg.Connection" | "asyncpg.connection.Connection" => {
            Some(Value::AsyncConnection("asyncpg"))
        }
        "asyncpg.Pool" | "asyncpg.pool.Pool" => Some(Value::AsyncPool("asyncpg")),
        "aiopg.Connection" | "aiopg.connection.Connection" => Some(Value::AsyncConnection("aiopg")),
        "aiopg.Pool" | "aiopg.pool.Pool" => Some(Value::AsyncPool("aiopg")),
        "aiopg.Cursor" | "aiopg.connection.Cursor" => Some(Value::AsyncCursor("aiopg")),
        "psycopg.AsyncConnection" => Some(Value::AsyncConnection("psycopg")),
        "psycopg.AsyncCursor" => Some(Value::AsyncCursor("psycopg")),
        _ => None,
    }
}

fn legacy_requirements<'a>(file: &'a PythonBindings<'_, '_>) -> Option<&'a Location> {
    file.sqlalchemy_legacy
        .get_or_init(|| {
            let project = file.project.canonicalize().ok()?;
            for folder in Path::new(file.path).ancestors().skip(1) {
                let requirement = folder.join("requirements.txt");
                let Some((line, legacy)) = requirement_line(&project, &requirement) else {
                    continue;
                };
                return legacy.then(|| Location {
                    path: requirement.to_string_lossy().replace('\\', "/"),
                    range: LocationRange {
                        start_line: line,
                        end_line: Some(line),
                        ..Default::default()
                    },
                    snippet: "SQLAlchemy 1.x required by this package".into(),
                    side: Side::New,
                });
            }
            None
        })
        .as_ref()
}

pub(super) fn requirement_line(root: &Path, path: &Path) -> Option<(u32, bool)> {
    let source = read_snapshot_file(root, path)?;
    let mut constraints = source.lines().enumerate().filter_map(|(index, line)| {
        let line = line.split('#').next()?.trim();
        let start = line.find(|ch: char| !ch.is_ascii_alphanumeric() && ch != '-')?;
        line[..start]
            .eq_ignore_ascii_case("sqlalchemy")
            .then(|| (index as u32 + 1, line[start..].trim_start()))
    });
    let (line, constraint) = constraints.next()?;
    let legacy = constraints.next().is_none() && constraint.strip_prefix("==").is_some_and(|version| {
        let parts: Vec<_> = version.split('.').collect();
        matches!(parts.as_slice(), ["1", "3" | "4", patch]
            if *patch == "*" || !patch.is_empty() && patch.bytes().all(|byte| byte.is_ascii_digit()))
    });
    Some((line, legacy))
}

pub(super) fn legacy_call_evidence<'t>(
    file: &PythonBindings<'_, 't>,
    callee: Node<'t>,
    target: &str,
) -> Option<Location> {
    let callee = unparenthesized(callee);
    if target != "sqlalchemy.legacy_engine.execute"
        && (target != "sqlalchemy.connection.execute"
            || !matches!(
                value_origin(file, callee.child_by_field_name("object")?, 10),
                Some(Value::SqlAlchemyConnection(true))
            ))
    {
        return None;
    }
    legacy_requirements(file).cloned()
}

pub(super) fn context_target<'t>(
    file: &PythonBindings<'_, 't>,
    node: Node<'t>,
) -> Option<&'static str> {
    if !matches!(node.kind(), "identifier" | "await") {
        return None;
    }
    let context = std::iter::successors(node.parent(), Node::parent)
        .find(|parent| !matches!(parent.kind(), "parenthesized_expression" | "as_pattern"));
    if context.is_none_or(|parent| parent.kind() != "with_item") {
        return None;
    }
    match value_origin(file, node, 10)? {
        Value::DriverConnection("psycopg" | "psycopg2") if node.kind() == "identifier" => {
            Some("psycopg.connection.context")
        }
        Value::AsyncPool("aiopg") if node.kind() == "identifier" => Some("aiopg.pool.context"),
        Value::AsyncCursor("aiopg") if node.kind() == "await" => {
            Some("aiopg.cursor.awaited_context")
        }
        Value::AsyncConnection("psycopg") if node.kind() == "await" => {
            Some("psycopg.connection.awaited_context")
        }
        _ => None,
    }
}

pub(super) fn query_model<'t>(
    file: &PythonBindings<'_, 't>,
    call: Node<'t>,
    target: &str,
) -> Option<CallModel> {
    let keyword = query_keyword(target)?;
    let Argument::Value(query) = argument_at(call, 0, keyword, file.source)? else {
        return None;
    };
    let skip = if matches!(
        target,
        "sqlalchemy.connection.execute"
            | "sqlalchemy.legacy_engine.execute"
            | "sqlalchemy.connection.exec_driver_sql"
    ) {
        matches!(value_origin(file, query, 10), Some(Value::TextClause))
            || (target == "sqlalchemy.connection.execute"
                && !matches!(
                    value_origin(
                        file,
                        unparenthesized(call.child_by_field_name("function")?)
                            .child_by_field_name("object")?,
                        10
                    ),
                    Some(Value::SqlAlchemyConnection(true))
                ))
    } else {
        safely_quoted_query(file, query, 12)
    };
    if !skip {
        return None;
    }
    let bound_arguments = children(call.child_by_field_name("arguments")?)
        .filter(|arg| !arg.is_extra())
        .enumerate()
        .filter_map(|(index, argument)| {
            let value = if argument.kind() == "keyword_argument" {
                argument.child_by_field_name("value")?
            } else {
                argument
            };
            (value == query).then_some(index)
        })
        .collect();
    Some(CallModel {
        bound_arguments,
        ..CallModel::default()
    })
}

fn query_keyword(target: &str) -> Option<&'static str> {
    let (prefix, method) = target.rsplit_once('.')?;
    Some(match (prefix, method) {
        ("sqlalchemy.connection" | "sqlalchemy.legacy_engine", "execute" | "exec_driver_sql") => {
            "statement"
        }
        (
            "psycopg.cursor"
            | "psycopg2.cursor"
            | "psycopg.async_cursor"
            | "psycopg.connection"
            | "psycopg.async_connection",
            "execute" | "executemany",
        ) => "query",
        ("pg8000.native.connection", "run" | "prepare") => "sql",
        ("aiopg.async_cursor" | "pg8000.cursor", "execute" | "executemany") => "operation",
        ("asyncpg.pool" | "asyncpg.connection", "executemany") => "command",
        (
            "asyncpg.pool" | "asyncpg.connection",
            "execute" | "fetch" | "fetchrow" | "fetchval" | "fetchmany" | "prepare" | "cursor"
            | "copy_from_query",
        ) => "query",
        _ => return None,
    })
}

fn safely_quoted_query<'t>(file: &PythonBindings<'_, 't>, value: Node<'t>, fuel: u8) -> bool {
    let Some(fuel) = fuel.checked_sub(1) else {
        return false;
    };
    let value = static_value(&file.bindings, value).0;
    if value.kind() == "call" {
        return value
            .child_by_field_name("function")
            .and_then(|callee| file.resolve(callee))
            .is_some_and(|target| target == "psycopg2.extensions.quote_ident");
    }
    if value.kind() != "binary_operator" {
        return false;
    }
    let (Some(operator), Some(left), Some(right)) = (
        value.child_by_field_name("operator"),
        value.child_by_field_name("left"),
        value.child_by_field_name("right"),
    ) else {
        return false;
    };
    let fixed = |node| {
        super::arguments::plain_string(static_value(&file.bindings, node).0, file.source)
            .filter(|sql| !sql.contains(['\'', '"']) && !sql.contains("--") && !sql.contains("/*"))
    };
    let safe = |node| safely_quoted_query(file, node, fuel);
    let is_quoted = |node| {
        let node = static_value(&file.bindings, node).0;
        node.kind() == "call"
            && node
                .child_by_field_name("function")
                .and_then(|callee| file.resolve(callee))
                .is_some_and(|target| target == "psycopg2.extensions.quote_ident")
    };
    match operator.kind() {
        "+" => {
            fixed(left).is_some_and(identifier_slot) && is_quoted(right)
                || left.kind() == "binary_operator"
                    && safe(left)
                    && fixed(right).is_some_and(|suffix| suffix.starts_with(char::is_whitespace))
        }
        "%" => fixed(left).is_some_and(|sql| {
            let Some((prefix, tail)) = single_percent_string_slot(sql) else {
                return false;
            };
            identifier_slot(prefix)
                && !tail.starts_with(|ch: char| ch.is_ascii_alphanumeric() || ch == '_')
                && (is_quoted(right)
                    || (right.kind() == "tuple" && {
                        let mut items = children(right).filter(|node| !node.is_extra());
                        items.next().is_some_and(is_quoted) && items.next().is_none()
                    }))
        }),
        _ => false,
    }
}

fn single_percent_string_slot(sql: &str) -> Option<(&str, &str)> {
    let mut tail = sql;
    let mut slot = None;
    while let Some(marker) = tail.find('%') {
        let remaining = &tail[marker + 1..];
        if let Some(next) = remaining.strip_prefix('%') {
            tail = next;
            continue;
        }
        let next = remaining.strip_prefix('s')?;
        let offset = sql.len() - tail.len() + marker;
        if slot.replace((&sql[..offset], next)).is_some() {
            return None;
        }
        tail = next;
    }
    slot
}

fn identifier_slot(prefix: &str) -> bool {
    !prefix.contains('$')
        && prefix.ends_with(char::is_whitespace)
        && prefix.split_whitespace().last().is_some_and(|word| {
            ["SELECT", "FROM", "JOIN", "UPDATE", "INTO", "TABLE", "BY"]
                .iter()
                .any(|sql| word.eq_ignore_ascii_case(sql))
        })
}
