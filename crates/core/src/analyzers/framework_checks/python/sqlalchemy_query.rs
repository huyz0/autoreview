mod predicate;

pub(super) use predicate::PYTHON_OPERATOR_IN_FILTER;

use autoreview_schema::{AgentFinding, Location, Severity};
use tree_sitter::Node;

use super::arguments::{argument_at, call_arguments, Argument};
use super::unused_result::{discarded_result_statement, outer_parentheses};
use super::{calls, children, location, text, unparenthesized, PythonBindings, Rule};

pub(super) const COUNT_MATERIALIZES_QUERY: Rule = Rule {
    id: "python-sqlalchemy-count-materializes-query",
    category: "performance",
    subcategories: &["performance.database"],
    title: "SQLAlchemy query loads its results into Python just to count them",
    message: "Compute the count in SQL when only cardinality is needed. Preserve whether the intent is to count SQL rows or distinct ORM entities.",
    reference: "https://docs.sqlalchemy.org/en/20/orm/queryguide/select.html",
};

pub(super) const DISCARDS_DELETE_STATEMENT: Rule = Rule {
    id: "python-sqlalchemy-discards-delete-statement",
    category: "correctness",
    subcategories: &["correctness.database"],
    title: "SQLAlchemy DELETE builder result is discarded",
    message: "If this function should delete rows, send the completed statement to the intended SQLAlchemy connection or session.",
    reference: "https://docs.sqlalchemy.org/en/20/core/dml.html#sqlalchemy.sql.expression.delete",
};

pub(super) const DYNAMIC_TEXT_IN_FILTER: Rule = Rule {
    id: "python-sqlalchemy-dynamic-text-in-filter",
    category: "security",
    subcategories: &["injection.sql"],
    title: "SQLAlchemy filter builds SQL text from a dynamic string",
    message: "Pass SQLAlchemy column expressions to filter, or use a fixed text clause with bound parameters instead of formatting values into SQL text.",
    reference: "https://docs.sqlalchemy.org/en/20/orm/queryguide/query.html#sqlalchemy.orm.Query.filter",
};

pub(super) fn inspect<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
    findings: &mut Vec<AgentFinding>,
) {
    if let Some((all, origin)) = materialized_count(file, call) {
        let mut finding = COUNT_MATERIALIZES_QUERY.finding(
            location(file.path, call, file.source),
            query_related_locations(file, call, all, origin),
        );
        finding.severity = Severity::Low;
        findings.push(finding);
    }
    if let Some((operator, origin)) = predicate::python_filter_operator(file, call) {
        findings.push(PYTHON_OPERATOR_IN_FILTER.finding(
            location(file.path, call, file.source),
            query_related_locations(file, call, operator, origin),
        ));
    }
    if let Some(argument) = dynamic_text_filter(file, call) {
        findings.push(
            DYNAMIC_TEXT_IN_FILTER.finding(location(file.path, argument, file.source), vec![]),
        );
    }
    if let Some(builder) = discarded_delete(file, call) {
        findings.push(DISCARDS_DELETE_STATEMENT.finding(
            location(file.path, call, file.source),
            vec![location(file.path, builder, file.source)],
        ));
    }
}

fn query_related_locations<'tree>(
    file: &PythonBindings<'_, 'tree>,
    primary: Node<'tree>,
    detail: Node<'tree>,
    origin: Option<Node<'tree>>,
) -> Vec<Location> {
    let mut locations = vec![location(file.path, detail, file.source)];
    if let Some(origin) = origin.filter(|node| {
        let row = node.start_position().row;
        row != primary.start_position().row && row != detail.start_position().row
    }) {
        locations.push(location(file.path, origin, file.source));
    }
    locations
}

fn dynamic_text_filter<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
) -> Option<Node<'tree>> {
    let (receiver, method) = member(file, call)?;
    if method != "filter" || !is_query(file, receiver, QueryOwner::DirectSession) {
        return None;
    }
    children(call.child_by_field_name("arguments")?)
        .filter(|argument| !argument.is_extra())
        .filter(|argument| {
            !matches!(
                argument.kind(),
                "keyword_argument" | "list_splat" | "dictionary_splat"
            )
        })
        .find(|argument| super::strings::dynamic(file, *argument))
}

fn materialized_count<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
) -> Option<(Node<'tree>, Option<Node<'tree>>)> {
    let mut arguments =
        children(call.child_by_field_name("arguments")?).filter(|arg| !arg.is_extra());
    let all = unparenthesized(arguments.next()?);
    if arguments.next().is_some() || all.kind() != "call" || !no_arguments(all) {
        return None;
    }
    let (receiver, method) = member(file, all)?;
    let callee = call.child_by_field_name("function")?;
    if method != "all" || !matches!(file.resolve(callee)?.as_str(), "len" | "builtins.len") {
        return None;
    }
    if is_query(file, receiver, QueryOwner::SessionOrFactory) {
        return Some((all, None));
    }
    select_result_origin(file, receiver).map(|origin| (all, Some(origin)))
}

#[derive(Clone, Copy)]
enum QueryOwner {
    DirectSession,
    SessionOrFactory,
}

fn is_query<'tree>(
    file: &PythonBindings<'_, 'tree>,
    mut receiver: Node<'tree>,
    owner: QueryOwner,
) -> bool {
    for _ in 0..8 {
        let Some(call) = stable_call(file, receiver) else {
            return false;
        };
        if imported_call(
            file,
            call,
            &["sqlalchemy.orm.Query", "sqlalchemy.orm.query.Query"],
        ) {
            return matches!(
                argument_at(call, 1, "session", file.source),
                Some(Argument::Value(session)) if session_origin(file, session, owner).is_some()
            );
        }
        let Some((object, method)) = member(file, call) else {
            return false;
        };
        match method {
            "query" => {
                return session_origin(file, object, owner)
                    .is_some_and(|session| uses_default_query(file, session));
            }
            "filter" | "filter_by" | "order_by" | "limit" | "offset" | "distinct" => {
                receiver = object;
            }
            _ => return false,
        }
    }
    false
}

fn select_origin<'tree>(
    file: &PythonBindings<'_, 'tree>,
    mut value: Node<'tree>,
) -> Option<Node<'tree>> {
    for _ in 0..8 {
        let call = stable_call(file, value)?;
        if imported_call(
            file,
            call,
            &[
                "sqlalchemy.select",
                "sqlalchemy.sql.select",
                "sqlalchemy.sql.expression.select",
            ],
        ) {
            return Some(call);
        }
        let (receiver, method) = member(file, call)?;
        if !matches!(
            method,
            "where"
                | "filter"
                | "filter_by"
                | "order_by"
                | "limit"
                | "offset"
                | "distinct"
                | "join"
                | "join_from"
                | "outerjoin"
                | "outerjoin_from"
                | "group_by"
                | "having"
                | "select_from"
        ) {
            return None;
        }
        value = receiver;
    }
    None
}

fn select_result_origin<'tree>(
    file: &PythonBindings<'_, 'tree>,
    value: Node<'tree>,
) -> Option<Node<'tree>> {
    let call = stable_call(file, value)?;
    let (receiver, method @ ("scalars" | "execute")) = member(file, call)? else {
        return None;
    };
    if let Some(select) = session_select(file, call) {
        return Some(select);
    }
    // Result.scalars() projects rows returned by a proved Session.execute().
    if method != "scalars" || !no_arguments(call) {
        return None;
    }
    let result = stable_call(file, receiver)?;
    matches!(member(file, result), Some((_, "execute"))).then_some(())?;
    session_select(file, result)
}

fn session_select<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
) -> Option<Node<'tree>> {
    let (receiver, _) = member(file, call)?;
    let Argument::Value(statement) = argument_at(call, 0, "statement", file.source)? else {
        return None;
    };
    session_origin(file, receiver, QueryOwner::SessionOrFactory)?;
    select_origin(file, statement)
}

fn session_origin<'tree>(
    file: &PythonBindings<'_, 'tree>,
    value: Node<'tree>,
    owner: QueryOwner,
) -> Option<Node<'tree>> {
    let value = unparenthesized(value);
    let constructor = match value.kind() {
        "identifier" => match file.bindings.active_context_binding(value) {
            Some((manager, false)) => manager,
            Some((_, true)) => return None,
            None => value,
        },
        _ => value,
    };
    let call = stable_call(file, constructor)?;
    if imported_call(
        file,
        call,
        &["sqlalchemy.orm.Session", "sqlalchemy.orm.session.Session"],
    ) {
        return Some(call);
    }
    match owner {
        QueryOwner::DirectSession => None,
        QueryOwner::SessionOrFactory => session_factory(file, call),
    }
}

fn session_factory<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
) -> Option<Node<'tree>> {
    // An invocation can override sessionmaker's stored options. Keep this proof to factory defaults.
    if call.has_error() || !no_arguments(call) {
        return None;
    }
    let mut factory = unparenthesized(call.child_by_field_name("function")?);
    let block = enclosing_block(call);
    for _ in 0..8 {
        if imported_call(
            file,
            factory,
            &[
                "sqlalchemy.orm.sessionmaker",
                "sqlalchemy.orm.session.sessionmaker",
            ],
        ) {
            let (positionals, options) = call_arguments(file.source, factory)?;
            return (positionals.len() <= 1
                && (positionals.is_empty() || !options.contains_key("bind"))
                && options.keys().all(|name| {
                    matches!(
                        *name,
                        "bind" | "autoflush" | "expire_on_commit" | "info" | "query_cls"
                    )
                }))
            .then_some(factory);
        }
        if factory.kind() != "identifier" {
            return None;
        }
        // A prior use may configure the factory or pass it to opaque code. Requiring a
        // same-suite declaration also rules out changes carried over from earlier loop iterations.
        let (value, declaration) = file
            .bindings
            .private_local_binding(factory, call.end_byte())?;
        let block = block?;
        if enclosing_block(declaration) != Some(block)
            || super::files::may_access_locals_indirectly(block, &file.bindings)
        {
            return None;
        }
        factory = unparenthesized(value);
    }
    None
}

fn enclosing_block(node: Node<'_>) -> Option<Node<'_>> {
    std::iter::successors(node.parent(), Node::parent).find(|parent| parent.kind() == "block")
}

fn uses_default_query(file: &PythonBindings<'_, '_>, session: Node<'_>) -> bool {
    let Some(arguments) = session.child_by_field_name("arguments") else {
        return false;
    };
    if children(arguments)
        .filter(|argument| !argument.is_extra() && argument.kind() != "keyword_argument")
        .nth(1)
        .is_some()
    {
        return false;
    }
    match argument_at(session, 1, "query_cls", file.source) {
        Some(Argument::Omitted) => true,
        Some(Argument::Value(value)) => unparenthesized(value).kind() == "none",
        None => false,
    }
}

fn discarded_delete<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
) -> Option<Node<'tree>> {
    let (builder, method) = member(file, call)?;
    if method != "where" || builder.kind() != "call" {
        return None;
    }
    let mut expression = outer_parentheses(call);
    if let Some(attribute) = expression
        .parent()
        .filter(|node| node.kind() == "attribute")
    {
        let continuation = attribute.parent()?;
        if continuation.kind() != "call"
            || continuation.child_by_field_name("function")? != attribute
            || member(file, continuation) != Some((call, "returning"))
        {
            return None;
        }
        expression = outer_parentheses(continuation);
    }
    discarded_result_statement(expression, file.source, &file.bindings)?;

    if imported_call(
        file,
        builder,
        &[
            "sqlalchemy.delete",
            "sqlalchemy.sql.delete",
            "sqlalchemy.sql.expression.delete",
        ],
    ) {
        return Some(builder);
    }
    let (table, method) = member(file, builder)?;
    if method != "delete" || !no_arguments(builder) {
        return None;
    }
    table_origin(file, table).map(|_| builder)
}

fn table_origin<'tree>(
    file: &PythonBindings<'_, 'tree>,
    table: Node<'tree>,
) -> Option<Node<'tree>> {
    let constructor = stable_call(file, table)?;
    imported_call(
        file,
        constructor,
        &[
            "sqlalchemy.Table",
            "sqlalchemy.schema.Table",
            "sqlalchemy.sql.schema.Table",
        ],
    )
    .then_some(constructor)
}

fn member<'file, 'tree>(
    file: &PythonBindings<'file, 'tree>,
    call: Node<'tree>,
) -> Option<(Node<'tree>, &'file str)> {
    let callee = call.child_by_field_name("function")?;
    let method = callee.child_by_field_name("attribute")?;
    Some((
        unparenthesized(callee.child_by_field_name("object")?),
        text(method, file.source),
    ))
}

fn imported_call<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
    names: &[&str],
) -> bool {
    call.child_by_field_name("function")
        .and_then(|callee| {
            file.bindings
                .resolve_aliases_with_member_writes(callee, |_| false)
        })
        .is_some_and(|target| {
            names.contains(&target.name.as_str())
                && target.import.is_some()
                && !calls::local_module(file.project, file.path, &target.name)
        })
}

fn stable_call<'tree>(file: &PythonBindings<'_, 'tree>, value: Node<'tree>) -> Option<Node<'tree>> {
    std::iter::successors(Some(unparenthesized(value)), |node| {
        let (initializer, declaration) = file
            .bindings
            .module_value_with_member_writes(*node, |_| false)?;
        (declaration.kind() != "as_pattern").then_some(unparenthesized(initializer))
    })
    .take(8)
    .find(|node| node.kind() == "call")
}

fn no_arguments(call: Node<'_>) -> bool {
    call.child_by_field_name("arguments")
        .is_some_and(|arguments| children(arguments).all(|arg| arg.is_extra()))
}
