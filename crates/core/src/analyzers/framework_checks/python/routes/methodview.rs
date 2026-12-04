use std::collections::HashSet;

use tree_sitter::Node;

use super::super::arguments::{argument_at, plain_string, static_value, Argument};
use super::super::{
    calls, children, flask, location, text, unparenthesized, AgentFinding, PythonBindings, Rule,
};
use super::{
    allows_dispatch, get_only_registration, ordinary_rule, registration, serving_app, Owner,
};

pub(in super::super) const GET_MUTATES_SESSION: Rule = Rule {
    id: "python-flask-get-mutates-session",
    category: "correctness",
    subcategories: &["correctness.routing"],
    title: "Flask GET handler changes the session",
    message:
        "Keep GET handlers read-only. Move the session update to the appropriate non-GET handler.",
    reference: "https://flask.palletsprojects.com/en/stable/views/#method-dispatching-and-apis",
};

pub(super) fn inspect<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
    owner: Owner<'tree>,
    seen: &mut HashSet<usize>,
    findings: &mut Vec<AgentFinding>,
) {
    let Some(handler) = get_handler(file, call, owner) else {
        return;
    };
    let Some((app, blueprint)) = serving_app(file, call, owner) else {
        return;
    };
    report_handler(
        file,
        handler,
        [call, app].into_iter().chain(blueprint),
        seen,
        findings,
    );
}

pub(super) fn inspect_function<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
    owner: Owner<'tree>,
    handler: Node<'tree>,
    seen: &mut HashSet<usize>,
    findings: &mut Vec<AgentFinding>,
) {
    if !registration(file, call)
        .is_some_and(|(method, _)| get_only_registration(file, call, method))
        || !allows_dispatch(file, call)
        || !ordinary_rule(file, call, owner)
        || !registration_reachable(file, call)
    {
        return;
    }
    let Some(body) = handler.child_by_field_name("body") else {
        return;
    };
    if children(body).filter(|node| !node.is_extra()).any(|node| {
        !matches!(
            node.kind(),
            "expression_statement" | "return_statement" | "pass_statement"
        )
    }) {
        return;
    }
    let Some((app, blueprint)) = serving_app(file, call, owner) else {
        return;
    };
    report_handler(
        file,
        handler,
        [call, app].into_iter().chain(blueprint),
        seen,
        findings,
    );
}

fn report_handler<'tree>(
    file: &PythonBindings<'_, 'tree>,
    handler: Node<'tree>,
    related: impl Iterator<Item = Node<'tree>>,
    seen: &mut HashSet<usize>,
    findings: &mut Vec<AgentFinding>,
) {
    if !seen.insert(handler.id()) {
        return;
    }
    let Some(body) = handler.child_by_field_name("body") else {
        return;
    };
    let mut writes = Vec::new();
    reachable_block(file, body, &mut writes);
    let related: Vec<_> = related
        .map(|node| location(file.path, node, file.source))
        .collect();
    for write in writes {
        findings.push(
            GET_MUTATES_SESSION.finding(location(file.path, write, file.source), related.clone()),
        );
    }
}

fn get_handler<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
    owner: Owner<'tree>,
) -> Option<Node<'tree>> {
    if !allows_dispatch(file, call)
        || !allows_get(file, call)
        || !registration_reachable(file, call)
    {
        return None;
    }
    if let Some(Argument::Value(redirect)) =
        argument_at(call, usize::MAX, "redirect_to", file.source)
    {
        let redirect = static_value(&file.bindings, redirect).0;
        if redirect.kind() != "none" {
            return None;
        }
    }
    let Argument::Value(view) = argument_at(call, 2, "view_func", file.source)? else {
        return None;
    };
    let (factory, _) = flask::call_origin(file, view, |_| false)?;
    let ("as_view", class_name) = flask::member(
        file,
        unparenthesized(factory.child_by_field_name("function")?),
    )?
    else {
        return None;
    };
    let class_name = static_value(&file.bindings, class_name).0;
    if file
        .bindings
        .writes_through_object_alias(class_name, |_| true)
    {
        return None;
    }
    let class = file.bindings.class_definition(class_name)?;
    let mut bases =
        children(class.child_by_field_name("superclasses")?).filter(|part| !part.is_extra());
    let base = flask::imported(file, bases.next()?)?;
    if base.name != "flask.views.MethodView" || bases.next().is_some() {
        return None;
    }
    let name = argument_at(factory, 0, "name", file.source)?;
    let Argument::Value(name) = name else {
        return None;
    };
    plain_string(static_value(&file.bindings, name).0, file.source)?;
    if !matches!(
        argument_at(factory, 1, "__constructor_args", file.source),
        Some(Argument::Omitted)
    ) || children(factory.child_by_field_name("arguments")?).any(|part| {
        part.kind() == "keyword_argument"
            && part
                .child_by_field_name("name")
                .is_some_and(|key| text(key, file.source) != "name")
    }) {
        return None;
    }
    let mut handler = None;
    for item in children(class.child_by_field_name("body")?).filter(|part| !part.is_extra()) {
        if matches!(item.kind(), "pass_statement" | "expression_statement")
            && (item.kind() == "pass_statement"
                || children(item).any(|part| part.kind() == "string"))
        {
            continue;
        }
        if item.kind() != "function_definition" {
            return None;
        }
        let method = text(item.child_by_field_name("name")?, file.source);
        if method == "get" {
            if handler.replace(item).is_some() {
                return None;
            }
        } else if !matches!(
            method,
            "head" | "post" | "put" | "patch" | "delete" | "options" | "trace"
        ) {
            return None;
        }
    }
    let handler = handler?;
    if let Some(path) = super::rule_path(file, call, owner) {
        let no_defaults = matches!(
            argument_at(call, usize::MAX, "defaults", file.source),
            Some(Argument::Omitted)
        );
        if !path.contains('<')
            && no_defaults
            && children(handler.child_by_field_name("parameters")?)
                .filter(|param| !param.is_extra())
                .skip(1)
                .any(|param| {
                    matches!(param.kind(), "identifier" | "typed_parameter")
                        && super::super::parameter_name(param)
                            .is_some_and(|name| name.kind() == "identifier")
                })
        {
            return None;
        }
    }
    Some(handler)
}

fn allows_get<'tree>(file: &PythonBindings<'_, 'tree>, call: Node<'tree>) -> bool {
    let methods = match argument_at(call, usize::MAX, "methods", file.source) {
        Some(Argument::Omitted) => return true,
        Some(Argument::Value(methods)) => methods,
        None => return false,
    };
    let value = static_value(&file.bindings, methods).0;
    if value.kind() == "none" {
        return true;
    }
    if !matches!(value.kind(), "list" | "tuple" | "set") {
        return false;
    }
    if matches!(value.kind(), "list" | "set")
        && file.bindings.private_expression(methods, call.end_byte()) != Some(value)
    {
        return false;
    }
    children(value)
        .filter(|node| !node.is_extra())
        .try_fold(false, |get, method| {
            let method = plain_string(static_value(&file.bindings, method).0, file.source)?;
            Some(get || method.eq_ignore_ascii_case("GET"))
        })
        == Some(true)
}

fn registration_reachable<'tree>(file: &PythonBindings<'_, 'tree>, call: Node<'tree>) -> bool {
    let mut part = call;
    while let Some(parent) = part.parent() {
        match parent.kind() {
            "block" => {
                if std::iter::successors(part.prev_named_sibling(), Node::prev_named_sibling).any(
                    |statement| matches!(statement.kind(), "return_statement" | "raise_statement"),
                ) {
                    return false;
                }
            }
            "if_statement" | "elif_clause" => {
                let outcome = parent
                    .child_by_field_name("condition")
                    .and_then(|test| test_value(file, test, 8));
                if (parent.child_by_field_name("consequence") == Some(part)
                    && outcome == Some(false))
                    || (matches!(part.kind(), "elif_clause" | "else_clause")
                        && (outcome == Some(true)
                            || children(parent)
                                .take_while(|node| *node != part)
                                .filter(|node| node.kind() == "elif_clause")
                                .any(|clause| {
                                    clause
                                        .child_by_field_name("condition")
                                        .and_then(|test| test_value(file, test, 8))
                                        == Some(true)
                                })))
                {
                    return false;
                }
            }
            "function_definition" | "lambda" => break,
            _ => {}
        }
        part = parent;
    }
    true
}

fn test_value<'tree>(
    file: &PythonBindings<'_, 'tree>,
    test: Node<'tree>,
    fuel: u8,
) -> Option<bool> {
    let fuel = fuel.checked_sub(1)?;
    let test = static_value(&file.bindings, test).0;
    match test.kind() {
        "true" => Some(true),
        "false" | "none" => Some(false),
        "not_operator" => {
            test_value(file, test.child_by_field_name("argument")?, fuel).map(|value| !value)
        }
        _ => None,
    }
}

fn reachable_block<'tree>(
    file: &PythonBindings<'_, 'tree>,
    block: Node<'tree>,
    writes: &mut Vec<Node<'tree>>,
) -> bool {
    for statement in children(block).filter(|part| !part.is_extra()) {
        match statement.kind() {
            "return_statement" | "raise_statement" => {
                if let Some(expression) = children(statement).find(|part| !part.is_extra()) {
                    if session_mutator(file, expression) {
                        writes.push(expression);
                    }
                }
                return false;
            }
            "if_statement" => {
                if !reachable_if(file, statement, writes) {
                    return false;
                }
            }
            "expression_statement" => {
                if let Some(expression) = children(statement).find(|part| !part.is_extra()) {
                    if mutates_session(file, expression) {
                        writes.push(expression);
                    }
                }
            }
            "delete_statement" if children(statement).any(|target| session_item(file, target)) => {
                writes.push(statement);
            }
            _ => {}
        }
    }
    true
}

fn reachable_if<'tree>(
    file: &PythonBindings<'_, 'tree>,
    statement: Node<'tree>,
    writes: &mut Vec<Node<'tree>>,
) -> bool {
    let mut falls_through = false;
    let clauses = std::iter::once(statement).chain(
        children(statement).filter(|node| matches!(node.kind(), "elif_clause" | "else_clause")),
    );
    for clause in clauses {
        let condition = clause
            .child_by_field_name("condition")
            .and_then(|test| test_value(file, test, 8));
        if condition == Some(false) {
            continue;
        }
        let Some(body) = clause
            .child_by_field_name("consequence")
            .or_else(|| clause.child_by_field_name("body"))
        else {
            return true;
        };
        falls_through |= reachable_block(file, body, writes);
        if clause.kind() == "else_clause" || condition == Some(true) {
            return falls_through;
        }
    }
    true
}

fn mutates_session<'tree>(file: &PythonBindings<'_, 'tree>, operation: Node<'tree>) -> bool {
    if matches!(operation.kind(), "assignment" | "augmented_assignment") {
        return operation.child_by_field_name("right").is_some_and(|value| {
            operation
                .child_by_field_name("left")
                .is_some_and(|target| session_item(file, target))
                || session_mutator(file, value)
        });
    }
    session_mutator(file, operation)
}

fn session_mutator<'tree>(file: &PythonBindings<'_, 'tree>, operation: Node<'tree>) -> bool {
    let operation = unparenthesized(operation);
    if operation.kind() != "call" {
        return false;
    }
    let member = operation
        .child_by_field_name("function")
        .map(|callee| static_value(&file.bindings, callee).0)
        .and_then(|callee| flask::member(file, callee));
    member.is_some_and(|(method, object)| {
        matches!(
            method,
            "clear" | "pop" | "popitem" | "setdefault" | "update"
        ) && is_session(file, object)
    })
}

fn session_item<'tree>(file: &PythonBindings<'_, 'tree>, target: Node<'tree>) -> bool {
    let target = unparenthesized(target);
    target.kind() == "subscript"
        && target
            .child_by_field_name("value")
            .is_some_and(|session| is_session(file, session))
}

fn is_session<'tree>(file: &PythonBindings<'_, 'tree>, expression: Node<'tree>) -> bool {
    let permits = |target: Node<'tree>| target.kind() == "subscript";
    let mut root = unparenthesized(expression);
    while root.kind() == "identifier" {
        if file
            .bindings
            .writes_through_object_alias(root, |target| !permits(target))
        {
            return false;
        }
        let Some((value, _)) = file.bindings.module_value_with_member_writes(root, permits) else {
            break;
        };
        root = value;
    }
    if root.kind() == "attribute" {
        let mut module = root;
        while let Some((_, receiver)) = flask::member(file, module) {
            module = receiver;
        }
        if file.bindings.writes_through_object_alias(module, |target| {
            flask::member(file, target)
                .is_some_and(|(name, _)| matches!(name, "session" | "globals"))
        }) {
            return false;
        }
    }
    file.bindings
        .resolve_aliases_with_member_writes(expression, permits)
        .is_some_and(|target| {
            target.import.is_some()
                && matches!(
                    target.name.as_str(),
                    "flask.session" | "flask.globals.session"
                )
                && !calls::local_module(file.project, file.path, &target.name)
        })
}
