use tree_sitter::Node;

use super::super::arguments::{call_arguments, plain_string, static_value};
use super::super::{
    children, descendants, flask, location, text, unparenthesized, AgentFinding, PythonBindings,
    Rule,
};
use super::{
    allows_dispatch, application_setup, get_only_registration, ordinary_rule, registration,
    route_names, rule_path, serving_app,
};

pub(in super::super) const CACHE_IGNORES_QUERY: Rule = Rule {
    id: "python-flask-cache-key-ignores-query",
    category: "correctness",
    subcategories: &["correctness.caching"],
    title: "Flask caches a query-dependent response under a path-only key",
    message: "Include the query value read by this view in its cache key, or remove caching from the view.",
    reference: "https://flask-caching.readthedocs.io/en/latest/usage/#caching-view-functions",
};

pub(in super::super) fn inspect_query_cache<'tree>(
    file: &PythonBindings<'_, 'tree>,
    root: Node<'tree>,
) -> Vec<AgentFinding> {
    if !file.source.contains("flask_caching") {
        return Vec::new();
    }
    children(root)
        .filter(|node| node.kind() == "decorated_definition")
        .filter_map(|node| inspect_view(file, root, node))
        .collect()
}

fn inspect_view<'tree>(
    file: &PythonBindings<'_, 'tree>,
    root: Node<'tree>,
    view: Node<'tree>,
) -> Option<AgentFinding> {
    let mut decorators = children(view).filter(|node| node.kind() == "decorator");
    let route_call = decorator_call(decorators.next()?)?;
    let cached_call = decorator_call(decorators.next()?)?;
    if decorators.next().is_some() {
        return None;
    }
    let (method, owner) = registration(file, route_call)?;
    let (app, blueprint_registration) = serving_app(file, route_call, owner)?;
    if application_setup(app) != Some(root)
        || !ordinary_rule(file, route_call, owner)
        || !allows_dispatch(file, route_call)
        || !get_only_registration(file, route_call, method)
        || changes_request_behavior(file, root, app, owner.factory)
    {
        return None;
    }
    let (path, _) = call_arguments(file.source, route_call)?;
    if path.len() != 1 {
        return None;
    }
    let path = rule_path(file, route_call, owner)?;
    let (factory, cache_import, initializer) = bound_cache(file, cached_call, app, root)?;
    let function = view.child_by_field_name("definition")?;
    let lookup = returned_query_value(file, function, path)?;
    let related = [route_call, factory, cache_import, lookup]
        .into_iter()
        .chain(blueprint_registration)
        .chain(initializer)
        .map(|node| location(file.path, node, file.source))
        .collect();
    Some(CACHE_IGNORES_QUERY.finding(location(file.path, cached_call, file.source), related))
}

fn changes_request_behavior<'tree>(
    file: &PythonBindings<'_, 'tree>,
    root: Node<'tree>,
    app: Node<'tree>,
    owner: Node<'tree>,
) -> bool {
    descendants(root)
        .filter(|node| node.kind() == "attribute")
        .any(|attribute| {
            let Some((
                "before_request" | "after_request" | "before_app_request" | "after_app_request"
                | "request_class",
                receiver,
            )) = flask::member(file, attribute)
            else {
                return false;
            };
            flask::app_origin(file, receiver).is_some_and(|(factory, _)| factory == app)
                || (owner != app
                    && flask::call_origin(file, receiver, |target| target == attribute)
                        .is_some_and(|(factory, _)| factory == owner))
        })
}

fn decorator_call(decorator: Node<'_>) -> Option<Node<'_>> {
    children(decorator)
        .find(|node| !node.is_extra())
        .map(unparenthesized)
        .filter(|node| node.kind() == "call")
}

fn bound_cache<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
    flask_app: Node<'tree>,
    root: Node<'tree>,
) -> Option<(Node<'tree>, Node<'tree>, Option<Node<'tree>>)> {
    let ("cached", receiver) = flask::member(file, call.child_by_field_name("function")?)? else {
        return None;
    };
    let (positionals, keywords) = call_arguments(file.source, call)?;
    if !positionals.is_empty()
        || !keywords.iter().all(|(key, value)| match *key {
            "query_string" => value.kind() == "false",
            "timeout" => {
                value.kind() == "integer"
                    && text(*value, file.source)
                        .parse::<u64>()
                        .is_ok_and(|timeout| timeout > 0)
            }
            _ => false,
        })
    {
        return None;
    }
    let (factory, evidence) = flask::call_origin(file, receiver, |_| false)?;
    if evidence.len() != 1 || application_setup(factory)? != application_setup(flask_app)? {
        return None;
    }
    let target = flask::imported(file, factory.child_by_field_name("function")?)?;
    if target.name != "flask_caching.Cache" {
        return None;
    }
    let (args, config) = call_arguments(file.source, factory)?;
    if config.len() != 1 {
        return None;
    }
    let settings = *config.get("config")?;
    if settings.kind() != "dictionary" {
        return None;
    }
    let mut entries = children(settings).filter(|node| !node.is_extra());
    let pair = entries.next()?;
    if entries.next().is_some()
        || plain_string(pair.child_by_field_name("key")?, file.source) != Some("CACHE_TYPE")
        || plain_string(pair.child_by_field_name("value")?, file.source) != Some("SimpleCache")
    {
        return None;
    }
    let mut initializers = descendants(root)
        .filter(|site| site.kind() == "call")
        .filter(|site| {
            let Some(("init_app", receiver)) = site
                .child_by_field_name("function")
                .and_then(|callee| flask::member(file, callee))
            else {
                return false;
            };
            flask::call_origin(file, receiver, |_| false).is_some_and(|(owner, _)| owner == factory)
        });
    let initializer = match args.as_slice() {
        [app] if flask::app_origin(file, *app)?.0 == flask_app && initializers.next().is_none() => {
            None
        }
        [] => {
            let init = initializers.next()?;
            if initializers.next().is_some()
                || init.start_byte() >= call.start_byte()
                || init.parent().is_none_or(|statement| {
                    statement.kind() != "expression_statement" || statement.parent() != Some(root)
                })
            {
                return None;
            }
            let (args, options) = call_arguments(file.source, init)?;
            let [app] = args.as_slice() else { return None };
            if !options.is_empty() || flask::app_origin(file, *app)?.0 != flask_app {
                return None;
            }
            Some(init)
        }
        _ => return None,
    };
    Some((factory, target.import?, initializer))
}

fn returned_query_value<'tree>(
    file: &PythonBindings<'_, 'tree>,
    function: Node<'tree>,
    route: &str,
) -> Option<Node<'tree>> {
    let parameters = function.child_by_field_name("parameters")?;
    let path_names: Vec<_> = route_names(route).collect();
    let parameters = children(parameters)
        .filter(|node| !node.is_extra())
        .map(|part| (part.kind() == "identifier").then(|| text(part, file.source)))
        .collect::<Option<Vec<_>>>()?;
    if route.matches('<').count() != path_names.len()
        || parameters.len() != path_names.len()
        || parameters.iter().any(|param| !path_names.contains(param))
    {
        return None;
    }
    let body = function.child_by_field_name("body")?;
    let statements: Vec<_> = children(body).filter(|node| !node.is_extra()).collect();
    let return_statement = match statements.as_slice() {
        [statement] => *statement,
        [assignment, statement]
            if assignment.kind() == "expression_statement"
                && children(*assignment).any(|node| node.kind() == "assignment") =>
        {
            *statement
        }
        _ => return None,
    };
    if return_statement.kind() != "return_statement" {
        return None;
    }
    let returned = children(return_statement).find(|node| !node.is_extra())?;
    let (lookup, _) = static_value(&file.bindings, returned);
    if !body.byte_range().contains(&lookup.start_byte()) {
        return None;
    }
    let (args, key) = match lookup.kind() {
        "call" => {
            let ("get", args) = flask::member(file, lookup.child_by_field_name("function")?)?
            else {
                return None;
            };
            let (positionals, options) = call_arguments(file.source, lookup)?;
            let [key, ..] = positionals.as_slice() else {
                return None;
            };
            if !options.is_empty() || positionals.len() > 2 {
                return None;
            }
            (args, *key)
        }
        "subscript" => {
            let mut cursor = lookup.walk();
            let mut keys = lookup.children_by_field_name("subscript", &mut cursor);
            let key = keys.next()?;
            if keys.next().is_some()
                || lookup
                    .children(&mut lookup.walk())
                    .any(|part| part.kind() == ",")
            {
                return None;
            }
            (lookup.child_by_field_name("value")?, key)
        }
        _ => return None,
    };
    plain_string(key, file.source)?;
    let request = flask::imported(file, args)?;
    matches!(
        request.name.as_str(),
        "flask.request.args" | "flask.globals.request.args"
    )
    .then_some(lookup)
}

#[cfg(test)]
mod tests {
    #[test]
    fn reports_only_path_keyed_same_app_cache_wrappers_with_query_dependent_returns() {
        let workspace = tempfile::tempdir().unwrap();
        let source = r#"from flask import Flask, request as req
from flask_caching import Cache
app = Flask(__name__)
cache = Cache(app, config={"CACHE_TYPE": "SimpleCache"})
other = Flask("other")
inactive = Cache(app, config={"CACHE_TYPE": "NullCache"})
misbound = Cache(other, config={"CACHE_TYPE": "SimpleCache"})
@app.get("/report")
@cache.cached()
def report():
    return req.args["filter"]
@app.route("/detail", methods=["GET"])
@cache.cached(query_string=False, timeout=10)
def detail():
    option = req.args.get("option", "")
    return option
@app.get("/aware")
@cache.cached(query_string=True)
def aware():
    return req.args["filter"]
@cache.cached()
@app.get("/reversed")
def reversed_order():
    return req.args["filter"]
@app.get("/idle")
@inactive.cached()
def idle():
    return req.args["filter"]
@app.get("/other")
@misbound.cached()
def other_cache():
    return req.args["filter"]
@app.get("/unused")
@cache.cached()
def unused():
    option = req.args["filter"]
    return "constant"
@app.post("/write")
@cache.cached()
def write():
    return req.args["filter"]
"#;
        let root = workspace.path();
        std::fs::write(root.join("app.py"), source).unwrap();
        let findings = super::super::super::run(root, &["app.py".into()]);
        let lines: Vec<_> = findings
            .iter()
            .filter(|hit| hit.source.rule_id.as_deref() == Some(super::CACHE_IGNORES_QUERY.id))
            .map(|hit| hit.location.range.start_line)
            .collect();
        assert_eq!(lines, [9, 13]);
    }
}
