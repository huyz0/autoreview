use tree_sitter::Node;

use super::super::arguments::{call_arguments, plain_string, static_value};
use super::super::{
    children, flask, location, text, unparenthesized, AgentFinding, PythonBindings, Rule,
};
use super::{allows_dispatch, application_setup, ordinary_rule, registration};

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
    if [
        "make_cache_key",
        "init_app",
        "before_request",
        "after_request",
        "request_class",
    ]
    .iter()
    .any(|feature| file.source.contains(feature))
    {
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
    let (path, options) = call_arguments(file.source, route_call)?;
    if owner.blueprint
        || application_setup(owner.factory) != Some(root)
        || !ordinary_rule(file, route_call, owner)
        || !allows_dispatch(file, route_call)
        || !matches!(method, "route" | "get")
        || (method == "get" && !options.is_empty())
    {
        return None;
    }
    if !options.is_empty() {
        let methods = *options.get("methods")?;
        let mut entries = children(methods).filter(|node| !node.is_extra());
        if options.len() != 1
            || methods.kind() != "list"
            || plain_string(entries.next()?, file.source) != Some("GET")
            || entries.next().is_some()
        {
            return None;
        }
    }
    let [path] = path.as_slice() else {
        return None;
    };
    if plain_string(*path, file.source)?.contains('<') {
        return None;
    }
    let (factory, cache_import) = bound_cache(file, cached_call, owner.factory)?;
    let function = view.child_by_field_name("definition")?;
    let lookup = returned_query_value(file, function)?;
    let related = [route_call, factory, cache_import, lookup]
        .into_iter()
        .map(|node| location(file.path, node, file.source))
        .collect();
    Some(CACHE_IGNORES_QUERY.finding(location(file.path, cached_call, file.source), related))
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
) -> Option<(Node<'tree>, Node<'tree>)> {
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
    let [app] = args.as_slice() else {
        return None;
    };
    if flask::app_origin(file, *app)?.0 != flask_app || config.len() != 1 {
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
    Some((factory, target.import?))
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

fn returned_query_value<'tree>(
    file: &PythonBindings<'_, 'tree>,
    function: Node<'tree>,
) -> Option<Node<'tree>> {
    let parameters = function.child_by_field_name("parameters")?;
    if children(parameters).any(|node| !node.is_extra()) {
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
