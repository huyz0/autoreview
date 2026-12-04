use std::collections::HashMap;

use autoreview_dataflow::lower::python::StatementEffect;
use tree_sitter::Node;

use super::arguments::{argument_at, call_arguments, plain_string, static_value, Argument};
use super::{children, flask, parameter_name, text, unparenthesized, PythonBindings};

mod cache;
mod checks;
mod methodview;
mod response;

pub(super) use cache::{inspect_query_cache, CACHE_IGNORES_QUERY};
pub(super) use checks::{inspect, DUPLICATE_ENDPOINT, JSON_TEXT};
pub(super) use methodview::GET_MUTATES_SESSION;

pub(super) type DirectRoutes<'tree> = HashMap<usize, Vec<(Node<'tree>, Owner<'tree>)>>;

fn direct_routes<'a, 'tree>(
    file: &'a PythonBindings<'_, 'tree>,
    function: Node<'tree>,
) -> impl Iterator<Item = (Node<'tree>, Owner<'tree>)> + 'a
where
    'tree: 'a,
{
    file.flask_direct_routes
        .get_or_init(|| {
            let root = std::iter::successors(Some(function), Node::parent)
                .last()
                .unwrap_or(function);
            checks::direct_routes(file, root)
        })
        .get(&function.id())
        .into_iter()
        .flatten()
        .copied()
}

pub(super) fn flask_parameters<'file, 'tree>(
    bindings: &PythonBindings<'file, 'tree>,
    function: Node<'tree>,
) -> Vec<(&'file str, Node<'tree>)> {
    if !bindings.source.contains("flask") {
        return Vec::new();
    }
    let Some(parameters) = function.child_by_field_name("parameters") else {
        return Vec::new();
    };
    let source = bindings.source;
    let mut keywords = Vec::new();
    for part in children(parameters) {
        if part.kind() == "positional_separator" {
            keywords.clear();
        } else if let Some(name) = parameter_name(part) {
            keywords.push(text(name, source));
        }
    }

    let mut exposed = Vec::new();
    let routes = route_decorators(bindings, function)
        .chain(direct_routes(bindings, function).map(|(call, owner)| (call, call, owner)));
    for (evidence, call, owner) in routes {
        if !allows_dispatch(bindings, call) {
            continue;
        }
        let Some(rule) = rule_path(bindings, call, owner) else {
            continue;
        };
        let Some(defaults) = defaulted_parameters(call, source, "defaults", usize::MAX) else {
            continue;
        };
        let inherited = if owner.blueprint {
            let Some(blueprint_defaults) =
                defaulted_parameters(owner.factory, source, "url_defaults", 7)
            else {
                continue;
            };
            blueprint_defaults
        } else {
            Vec::new()
        };
        for name in route_names(rule) {
            if keywords.contains(&name) && !defaults.contains(&name) && !inherited.contains(&name) {
                exposed.push((name, evidence));
            }
        }
    }
    exposed
}

fn route_decorators<'a, 'tree>(
    file: &'a PythonBindings<'a, 'tree>,
    function: Node<'tree>,
) -> impl Iterator<Item = (Node<'tree>, Node<'tree>, Owner<'tree>)> + 'a
where
    'tree: 'a,
{
    // A wrapper below a registration can change the callable and parameter contract.
    function
        .parent()
        .filter(|node| node.kind() == "decorated_definition")
        .into_iter()
        .flat_map(|wrapper| {
            children(wrapper)
                .rev()
                .filter(|node| node.kind() == "decorator")
        })
        .map_while(|decorator| {
            let call = children(decorator)
                .find(|node| !node.is_extra())
                .map(unparenthesized)?;
            let (method, owner) = registration(file, call)?;
            if !matches!(
                method,
                "route" | "get" | "post" | "put" | "delete" | "patch"
            ) || !matches!(
                argument_at(call, 1, "view_func", file.source),
                Some(Argument::Omitted)
            ) || (method != "route"
                && !matches!(
                    argument_at(call, usize::MAX, "methods", file.source),
                    Some(Argument::Omitted)
                ))
            {
                return None;
            }
            Some((decorator, call, owner))
        })
}

#[derive(Clone, Copy)]
pub(super) struct Owner<'tree> {
    factory: Node<'tree>,
    blueprint: bool,
}

fn serving_app<'tree>(
    file: &PythonBindings<'_, 'tree>,
    route: Node<'tree>,
    owner: Owner<'tree>,
) -> Option<(Node<'tree>, Option<Node<'tree>>)> {
    if !owner.blueprint {
        return Some((owner.factory, None));
    }
    let suite = application_setup(owner.factory)?;
    let statement = route.parent()?;
    let statement = match statement.kind() {
        "expression_statement" => statement,
        "decorator" => statement.parent().filter(|node| node.kind() == "decorated_definition")?,
        _ => return None,
    };
    if statement.parent() != Some(suite) {
        return None;
    }
    let mut matches = children(suite)
        .filter(|statement| statement.kind() == "expression_statement")
        .filter_map(|statement| {
            let call = children(statement)
                .find(|node| !node.is_extra() && node.kind() == "call")?;
            let ("register_blueprint", receiver) =
                flask::member(file, call.child_by_field_name("function")?)?
            else {
                return None;
            };
            let (positionals, options) = call_arguments(file.source, call)?;
            let [blueprint] = positionals.as_slice() else {
                return None;
            };
            if flask::call_origin(file, *blueprint, |_| false)?.0 != owner.factory {
                return None;
            }
            let (app, _) = flask::app_origin(file, receiver)?;
            let supported = options.iter().all(|(key, value)| {
                *key == "url_prefix"
                    && plain_string(*value, file.source).is_some_and(|value| value.starts_with('/'))
            });
            Some((app, call, supported))
        });
    let (app, registration, supported) = matches.next()?;
    (matches.next().is_none()
        && supported
        && application_setup(app) == Some(suite)
        && registration.start_byte() > route.end_byte())
        .then_some((app, Some(registration)))
}

fn get_only_registration(file: &PythonBindings<'_, '_>, call: Node<'_>, method: &str) -> bool {
    let Some((_, options)) = call_arguments(file.source, call) else {
        return false;
    };
    match method {
        "get" => options.is_empty(),
        "route" if options.is_empty() => true,
        "route" if options.len() == 1 => {
            let Some(methods) = options.get("methods").filter(|node| node.kind() == "list") else {
                return false;
            };
            let mut entries = children(*methods).filter(|part| !part.is_extra());
            entries.next().and_then(|part| plain_string(part, file.source)) == Some("GET")
                && entries.next().is_none()
        }
        _ => false,
    }
}

fn registration<'f, 'tree>(
    file: &PythonBindings<'f, 'tree>,
    call: Node<'tree>,
) -> Option<(&'f str, Owner<'tree>)> {
    let (method, receiver) =
        flask::member(file, unparenthesized(call.child_by_field_name("function")?))?;
    if !matches!(
        method,
        "route" | "get" | "post" | "put" | "delete" | "patch" | "add_url_rule"
    ) {
        return None;
    }
    if let Some((factory, _)) = flask::app_origin(file, receiver) {
        return Some((
            method,
            Owner {
                factory,
                blueprint: false,
            },
        ));
    }
    let (factory, _) = flask::call_origin(file, receiver, |_| false)?;
    let target = flask::imported(file, factory.child_by_field_name("function")?)?;
    matches!(
        target.name.as_str(),
        "flask.Blueprint" | "flask.blueprints.Blueprint"
    )
    .then_some((
        method,
        Owner {
            factory,
            blueprint: true,
        },
    ))
}

fn rule_path<'f, 'tree>(
    file: &PythonBindings<'f, 'tree>,
    call: Node<'tree>,
    owner: Owner<'tree>,
) -> Option<&'f str> {
    let Argument::Value(path) = argument_at(call, 0, "rule", file.source)? else {
        return None;
    };
    let path = static_value(&file.bindings, path).0;
    let path = plain_string(path, file.source).or_else(|| {
        (path.kind() == "string" && matches!(text(path, file.source), "''" | "\"\"")).then_some("")
    })?;
    if path.starts_with('/') {
        return Some(path);
    }
    if !owner.blueprint {
        return None;
    }
    let Argument::Value(prefix) = argument_at(owner.factory, 5, "url_prefix", file.source)? else {
        return None;
    };
    plain_string(static_value(&file.bindings, prefix).0, file.source)
        .is_some_and(|prefix| prefix.starts_with('/'))
        .then_some(path)
}

fn allows_dispatch(file: &PythonBindings<'_, '_>, call: Node<'_>) -> bool {
    match argument_at(call, usize::MAX, "build_only", file.source) {
        Some(Argument::Omitted) => true,
        Some(Argument::Value(value)) => static_value(&file.bindings, value).0.kind() == "false",
        None => false,
    }
}

pub(super) fn requesting_apps<'tree>(
    file: &PythonBindings<'_, 'tree>,
    function: Node<'tree>,
) -> Vec<Node<'tree>> {
    let mut apps: Vec<_> = application_dispatches(file, function)
        .map(|(app, _)| app.factory)
        .collect();
    apps.sort_unstable_by_key(Node::start_byte);
    apps.dedup();
    apps
}

pub(super) fn requesting_registration<'tree>(
    file: &PythonBindings<'_, 'tree>,
    function: Node<'tree>,
    factory: Node<'tree>,
) -> Option<Node<'tree>> {
    application_dispatches(file, function)
        .find_map(|(owner, call)| (owner.factory == factory).then_some(call))
}

pub(super) fn generated_origin_apps<'tree>(
    file: &PythonBindings<'_, 'tree>,
    function: Node<'tree>,
) -> Vec<Node<'tree>> {
    let mut apps: Vec<_> = application_dispatches(file, function)
        .filter(|(owner, call)| ordinary_rule(file, *call, *owner))
        .map(|(owner, _)| owner.factory)
        .collect();
    apps.sort_unstable_by_key(Node::start_byte);
    apps.dedup();
    apps
}

fn application_dispatches<'a, 'tree>(
    file: &'a PythonBindings<'a, 'tree>,
    function: Node<'tree>,
) -> impl Iterator<Item = (Owner<'tree>, Node<'tree>)> + 'a
where
    'tree: 'a,
{
    route_decorators(file, function)
        .chain(direct_routes(file, function).map(|(call, owner)| (call, call, owner)))
        .filter_map(|(site, call, owner)| {
            let suite = site.parent()?.parent()?;
            (!owner.blueprint
                && allows_dispatch(file, call)
                && rule_path(file, call, owner).is_some()
                && application_setup(owner.factory) == Some(suite))
            .then_some((owner, call))
        })
}

pub(super) use checks::{literal_endpoints, LiteralEndpoints};

pub(super) fn application_setup(factory: Node<'_>) -> Option<Node<'_>> {
    let assignment = std::iter::successors(factory.parent(), Node::parent)
        .find(|part| part.kind() != "parenthesized_expression")?;
    let statement = assignment.parent()?;
    let suite = statement.parent()?;
    (assignment.kind() == "assignment"
        && assignment.child_by_field_name("right").map(unparenthesized) == Some(factory)
        && assignment
            .child_by_field_name("left")
            .is_some_and(|left| left.kind() == "identifier")
        && statement.kind() == "expression_statement"
        && (suite.kind() == "module"
            || suite.parent().is_some_and(|scope| {
                scope.kind() == "function_definition"
                    && scope.child_by_field_name("body") == Some(suite)
            })))
    .then_some(suite)
}

pub(super) fn ordinary_registration<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
    factory: Node<'tree>,
) -> bool {
    registration(file, call)
        .is_some_and(|(_, owner)| owner.factory == factory && ordinary_rule(file, call, owner))
}

fn ordinary_rule<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
    owner: Owner<'tree>,
) -> bool {
    let option = |at, name, expected| match argument_at(at, usize::MAX, name, file.source) {
        Some(Argument::Omitted) => true,
        Some(Argument::Value(value)) => static_value(&file.bindings, value).0.kind() == expected,
        None => false,
    };
    rule_path(file, call, owner).is_some()
        && option(owner.factory, "host_matching", "false")
        && option(owner.factory, "subdomain_matching", "false")
        && option(call, "host", "none")
        && option(call, "subdomain", "none")
        && option(call, "websocket", "false")
}

fn defaulted_parameters<'file>(
    call: Node<'_>,
    source: &'file str,
    name: &str,
    position: usize,
) -> Option<Vec<&'file str>> {
    match argument_at(call, position, name, source)? {
        Argument::Omitted => Some(Vec::new()),
        Argument::Value(node) => {
            let node = unparenthesized(node);
            match node.kind() {
                "none" => Some(Vec::new()),
                "dictionary" => children(node)
                    .filter(|entry| !entry.is_extra())
                    .map(|pair| plain_string(pair.child_by_field_name("key")?, source))
                    .collect(),
                _ => None,
            }
        }
    }
}

fn route_names(rule: &str) -> impl Iterator<Item = &str> {
    rule.split('<').skip(1).filter_map(|part| {
        let (variable, _) = part.split_once('>')?;
        let (converter, name) = variable.rsplit_once(':').unwrap_or(("default", variable));
        let (converter, _) = converter.split_once('(').unwrap_or((converter, ""));
        (matches!(converter, "default" | "string" | "path")
            && name
                .chars()
                .next()
                .is_some_and(|ch| ch == '_' || ch.is_ascii_alphabetic())
            && name
                .chars()
                .all(|ch| ch == '_' || ch.is_ascii_alphanumeric()))
        .then_some(name)
    })
}

pub(super) const HTML_RESPONSE_BODY: &str = "flask.view_response.html_body";

pub(super) fn flask_view_registration<'tree>(
    file: &PythonBindings<'_, 'tree>,
    function: Node<'tree>,
) -> Option<Node<'tree>> {
    route_decorators(file, function)
        .chain(direct_routes(file, function).map(|(call, owner)| (call, call, owner)))
        .find(|(_, call, owner)| {
            allows_dispatch(file, *call) && rule_path(file, *call, *owner).is_some()
        })
        .map(|(site, _, _)| site)
}

pub(super) fn response_sinks<'tree>(
    file: &PythonBindings<'_, 'tree>,
    statement: Node<'tree>,
    function: Node<'tree>,
) -> Vec<StatementEffect<'tree>> {
    let Some(value) = children(statement).find(|part| !part.is_extra()) else {
        return Vec::new();
    };
    response::html_bodies(file, value, statement, function, true)
        .into_iter()
        .filter(|body| !super::responses::escaped_html_text(file, *body))
        .map(|operand| StatementEffect {
            statement,
            operand,
            sink: Some(HTML_RESPONSE_BODY),
        })
        .collect()
}

pub(super) fn safe_join_has_fixed_directory<'tree>(
    file: &PythonBindings<'_, 'tree>,
    callee: Node<'tree>,
) -> bool {
    let Some(call) = callee.parent().filter(|parent| {
        parent.kind() == "call" && parent.child_by_field_name("function") == Some(callee)
    }) else {
        return false;
    };
    let Some(Argument::Value(directory)) = argument_at(call, 0, "directory", file.source) else {
        return false;
    };
    let directory = static_value(&file.bindings, directory).0;
    plain_string(directory, file.source).is_some()
}
