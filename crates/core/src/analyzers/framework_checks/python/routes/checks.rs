use std::collections::{HashMap, HashSet};

use tree_sitter::Node;

use super::super::arguments::{argument_at, plain_string, static_value, Argument};
use super::super::{
    children, descendants, location, scopes, text, AgentFinding, PythonBindings, Rule, Scope,
};
use super::{
    allows_dispatch, methodview, registration, response, route_decorators, rule_path, DirectRoutes,
    Owner,
};

pub(in super::super) const DUPLICATE_ENDPOINT: Rule = Rule {
    id: "python-flask-duplicate-route-endpoint",
    category: "correctness",
    subcategories: &["correctness.routing"],
    title: "Different Flask views share the same endpoint",
    message:
        "Give these views distinct endpoint names or reuse the same view callable for both routes.",
    reference: "https://flask.palletsprojects.com/en/stable/api/#flask.Flask.add_url_rule",
};

pub(in super::super) const JSON_TEXT: Rule = Rule {
    id: "python-flask-json-text-response",
    category: "correctness",
    subcategories: &["correctness.routing"],
    title: "Flask serves serialized JSON with the default HTML media type",
    message: "Use Flask's JSON response helper or return a response with an explicit application/json media type. Preserve any deliberate serialization settings.",
    reference: "https://flask.palletsprojects.com/en/stable/quickstart/#about-responses",
};

struct Entry<'source, 'tree> {
    statement: Node<'tree>,
    site: Node<'tree>,
    call: Node<'tree>,
    owner: Owner<'tree>,
    endpoint: Option<&'source str>,
    function: Node<'tree>,
}

pub(in super::super) type LiteralEndpoints<'tree> =
    HashMap<usize, HashMap<String, Vec<Node<'tree>>>>;

pub(in super::super) fn literal_endpoints<'source, 'tree>(
    file: &PythonBindings<'source, 'tree>,
    root: Node<'tree>,
) -> LiteralEndpoints<'tree> {
    let mut coverage = HashMap::new();
    let entries = descendants(root).flat_map(|node| match node.kind() {
        "decorated_definition" => decorated(file, node),
        "expression_statement" => direct(file, node).into_iter().collect(),
        _ => Vec::new(),
    });
    for entry in entries {
        let (Some(endpoint), Some(path)) =
            (entry.endpoint, rule_path(file, entry.call, entry.owner))
        else {
            continue;
        };
        if entry.owner.blueprint {
            continue;
        }
        let (ordinary, sites) = coverage
            .entry((entry.owner.factory.id(), endpoint))
            .or_insert_with(|| (true, Vec::new()));
        *ordinary &= super::ordinary_rule(file, entry.call, entry.owner);
        if !path.contains('<')
            && entry
                .statement
                .parent()
                .is_some_and(|suite| super::application_setup(entry.owner.factory) == Some(suite))
        {
            sites.push(entry.site);
        }
    }
    let mut endpoints = LiteralEndpoints::new();
    for ((owner, name), (ordinary, sites)) in coverage {
        if ordinary && !sites.is_empty() {
            endpoints
                .entry(owner)
                .or_default()
                .insert(name.to_owned(), sites);
        }
    }
    endpoints
}

pub(in super::super) fn inspect<'tree>(
    file: &PythonBindings<'_, 'tree>,
    module: Node<'tree>,
    findings: &mut Vec<AgentFinding>,
) {
    let mut registry: HashMap<_, Vec<Entry<'_, '_>>> = HashMap::new();
    let mut reported = HashSet::new();
    let mut inspected = HashSet::new();
    let mut inspected_methodviews = HashSet::new();
    let mut stock_json_providers = HashMap::new();
    for node in descendants(module) {
        let entries = match node.kind() {
            "decorated_definition" => decorated(file, node),
            "expression_statement" => {
                let Some((call, owner)) = direct_registration(file, node) else {
                    continue;
                };
                methodview::inspect(file, call, owner, &mut inspected_methodviews, findings);
                direct_entry(file, node, call, owner).into_iter().collect()
            }
            _ => Vec::new(),
        };
        for entry in entries {
            methodview::inspect_function(
                file,
                entry.call,
                entry.owner,
                entry.function,
                &mut inspected_methodviews,
                findings,
            );
            if allows_dispatch(file, entry.call) && inspected.insert(entry.function.id()) {
                let app = super::serving_app(file, entry.call, entry.owner).map(|(app, _)| app);
                inspect_returns(
                    file,
                    entry.function,
                    entry.site,
                    app,
                    &mut stock_json_providers,
                    findings,
                );
            }
            let Some(endpoint) = entry.endpoint else {
                continue;
            };
            let Some((scope, _)) = scopes(entry.statement).next() else {
                continue;
            };
            let Some(suite) = entry.statement.parent() else {
                continue;
            };
            let key = (entry.owner.factory.id(), scope.id(), endpoint);
            let prior = registry.entry(key).or_default();
            if let Some(previous) = prior.iter().find(|previous| {
                previous.function != entry.function
                    && previous.statement.parent().is_some_and(|earlier| {
                        earlier == suite
                            || earlier.byte_range().contains(&entry.statement.start_byte())
                    })
            }) {
                if reported.insert((entry.function.id(), key)) {
                    findings.push(DUPLICATE_ENDPOINT.finding(
                        location(file.path, entry.site, file.source),
                        vec![location(file.path, previous.site, file.source)],
                    ));
                }
            }
            prior.push(entry);
        }
    }
}

pub(super) fn direct_routes<'tree>(
    file: &PythonBindings<'_, 'tree>,
    root: Node<'tree>,
) -> DirectRoutes<'tree> {
    let mut routes = DirectRoutes::new();
    for entry in descendants(root)
        .filter(|node| node.kind() == "expression_statement")
        .filter_map(|statement| direct(file, statement))
    {
        routes
            .entry(entry.function.id())
            .or_default()
            .push((entry.call, entry.owner));
    }
    routes
}

fn decorated<'source, 'tree>(
    file: &PythonBindings<'source, 'tree>,
    statement: Node<'tree>,
) -> Vec<Entry<'source, 'tree>> {
    let Some(function) = statement
        .child_by_field_name("definition")
        .filter(|node| node.kind() == "function_definition")
    else {
        return Vec::new();
    };
    route_decorators(file, function)
        .filter_map(|(site, call, owner)| {
            rule_path(file, call, owner)?;
            Some(Entry {
                statement,
                site,
                call,
                owner,
                endpoint: effective_endpoint(file, call, usize::MAX, function, owner, None),
                function,
            })
        })
        .collect()
}

fn direct_registration<'tree>(
    file: &PythonBindings<'_, 'tree>,
    statement: Node<'tree>,
) -> Option<(Node<'tree>, Owner<'tree>)> {
    let call = children(statement).find(|node| !node.is_extra() && node.kind() == "call")?;
    let ("add_url_rule", owner) = registration(file, call)? else {
        return None;
    };
    rule_path(file, call, owner)?;
    Some((call, owner))
}

fn direct<'source, 'tree>(
    file: &PythonBindings<'source, 'tree>,
    statement: Node<'tree>,
) -> Option<Entry<'source, 'tree>> {
    let (call, owner) = direct_registration(file, statement)?;
    direct_entry(file, statement, call, owner)
}

fn direct_entry<'source, 'tree>(
    file: &PythonBindings<'source, 'tree>,
    statement: Node<'tree>,
    call: Node<'tree>,
    owner: Owner<'tree>,
) -> Option<Entry<'source, 'tree>> {
    let Argument::Value(view) = argument_at(call, 2, "view_func", file.source)? else {
        return None;
    };
    let view = static_value(&file.bindings, view).0;
    let function = file.bindings.route_function(view)?;
    if let Some(wrapper) = function
        .parent()
        .filter(|node| node.kind() == "decorated_definition")
    {
        let total = children(wrapper)
            .filter(|part| part.kind() == "decorator")
            .count();
        if total != route_decorators(file, function).count() {
            return None;
        }
    }
    Some(Entry {
        statement,
        site: call,
        call,
        owner,
        endpoint: effective_endpoint(file, call, 1, function, owner, Some(view)),
        function,
    })
}

fn effective_endpoint<'source, 'tree>(
    file: &PythonBindings<'source, 'tree>,
    call: Node<'tree>,
    slot: usize,
    function: Node<'tree>,
    owner: Owner<'tree>,
    view: Option<Node<'tree>>,
) -> Option<&'source str> {
    let name = || {
        let binding = view.or_else(|| function.child_by_field_name("name"))?;
        if (view.is_some() || owner.blueprint)
            && file
                .bindings
                .writes_through_object_alias(binding, |target| {
                    super::super::flask::member(file, target)
                        .is_some_and(|(name, _)| name == "__name__")
                })
        {
            return None;
        }
        Some(text(function.child_by_field_name("name")?, file.source))
    };
    let endpoint = match argument_at(call, slot, "endpoint", file.source)? {
        Argument::Omitted => name()?,
        Argument::Value(value) => {
            let value = static_value(&file.bindings, value).0;
            if value.kind() == "none" {
                name()?
            } else {
                plain_string(value, file.source)?
            }
        }
    };
    // Blueprint endpoints are local names and Flask rejects dots in them.
    (!owner.blueprint || !endpoint.contains('.')).then_some(endpoint)
}

fn inspect_returns<'tree>(
    file: &PythonBindings<'_, 'tree>,
    function: Node<'tree>,
    registration: Node<'tree>,
    app: Option<Node<'tree>>,
    stock_json_providers: &mut HashMap<usize, bool>,
    findings: &mut Vec<AgentFinding>,
) {
    let Some(body) = function.child_by_field_name("body") else {
        return;
    };
    let mut stock_context = None;
    for statement in descendants(body).filter(|node| {
        node.kind() == "return_statement"
            && scopes(*node)
                .next()
                .is_some_and(|(_, scope)| scope == Scope::Function(function))
    }) {
        let Some(value) = children(statement).find(|node| !node.is_extra()) else {
            continue;
        };
        for rendered in response::html_bodies(file, value, statement, function, false) {
            let serialized = static_value(&file.bindings, rendered).0;
            if serialized.kind() != "call" {
                continue;
            }
            let mut provider = None;
            if !response::json_dump(file, serialized, app) {
                let Some(app) = app else { continue };
                if !response::context_json_dump(file, serialized)
                    || !*stock_context.get_or_insert_with(|| {
                        has_one_serving_app(file, function, app)
                            && *stock_json_providers
                                .entry(app.id())
                                .or_insert_with(|| response::stock_context_provider(file, app))
                    })
                    || !response::ordinary_app_context(file, function, serialized)
                {
                    continue;
                }
                provider = Some(app);
            }
            findings.push(
                JSON_TEXT.finding(
                    location(file.path, statement, file.source),
                    [registration, serialized]
                        .into_iter()
                        .chain(provider)
                        .filter(|node| node.start_position().row != statement.start_position().row)
                        .map(|node| location(file.path, node, file.source))
                        .collect(),
                ),
            );
            break;
        }
    }
}

fn has_one_serving_app<'tree>(
    file: &PythonBindings<'_, 'tree>,
    function: Node<'tree>,
    app: Node<'tree>,
) -> bool {
    let decorators: Vec<_> = route_decorators(file, function).collect();
    if function
        .parent()
        .filter(|node| node.kind() == "decorated_definition")
        .is_some_and(|statement| {
            children(statement)
                .filter(|node| node.kind() == "decorator")
                .count()
                != decorators.len()
        })
    {
        return false;
    }
    decorators
        .into_iter()
        .map(|(_, route, owner)| (route, owner))
        .chain(super::direct_routes(file, function))
        .filter(|(route, _)| allows_dispatch(file, *route))
        .all(|(route, owner)| {
            !owner.blueprint
                && super::serving_app(file, route, owner).is_some_and(|(owner, _)| owner == app)
        })
}
