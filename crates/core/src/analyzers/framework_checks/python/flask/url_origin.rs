mod configuration;

use tree_sitter::Node;

use super::super::arguments::{
    argument_at, integer_literal, literal_has_content, plain_string, static_value, Argument,
};
use super::super::{children, descendants, routes, scopes, text, unparenthesized, PythonBindings};
use super::{app_origin, imported, member};

pub(in crate::analyzers::framework_checks::python) use configuration::ServerPort;
pub(in crate::analyzers) const GENERATED_ORIGIN: &str = "flask.url_for.request_origin";

pub(in crate::analyzers::framework_checks::python) fn request_origin_registration<'a, 'tree>(
    file: &'a PythonBindings<'_, 'tree>,
    expression: Node<'tree>,
    apps: &[Node<'tree>],
) -> Option<&'a [Node<'tree>]> {
    if apps.is_empty() || expression.kind() != "call" {
        return None;
    }
    let call = generated_url(file, expression)?;
    let root = std::iter::successors(Some(expression), Node::parent)
        .last()
        .unwrap_or(expression);
    let endpoints = file
        .flask_literal_endpoints
        .get_or_init(|| routes::literal_endpoints(file, root));
    apps.iter().copied().find_map(|app| {
        if call.receiver.is_some_and(|receiver| receiver != app) {
            return None;
        }
        let registrations = endpoints.get(&app.id())?.get(call.endpoint)?.as_slice();
        (!fixed_origin(file, app, call.scheme) || changes_context(file, expression))
            .then_some(registrations)
    })
}

struct GeneratedUrl<'file, 'tree> {
    endpoint: &'file str,
    receiver: Option<Node<'tree>>,
    scheme: Option<&'file str>,
}

fn generated_url<'file, 'tree>(
    file: &PythonBindings<'file, 'tree>,
    call: Node<'tree>,
) -> Option<GeneratedUrl<'file, 'tree>> {
    let callee = unparenthesized(call.child_by_field_name("function")?);
    let receiver = if let Some(target) = imported(file, callee) {
        if !matches!(
            target.name.as_str(),
            "flask.url_for"
                | "flask.helpers.url_for"
                | "flask.current_app.url_for"
                | "flask.globals.current_app.url_for"
                | "flask.helpers.current_app.url_for"
        ) {
            return None;
        }
        None
    } else {
        let ("url_for", application) = member(file, callee)? else {
            return None;
        };
        Some(app_origin(file, application)?.0)
    };
    let Argument::Value(endpoint) = argument_at(call, 0, "endpoint", file.source)? else {
        return None;
    };
    let endpoint = plain_string(static_value(&file.bindings, endpoint).0, file.source)?;
    let endpoint = endpoint.strip_prefix('.').unwrap_or(endpoint);
    if let Argument::Value(method) = argument_at(call, usize::MAX, "_method", file.source)? {
        if static_value(&file.bindings, method).0.kind() != "none" {
            return None;
        }
    }
    let (scheme, specified_scheme) = match argument_at(call, usize::MAX, "_scheme", file.source)? {
        Argument::Omitted => (None, false),
        Argument::Value(value) => {
            let value = static_value(&file.bindings, value).0;
            (plain_string(value, file.source), value.kind() != "none")
        }
    };
    let can_be_external = match argument_at(call, usize::MAX, "_external", file.source)? {
        Argument::Omitted => specified_scheme,
        Argument::Value(value) => {
            let value = static_value(&file.bindings, value).0;
            match value.kind() {
                "none" => specified_scheme,
                _ => !is_falsy_literal(file, value),
            }
        }
    };
    can_be_external.then_some(GeneratedUrl {
        endpoint,
        receiver,
        scheme,
    })
}

fn is_falsy_literal(file: &PythonBindings<'_, '_>, value: Node<'_>) -> bool {
    match value.kind() {
        "false" => true,
        "integer" => integer_literal(value, file.source) == Some(0),
        "float" => text(value, file.source).replace('_', "").parse::<f64>() == Ok(0.0),
        "string" | "concatenated_string" => literal_has_content(value, file.source) == Some(false),
        "list" | "dictionary" | "tuple" => children(value).all(|part| part.is_extra()),
        _ => false,
    }
}

fn changes_context<'tree>(file: &PythonBindings<'_, 'tree>, expression: Node<'tree>) -> bool {
    let Some(scope) = scopes(expression).next() else {
        return false;
    };
    descendants(scope.0).any(|node| {
        node.kind() == "call"
            && node.end_byte() <= expression.start_byte()
            && scopes(node).next() == Some(scope)
            && node.child_by_field_name("function").is_some_and(|callee| {
                member(file, unparenthesized(callee)).is_some_and(|(name, object)| {
                    matches!(
                        name,
                        "test_request_context" | "request_context" | "app_context"
                    ) && app_origin(file, object).is_some()
                })
            })
    })
}

fn fixed_origin<'tree>(
    file: &PythonBindings<'_, 'tree>,
    app: Node<'tree>,
    scheme: Option<&str>,
) -> bool {
    let default_port = match scheme {
        Some("http") => 80,
        Some("https") => 443,
        _ => return false,
    };
    let mut ports = file.flask_server_ports.borrow_mut();
    ports
        .entry(app.id())
        .or_insert_with(|| configuration::server_port(file, app))
        .is_some_and(|port| match port {
            ServerPort::Stable => true,
            ServerPort::SchemeNormalized(port) => port == default_port,
        })
}
