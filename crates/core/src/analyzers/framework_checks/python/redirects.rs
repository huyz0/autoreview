mod guard;
mod mutations;

use autoreview_dataflow::lower::python::StatementEffect;
use tree_sitter::Node;

use super::arguments::{argument_at, integer_literal, plain_string, static_value, Argument};
use super::{children, flask, outbound, unparenthesized, PythonBindings};

pub(super) const FLASK_LOCATION: &str = "flask.response.redirect_location";
pub(super) const DJANGO_LOCATION: &str = "django.response.redirect_location";

#[derive(Clone, Copy, PartialEq)]
enum Framework {
    Flask,
    Django,
}

struct Response<'tree> {
    location: Option<Node<'tree>>,
    redirects: bool,
}

pub(super) fn effects<'tree>(
    file: &PythonBindings<'_, 'tree>,
    statement: Node<'tree>,
    flask: bool,
) -> Vec<StatementEffect<'tree>> {
    let framework = if flask {
        Framework::Flask
    } else {
        Framework::Django
    };
    let sink = if flask {
        FLASK_LOCATION
    } else {
        DJANGO_LOCATION
    };
    let mut pending: Vec<_> = children(statement)
        .filter(|part| !part.is_extra())
        .collect();
    let mut effects = Vec::new();
    while let Some(value) = pending.pop() {
        let projected = file
            .bindings
            .private_expression(value, statement.end_byte());
        if let Some(branches) = projected.filter(|node| node.kind() == "conditional_expression") {
            pending.extend(
                children(branches)
                    .filter(|part| !part.is_extra())
                    .step_by(2),
            );
            continue;
        }
        let Some(Response {
            location: Some(destination),
            redirects: true,
        }) = response(
            file,
            projected.unwrap_or(value),
            statement,
            framework,
            &mut effects,
        )
        else {
            continue;
        };
        if !outbound::controlled_redirect_target(file, destination)
            && !outbound::has_fixed_allowlist(file, destination, statement)
            && !(framework == Framework::Django && guard::validated(file, destination, statement))
        {
            effects.push(StatementEffect {
                statement,
                operand: destination,
                sink: Some(sink),
            });
        }
    }
    effects
}

fn response<'tree>(
    file: &PythonBindings<'_, 'tree>,
    value: Node<'tree>,
    statement: Node<'tree>,
    framework: Framework,
    effects: &mut Vec<StatementEffect<'tree>>,
) -> Option<Response<'tree>> {
    if framework == Framework::Flask && matches!(value.kind(), "tuple" | "expression_list") {
        let parts: Vec<_> = children(value).filter(|part| !part.is_extra()).collect();
        let (body, status, headers) = match parts.as_slice() {
            [body, second] => {
                if let Some(status) = redirect_status(file, *second) {
                    (*body, status, None)
                } else {
                    (*body, None, Some(*second))
                }
            }
            [body, status, headers] => (
                *body,
                redirect_status(file, *status).unwrap_or(Some(true)),
                Some(*headers),
            ),
            _ => return None,
        };
        if body.kind() == "list_splat" {
            return None;
        }
        let original = returned_object(file, body, statement, framework, effects);
        let location = match headers {
            Some(headers) => header_location(file, headers, statement.end_byte())?,
            None => None,
        };
        return Some(Response {
            location: location.or_else(|| original.as_ref()?.location),
            redirects: status
                .or_else(|| Some(original?.redirects))
                .unwrap_or(false),
        });
    }
    returned_object(file, value, statement, framework, effects)
}

fn returned_object<'tree>(
    file: &PythonBindings<'_, 'tree>,
    value: Node<'tree>,
    statement: Node<'tree>,
    framework: Framework,
    effects: &mut Vec<StatementEffect<'tree>>,
) -> Option<Response<'tree>> {
    if let Some(call) = file
        .bindings
        .private_expression(value, statement.end_byte())
    {
        return constructed(file, call, statement, framework);
    }
    let (call, _) = flask::call_origin(file, value, |_| true)?;
    let mut response = constructed(file, call, statement, framework)?;
    let modeled = mutations::apply(file, call, value, statement, framework, &mut response)?;
    effects.extend(modeled);
    Some(response)
}

fn constructed<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
    statement: Node<'tree>,
    framework: Framework,
) -> Option<Response<'tree>> {
    if call.kind() != "call" {
        return None;
    }
    let callee = unparenthesized(call.child_by_field_name("function")?);
    let imported = flask::imported(file, callee);
    let target = imported.as_ref().map(|symbol| symbol.name.as_str());
    let (keyword, status) = match (framework, target) {
        (
            Framework::Flask,
            Some("flask.redirect" | "flask.helpers.redirect" | "werkzeug.utils.redirect"),
        ) => {
            if target == Some("werkzeug.utils.redirect")
                && !matches!(
                    argument_at(call, 2, "Response", file.source)?,
                    Argument::Omitted
                )
            {
                return None;
            }
            ("location", status_argument(file, call, 1, "code", true)?)
        }
        (
            Framework::Flask,
            Some("flask.current_app.redirect" | "flask.globals.current_app.redirect"),
        ) => ("location", status_argument(file, call, 1, "code", true)?),
        (
            Framework::Flask,
            Some(
                "flask.Response"
                | "flask.wrappers.Response"
                | "werkzeug.wrappers.Response"
                | "werkzeug.wrappers.response.Response",
            ),
        ) => {
            let location = match argument_at(call, 2, "headers", file.source)? {
                Argument::Value(headers) => header_location(file, headers, statement.end_byte())?,
                Argument::Omitted => None,
            };
            return Some(Response {
                location,
                redirects: status_argument(file, call, 1, "status", false)?,
            });
        }
        (Framework::Flask, None) => {
            let ("redirect", receiver) = flask::member(file, callee)? else {
                return None;
            };
            flask::app_origin(file, receiver)?;
            ("location", status_argument(file, call, 1, "code", true)?)
        }
        (Framework::Django, Some("django.shortcuts.redirect")) => ("to", true),
        (
            Framework::Django,
            Some(
                "django.http.HttpResponseRedirect"
                | "django.http.response.HttpResponseRedirect"
                | "django.http.HttpResponsePermanentRedirect"
                | "django.http.response.HttpResponsePermanentRedirect",
            ),
        ) => (
            "redirect_to",
            status_argument(file, call, usize::MAX, "status", true)?,
        ),
        (
            Framework::Django,
            Some("django.http.HttpResponse" | "django.http.response.HttpResponse"),
        ) => {
            let location = match argument_at(call, 5, "headers", file.source)? {
                Argument::Value(headers) => header_location(file, headers, statement.end_byte())?,
                Argument::Omitted => None,
            };
            return Some(Response {
                location,
                redirects: status_argument(file, call, 2, "status", false)?,
            });
        }
        _ => return None,
    };
    let Argument::Value(location) = argument_at(call, 0, keyword, file.source)? else {
        return None;
    };
    Some(Response {
        location: Some(location),
        redirects: status,
    })
}

fn status_argument<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
    position: usize,
    keyword: &str,
    default: bool,
) -> Option<bool> {
    match argument_at(call, position, keyword, file.source)? {
        Argument::Omitted => Some(default),
        Argument::Value(value) => Some(
            redirect_status(file, value)
                .unwrap_or(Some(true))
                .unwrap_or(default),
        ),
    }
}

fn redirect_status<'tree>(
    file: &PythonBindings<'_, 'tree>,
    value: Node<'tree>,
) -> Option<Option<bool>> {
    let value = static_value(&file.bindings, value).0;
    if value.kind() == "none" {
        return Some(None);
    }
    if let Some(code) = integer_literal(value, file.source).or_else(|| {
        plain_string(value, file.source)?
            .split_ascii_whitespace()
            .next()?
            .parse()
            .ok()
    }) {
        return Some(Some(matches!(code, 301 | 302 | 303 | 307 | 308)));
    }
    let member = flask::imported(file, value)?;
    let status = member.name.strip_prefix("http.HTTPStatus.")?;
    Some(Some(matches!(
        status,
        "MOVED_PERMANENTLY" | "FOUND" | "SEE_OTHER" | "TEMPORARY_REDIRECT" | "PERMANENT_REDIRECT"
    )))
}

fn header_location<'tree>(
    file: &PythonBindings<'_, 'tree>,
    headers: Node<'tree>,
    until: usize,
) -> Option<Option<Node<'tree>>> {
    let headers = file.bindings.private_expression(headers, until)?;
    if headers.kind() == "none" {
        return Some(None);
    }
    let mut location = None;
    for entry in children(headers).filter(|part| !part.is_extra()) {
        let (key, value) = match headers.kind() {
            "dictionary" => (
                entry.child_by_field_name("key")?,
                entry.child_by_field_name("value")?,
            ),
            "list" | "tuple" if matches!(entry.kind(), "list" | "tuple") => {
                let mut parts = children(entry).filter(|part| !part.is_extra());
                let pair = (parts.next()?, parts.next()?);
                if parts.next().is_some() {
                    return None;
                }
                pair
            }
            _ => return None,
        };
        let key = static_value(&file.bindings, key).0;
        if plain_string(key, file.source)?.eq_ignore_ascii_case("Location")
            && location.replace(value).is_some()
        {
            return None;
        }
    }
    matches!(headers.kind(), "dictionary" | "list" | "tuple").then_some(location)
}
