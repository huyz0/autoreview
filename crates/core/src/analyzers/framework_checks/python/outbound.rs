mod shape;
mod validation;

pub(super) use shape::{controlled_redirect_target, message_url_operands};
pub(super) use validation::{has_fixed_allowlist, same_value};

use autoreview_dataflow::lower::python::StatementEffect;
use tree_sitter::Node;

use super::arguments::{argument_at, static_value, Argument};
use super::{descendants, flask, scopes, transport, unparenthesized, PythonBindings};

pub(super) const REQUEST_ORIGIN: &str = "requests.outbound.origin";
pub(super) const URLLIB_ORIGIN: &str = "urllib.outbound.origin";
pub(super) const OUTBOUND_PATH: &str = "python.http_outbound.path";

#[derive(Clone, Copy)]
pub(in crate::analyzers) struct OutboundSelection {
    pub requests: bool,
    pub urllib: bool,
    pub path: bool,
}

enum Client {
    Requests,
    UrlLib,
}

pub(super) fn effects<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
    selection: OutboundSelection,
) -> Vec<StatementEffect<'tree>> {
    let destination = || {
        let callee = unparenthesized(call.child_by_field_name("function")?);
        if selection.urllib {
            if let Some((keyword, accepts_object)) = urllib_slot(file, callee) {
                let Argument::Value(url) = argument_at(call, 0, keyword, file.source)? else {
                    return None;
                };
                let url = if accepts_object {
                    urllib_url(file, url)?
                } else {
                    unparenthesized(url)
                };
                return Some((Client::UrlLib, url));
            }
        }
        if !selection.requests {
            return None;
        }
        let method = request_method(file, callee)?;
        let (slot, name) = transport::request_url_slot(&method)?;
        let Argument::Value(url) = argument_at(call, slot, name, file.source)? else {
            return None;
        };
        Some((Client::Requests, unparenthesized(url)))
    };
    let Some((client, url)) = destination() else {
        return Vec::new();
    };
    let shape::UrlOperands { origin, path } = shape::url_operands(file, url, selection.path);
    let sink = match client {
        Client::Requests => REQUEST_ORIGIN,
        Client::UrlLib => URLLIB_ORIGIN,
    };
    let mut operands: Vec<_> = origin
        .into_iter()
        .map(|node| (node, sink))
        .chain(path.into_iter().map(|node| (node, OUTBOUND_PATH)))
        .collect();
    operands.sort_by_key(|(node, sink)| (node.start_byte(), *sink));
    operands.dedup();
    operands
        .into_iter()
        .filter(|(operand, _)| !validation::has_fixed_allowlist(file, *operand, call))
        .map(|(operand, sink)| StatementEffect {
            statement: call,
            operand,
            sink: Some(sink),
        })
        .collect()
}

fn urllib_slot<'tree>(
    file: &PythonBindings<'_, 'tree>,
    callee: Node<'tree>,
) -> Option<(&'static str, bool)> {
    if let Some(target) = flask::imported(file, callee) {
        return match target.name.as_str() {
            "urllib.request.urlopen" => Some(("url", true)),
            "urllib.request.urlretrieve" => Some(("url", false)),
            _ => None,
        };
    }
    let callee = static_value(&file.bindings, callee).0;
    let ("open", object) = flask::member(file, callee)? else {
        return None;
    };
    let (factory, _) = flask::call_origin(file, object, |_| false)?;
    let target = flask::imported(file, factory.child_by_field_name("function")?)?;
    matches!(
        target.name.as_str(),
        "urllib.request.OpenerDirector" | "urllib.request.build_opener"
    )
    .then_some(("fullurl", true))
}

fn urllib_url<'tree>(file: &PythonBindings<'_, 'tree>, url: Node<'tree>) -> Option<Node<'tree>> {
    let expression = unparenthesized(url);
    let resolved = static_value(&file.bindings, expression).0;
    let (candidate, attribute) = if let Some(("full_url", object)) = flask::member(file, resolved) {
        (object, true)
    } else {
        (expression, false)
    };
    let Some((factory, _)) = flask::call_origin(file, candidate, |_| true) else {
        return (!attribute).then_some(expression);
    };
    if !factory
        .child_by_field_name("function")
        .and_then(|callee| flask::imported(file, callee))
        .is_some_and(|target| target.name == "urllib.request.Request")
    {
        return (!attribute).then_some(expression);
    }
    // The same Request must reach urlopen. Project only its URL, and require
    // the destination fields to have remained untouched.
    flask::call_origin(file, candidate, |target| {
        flask::member(file, target).is_some_and(|(field, _)| {
            matches!(
                field,
                "data"
                    | "headers"
                    | "unredirected_hdrs"
                    | "method"
                    | "origin_req_host"
                    | "unverifiable"
            )
        })
    })?;
    let at = if attribute { resolved } else { expression };
    if request_changes_destination(file, factory, at) {
        return None;
    }
    let Argument::Value(url) = argument_at(factory, 0, "url", file.source)? else {
        return None;
    };
    Some(unparenthesized(url))
}

fn request_changes_destination<'tree>(
    file: &PythonBindings<'_, 'tree>,
    factory: Node<'tree>,
    at: Node<'tree>,
) -> bool {
    let Some(scope) = scopes(at).next() else {
        return true;
    };
    if scopes(factory).next() != Some(scope) {
        return true;
    }
    descendants(scope.0).any(|node| {
        if node.kind() != "call"
            || node.start_byte() < factory.end_byte()
            || node.end_byte() > at.start_byte()
            || scopes(node).next() != Some(scope)
        {
            return false;
        }
        let member = node
            .child_by_field_name("function")
            .and_then(|callee| flask::member(file, unparenthesized(callee)));
        member.is_some_and(|(method, receiver)| {
            matches!(method, "set_proxy" | "set_full_url")
                && flask::call_origin(file, receiver, |_| true)
                    .is_some_and(|(origin, _)| origin == factory)
        })
    })
}

fn request_method<'tree>(file: &PythonBindings<'_, 'tree>, callee: Node<'tree>) -> Option<String> {
    if let Some(target) = flask::imported(file, callee) {
        let method = transport::requests_method(&target.name)?;
        transport::request_url_slot(method)?;
        return Some(method.to_owned());
    }
    let callee = static_value(&file.bindings, callee).0;
    let (method, receiver) = flask::member(file, callee)?;
    transport::request_url_slot(method)?;
    let (factory, _) = flask::call_origin(file, receiver, |target| {
        flask::member(file, target).is_some_and(|(field, _)| {
            matches!(
                field,
                "auth" | "cert" | "cookies" | "headers" | "proxies" | "verify"
            )
        })
    })?;
    let target = flask::imported(file, factory.child_by_field_name("function")?)?;
    transport::session_factory(&target.name).then(|| method.to_owned())
}
