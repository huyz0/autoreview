mod cookie_policy;
mod csrf_policy;

pub(in crate::analyzers) use csrf_policy::CSRF_POLICY;
pub use csrf_policy::run_pyramid_csrf_policy;

pub(in crate::analyzers) use cookie_policy::COOKIE_POLICY;
pub use cookie_policy::run_pyramid_cookie_policy;

use autoreview_dataflow::lower::python::{CallModel, StatementEffect};
use tree_sitter::Node;

use super::arguments::{argument_at, plain_string, static_value, Argument};
use super::bindings::Target;
use super::responses::escaped_html_text;
use super::{
    children, descendants, location, parameter_name, scopes, text, unparenthesized, AgentFinding,
    PythonBindings, Rule, Scope,
};

pub(super) const SECURE: Rule = Rule {
    id: "python-pyramid-auth-ticket-without-secure",
    category: "security",
    subcategories: &["authentication.session"],
    title: "Pyramid authentication ticket lacks the Secure flag",
    message: "Set secure=True on the authentication ticket and use HTTPS so browsers send it only over a secure connection.",
    reference: "https://docs.pylonsproject.org/projects/pyramid/en/latest/api/authentication.html",
};

pub(super) const HTTP_ONLY: Rule = Rule {
    id: "python-pyramid-auth-ticket-without-httponly",
    title: "Pyramid authentication ticket lacks the HttpOnly flag",
    message: "Set http_only=True on the authentication ticket to prevent client-side scripts from reading it.",
    ..SECURE
};

pub(super) fn inspect_ticket<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
    target: &Target<'tree>,
    findings: &mut Vec<AgentFinding>,
) {
    let (secure, http_only) = match target.name.as_str() {
        "pyramid.authentication.AuthTktAuthenticationPolicy" => (3, 9),
        "pyramid.authentication.AuthTktCookieHelper" => (2, 7),
        _ => return,
    };
    if !matches!(
        argument_at(call, usize::MAX, "httponly", file.source),
        Some(Argument::Omitted)
    ) || !matches!(
        argument_at(call, 0, "secret", file.source),
        Some(Argument::Value(_))
    ) {
        return;
    }
    for (rule, position, setting, cwe) in [
        (&SECURE, secure, "secure", "CWE-614"),
        (&HTTP_ONLY, http_only, "http_only", "CWE-1004"),
    ] {
        let evidence = match argument_at(call, position, setting, file.source) {
            Some(Argument::Omitted) => Vec::new(),
            Some(Argument::Value(argument)) => {
                let (value, aliases) = static_value(&file.bindings, argument);
                if value.kind() != "false" {
                    continue;
                }
                std::iter::once(argument).chain(aliases).collect()
            }
            None => continue,
        };
        let mut anchor = location(file.path, call, file.source);
        anchor.snippet = format!("Authentication ticket constructed without {setting}");
        let related = evidence
            .into_iter()
            .chain(target.import)
            .map(|node| {
                let mut related = location(file.path, node, file.source);
                related.snippet = format!("Evidence for the ticket's effective {setting} setting");
                related
            })
            .collect();
        let mut finding = rule.finding(anchor, related);
        if let Some(meta) = &mut finding.meta {
            meta.insert("cwe".into(), serde_json::json!([cwe]));
        }
        findings.push(finding);
    }
}

pub(super) fn requests<'file, 'tree>(
    file: &PythonBindings<'file, 'tree>,
    function: Node<'tree>,
) -> Vec<(&'file str, Node<'tree>)> {
    let Some(parameters) = function.child_by_field_name("parameters") else {
        return Vec::new();
    };
    let mut sources: Vec<_> = children(parameters)
        .filter_map(|parameter| {
            let name = parameter_name(parameter)?;
            let annotation = parameter.child_by_field_name("type")?;
            let typ = children(annotation).find(|node| !node.is_extra())?;
            (file.resolve(typ).as_deref() == Some("pyramid.request.Request"))
                .then(|| (text(name, file.source), annotation))
        })
        .collect();
    let decorated = function.parent().filter(|parent| {
        parent.kind() == "decorated_definition"
            && parent
                .parent()
                .is_some_and(|module| module.kind() == "module")
    });
    if let Some(decorator) = decorated.into_iter().flat_map(children).find(|node| {
        node.kind() == "decorator"
            && children(*node)
                .find(|node| node.kind() == "call")
                .is_some_and(|call| {
                    call.child_by_field_name("function")
                        .and_then(|callee| file.bindings.resolve_aliases(callee))
                        .filter(|target| {
                            !super::calls::local_module(file.project, file.path, &target.name)
                        })
                        .is_some_and(|target| target.name == "pyramid.view.view_config")
                })
    }) {
        let positional: Option<Vec<_>> = children(parameters)
            .filter(|node| !node.is_extra())
            .take_while(|node| node.kind() != "keyword_separator")
            .filter(|node| node.kind() != "positional_separator")
            .map(parameter_name)
            .collect();
        let parameter = match positional.as_deref() {
            Some([name] | [_, name]) => Some(text(*name, file.source)),
            _ => None,
        };
        if let Some(name) = parameter {
            sources.push((name, decorator));
        }
    }
    sources
}

pub(super) fn request_input<'tree>(
    file: &PythonBindings<'_, 'tree>,
    expression: Node<'tree>,
    function: Node<'tree>,
    requests: &[&str],
) -> Option<String> {
    let attribute = text(expression.child_by_field_name("attribute")?, file.source);
    if !matches!(
        attribute,
        "GET"
            | "POST"
            | "params"
            | "matchdict"
            | "headers"
            | "cookies"
            | "body"
            | "text"
            | "json"
            | "json_body"
            | "query_string"
            | "path"
            | "path_info"
            | "url"
    ) {
        return None;
    }
    let receiver = expression.child_by_field_name("object")?;
    let name = request_value(file, receiver, function)?;
    requests.contains(&name).then(|| parameter_marker(name))
}

pub(in crate::analyzers) fn parameter_marker(name: &str) -> String {
    format!("#python:pyramid-request:{name}")
}

pub(super) fn response_model<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
    target: &str,
) -> Option<CallModel> {
    if !matches!(
        target,
        "pyramid.request.Response"
            | "pyramid.response.Response"
            | "webob.Response"
            | "webob.response.Response"
    ) {
        return None;
    }
    let Argument::Value(body) = argument_at(call, 0, "body", file.source)? else {
        return None;
    };
    let safe_type = matches!(
        argument_at(call, 4, "content_type", file.source)?,
        Argument::Value(media) if non_html_type(file, media)
    );
    if !safe_type && !escaped_html_text(file, body) {
        return None;
    }
    let arguments = call.child_by_field_name("arguments")?;
    let index = children(arguments)
        .filter(|arg| !arg.is_extra())
        .position(|arg| {
            arg == body
                || arg.child_by_field_name("value") == Some(body)
                    && arg.kind() == "keyword_argument"
        })?;
    Some(CallModel {
        bound_arguments: vec![index],
        ..CallModel::default()
    })
}

pub(super) fn response_write<'tree>(
    file: &PythonBindings<'_, 'tree>,
    statement: Node<'tree>,
    function: Node<'tree>,
    requests: &[&str],
) -> Option<StatementEffect<'tree>> {
    let (field, response, operand) = assignment(file, statement)?;
    let request = response_owner(file, response, function)?;
    if !requests.contains(&request) {
        return None;
    }
    let body = match field {
        "content_type" => false,
        "body" if !known_text(file, operand) => true,
        "text" | "ubody" | "unicode_body" => true,
        _ => return None,
    };
    let sink = (body
        && !escaped_html_text(file, operand)
        && !same_suite_non_html(file, statement, function, request))
    .then_some("pyramid.request.response.html_body");
    Some(StatementEffect {
        statement,
        operand,
        sink,
    })
}

fn same_suite_non_html<'tree>(
    file: &PythonBindings<'_, 'tree>,
    statement: Node<'tree>,
    function: Node<'tree>,
    request: &str,
) -> bool {
    let Some(body) = function.child_by_field_name("body") else {
        return false;
    };
    let mut settings = descendants(body).filter_map(|node| {
        let (field, receiver, value) = assignment(file, node)?;
        (field == "content_type" && response_owner(file, receiver, function) == Some(request))
            .then_some((node, value))
    });
    settings.next().is_some_and(|(setting, value)| {
        setting.parent() == statement.parent()
            && setting.end_byte() <= statement.start_byte()
            && non_html_type(file, value)
    }) && settings.next().is_none()
}

fn assignment<'file, 'tree>(
    file: &PythonBindings<'file, 'tree>,
    statement: Node<'tree>,
) -> Option<(&'file str, Node<'tree>, Node<'tree>)> {
    if statement.kind() != "expression_statement" {
        return None;
    }
    let assignment = children(statement).find(|node| !node.is_extra())?;
    if assignment.kind() != "assignment" {
        return None;
    }
    let lhs = assignment.child_by_field_name("left")?;
    let field = text(lhs.child_by_field_name("attribute")?, file.source);
    let receiver = lhs.child_by_field_name("object")?;
    Some((field, receiver, assignment.child_by_field_name("right")?))
}

fn response_owner<'file, 'tree>(
    file: &PythonBindings<'file, 'tree>,
    expression: Node<'tree>,
    function: Node<'tree>,
) -> Option<&'file str> {
    if scopes(expression).next()?.1 != Scope::Function(function) {
        return None;
    }
    let mut response = unparenthesized(expression);
    while let Some((initializer, _)) = file.bindings.value_with_member_writes(response, |write| {
        response_field_owner(file, write).is_some()
    }) {
        response = initializer;
    }
    (text(response.child_by_field_name("attribute")?, file.source) == "response").then_some(())?;
    request_value(file, response.child_by_field_name("object")?, function)
}

fn request_value<'file, 'tree>(
    file: &PythonBindings<'file, 'tree>,
    expression: Node<'tree>,
    function: Node<'tree>,
) -> Option<&'file str> {
    file.unchanged_parameter_with_writes(expression, function, |write| {
        response_field_owner(file, write)
            .is_some_and(|owner| text_at(file, owner, "attribute") == Some("response"))
    })
}

fn response_field_owner<'tree>(
    file: &PythonBindings<'_, 'tree>,
    target: Node<'tree>,
) -> Option<Node<'tree>> {
    matches!(
        text_at(file, target, "attribute")?,
        "body" | "text" | "ubody" | "unicode_body" | "content_type"
    )
    .then(|| target.child_by_field_name("object"))?
}

fn non_html_type<'tree>(file: &PythonBindings<'_, 'tree>, value: Node<'tree>) -> bool {
    let (value, _) = static_value(&file.bindings, value);
    plain_string(value, file.source).is_some_and(|media| {
        let media = media
            .split(';')
            .next()
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        matches!(media.as_str(), "text/plain" | "application/json")
            || (media.starts_with("application/") && media.ends_with("+json"))
    })
}

fn known_text<'tree>(file: &PythonBindings<'_, 'tree>, value: Node<'tree>) -> bool {
    let (value, _) = static_value(&file.bindings, value);
    let value = unparenthesized(value);
    if matches!(value.kind(), "string" | "concatenated_string") {
        return literal_text(file, value);
    }
    if let Some(callee) = value.child_by_field_name("function") {
        if text_at(file, callee, "attribute") == Some("format") {
            return callee
                .child_by_field_name("object")
                .is_some_and(|receiver| {
                    literal_text(file, static_value(&file.bindings, receiver).0)
                });
        }
    }
    false
}

fn literal_text(file: &PythonBindings<'_, '_>, node: Node<'_>) -> bool {
    match node.kind() {
        "string" => children(node)
            .find(|child| child.kind() == "string_start")
            .is_some_and(|start| !text(start, file.source).starts_with(['b', 'B'])),
        "concatenated_string" => children(node)
            .filter(|child| !child.is_extra())
            .all(|child| literal_text(file, child)),
        _ => false,
    }
}

fn text_at<'file>(
    file: &PythonBindings<'file, '_>,
    node: Node<'_>,
    key: &str,
) -> Option<&'file str> {
    node.child_by_field_name(key)
        .map(|child| text(child, file.source))
}
