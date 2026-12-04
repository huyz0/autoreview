use std::collections::HashMap;

use autoreview_dataflow::lower::python::{CallModel, StatementEffect};
use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::arguments::{argument_at, plain_string, Argument};
use super::{
    calls, children, location, scopes, text, unparenthesized, PythonBindings, Rule, Scope,
};

pub(super) const DJANGO_MANUAL_JSON_RESPONSE: Rule = Rule {
    id: "django-manual-json-response",
    category: "maintainability",
    subcategories: &["framework.api-usage"],
    title: "Django response manually serializes a JSON body",
    message: "Consider JsonResponse for this JSON endpoint. Preserve the status, headers, and serialization behavior.",
    reference: "https://docs.djangoproject.com/en/stable/ref/request-response/#jsonresponse-objects",
};

pub(super) fn django_manual_json<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
) -> Option<AgentFinding> {
    let constructor = file
        .bindings
        .resolve_aliases(call.child_by_field_name("function")?)?;
    if constructor.import.is_none()
        || !matches!(
            constructor.name.as_str(),
            "django.http.HttpResponse" | "django.http.response.HttpResponse"
        )
        || calls::local_module(file.project, file.path, &constructor.name)
    {
        return None;
    }
    let (content_type, header) = django_content_type(file, call)?;
    if !literal_value(file, content_type)?
        .split(';')
        .next()?
        .trim()
        .eq_ignore_ascii_case("application/json")
    {
        return None;
    }
    let Argument::Value(body) = argument_at(call, 0, "content", file.source)? else {
        return None;
    };
    let (producer, _) = file.bindings.call_origin(body)?;
    let serializer = file
        .bindings
        .resolve_aliases(producer.child_by_field_name("function")?)?;
    if serializer.import.is_none()
        || serializer.name != "json.dumps"
        || calls::local_module(file.project, file.path, &serializer.name)
    {
        return None;
    }
    let mut anchor = location(file.path, producer, file.source);
    anchor.snippet = "JSON body serialized for Django HttpResponse".into();
    let mut response = location(file.path, call, file.source);
    response.snippet = "Django HttpResponse with application/json".into();
    let mut related = vec![response];
    if let Some(header) =
        header.filter(|value| value.start_position().row != call.start_position().row)
    {
        let mut media = location(file.path, header, file.source);
        media.snippet = "Content-Type declared in Django response headers".into();
        related.push(media);
    }
    Some(DJANGO_MANUAL_JSON_RESPONSE.finding(anchor, related))
}

fn django_content_type<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
) -> Option<(Node<'tree>, Option<Node<'tree>>)> {
    let explicit = match argument_at(call, 1, "content_type", file.source)? {
        Argument::Value(value) if unparenthesized(value).kind() != "none" => Some(value),
        _ => None,
    };
    let header = match argument_at(call, 5, "headers", file.source)? {
        Argument::Value(value) if unparenthesized(value).kind() != "none" => {
            let headers = dictionary(file, value, call.end_byte())
                .or_else(|| same_name_django_headers(file, value, call))?;
            let mut content_types = headers
                .into_iter()
                .filter(|(key, _)| key.eq_ignore_ascii_case("content-type"));
            let header = content_types.next().map(|(_, value)| value);
            if content_types.next().is_some() {
                return None;
            }
            header
        }
        _ => None,
    };
    // Django rejects a non-None content_type when the headers already define it.
    match (explicit, header) {
        (Some(value), None) => Some((value, None)),
        (None, Some(value)) => Some((value, Some(value))),
        _ => None,
    }
}

fn same_name_django_headers<'file, 'tree>(
    file: &PythonBindings<'file, 'tree>,
    argument: Node<'tree>,
    call: Node<'tree>,
) -> Option<HashMap<&'file str, Node<'tree>>> {
    let keyword = argument.parent()?;
    let reference = unparenthesized(argument);
    if keyword.kind() != "keyword_argument"
        || keyword.child_by_field_name("value") != Some(argument)
        || reference.kind() != "identifier"
        || text(reference, file.source) != text(keyword.child_by_field_name("name")?, file.source)
    {
        return None;
    }
    let (scope, Scope::Function(_)) = scopes(reference).next()? else {
        return None;
    };
    if super::files::may_access_locals_indirectly(scope, &file.bindings) {
        return None;
    }
    // The keyword label in headers=headers cannot read or mutate the local.
    let (value, declaration) = file
        .bindings
        .preceding_assignment(reference, call.end_byte())?;
    if declaration.parent() != Some(scope) {
        return None;
    }
    let assignment = children(declaration).find(|part| !part.is_extra())?;
    let name = assignment.child_by_field_name("left")?;
    if name.kind() != "identifier" || text(name, file.source) != text(reference, file.source) {
        return None;
    }
    dictionary(file, value, call.end_byte())
}

pub(super) fn sinks<'tree>(
    file: &PythonBindings<'_, 'tree>,
    statement: Node<'tree>,
) -> Vec<StatementEffect<'tree>> {
    let mut sinks = Vec::new();
    let mut pending: Vec<_> = children(statement)
        .filter(|part| !part.is_extra())
        .collect();
    while let Some(value) = pending.pop() {
        let Some(value) = file
            .bindings
            .private_expression(value, statement.end_byte())
        else {
            continue;
        };
        if value.kind() == "conditional_expression" {
            pending.extend(children(value).filter(|node| !node.is_extra()).step_by(2));
        } else if let Some(operand) = response_body(file, value, statement.end_byte()) {
            if !escaped_html_text(file, operand) {
                sinks.push(StatementEffect {
                    statement,
                    operand,
                    sink: Some("aws.lambda.proxy_response.html_body"),
                });
            }
        }
    }
    sinks
}

pub(super) fn django_response_model<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
    target: &str,
) -> Option<CallModel> {
    let class = target.strip_prefix("django.http.")?;
    let class = class.strip_prefix("response.").unwrap_or(class);
    if !matches!(
        class,
        "HttpResponse"
            | "HttpResponseBadRequest"
            | "HttpResponseForbidden"
            | "HttpResponseNotFound"
            | "HttpResponseGone"
            | "HttpResponseServerError"
    ) {
        return None;
    }
    let Argument::Value(body) = argument_at(call, 0, "content", file.source)? else {
        return None;
    };
    let safe_type = |value| {
        literal_value(file, value).is_some_and(|value| {
            let mime = value.split(';').next().unwrap_or_default().trim();
            matches!(
                mime.to_ascii_lowercase().as_str(),
                "text/plain" | "application/json"
            )
        })
    };
    let explicit_safe_type = match argument_at(call, 1, "content_type", file.source)? {
        Argument::Value(value) if value.kind() != "none" => safe_type(value),
        _ => {
            if let Argument::Value(map) = argument_at(call, 5, "headers", file.source)? {
                dictionary(file, map, call.end_byte()).is_some_and(|headers| {
                    let mut content_types = headers
                        .into_iter()
                        .filter(|(key, _)| key.eq_ignore_ascii_case("content-type"));
                    content_types
                        .next()
                        .is_some_and(|(_, value)| safe_type(value))
                        && content_types.next().is_none()
                })
            } else {
                false
            }
        }
    };
    if !explicit_safe_type && !escaped_html_text(file, body) {
        return None;
    }
    let operands = call.child_by_field_name("arguments")?;
    let index = children(operands)
        .filter(|arg| !arg.is_extra())
        .position(|argument| {
            argument == body
                || (argument.kind() == "keyword_argument"
                    && argument.child_by_field_name("value") == Some(body))
        })?;
    Some(CallModel {
        bound_arguments: vec![index],
        ..CallModel::default()
    })
}

fn response_body<'tree>(
    file: &PythonBindings<'_, 'tree>,
    value: Node<'tree>,
    until: usize,
) -> Option<Node<'tree>> {
    let fields = dictionary(file, value, until)?;
    fields.get("statusCode")?;
    let body = unparenthesized(*fields.get("body")?);
    let mut html = false;
    for (key, multiple) in [("headers", false), ("multiValueHeaders", true)] {
        let Some(headers) = fields.get(key) else {
            continue;
        };
        let headers = dictionary(file, *headers, until)?;
        for (name, value) in headers {
            if !name.eq_ignore_ascii_case("content-type") {
                continue;
            }
            let values: Vec<_> = if multiple {
                let value = file.bindings.private_expression(value, until)?;
                if !matches!(value.kind(), "list" | "tuple") {
                    return None;
                }
                children(value).filter(|part| !part.is_extra()).collect()
            } else {
                vec![value]
            };
            for value in values {
                let media = literal_value(file, value)?.split(';').next()?.trim();
                if !(media.eq_ignore_ascii_case("text/html")
                    || media.eq_ignore_ascii_case("application/xhtml+xml"))
                {
                    return None;
                }
                html = true;
            }
        }
    }
    html.then_some(body)
}

fn dictionary<'file, 'tree>(
    file: &PythonBindings<'file, 'tree>,
    value: Node<'tree>,
    until: usize,
) -> Option<HashMap<&'file str, Node<'tree>>> {
    let dictionary = file.bindings.private_expression(value, until)?;
    let mut fields = HashMap::new();
    match dictionary.kind() {
        "dictionary" => {
            for entry in children(dictionary).filter(|node| !node.is_extra()) {
                let key = plain_string(entry.child_by_field_name("key")?, file.source)?;
                let value = entry.child_by_field_name("value")?;
                if fields.insert(key, value).is_some() {
                    return None;
                }
            }
        }
        "call" => {
            let target = file.resolve(dictionary.child_by_field_name("function")?)?;
            if !matches!(target.as_str(), "dict" | "builtins.dict") {
                return None;
            }
            let args = dictionary.child_by_field_name("arguments")?;
            for entry in children(args).filter(|node| !node.is_extra()) {
                let key = text(entry.child_by_field_name("name")?, file.source);
                let value = entry.child_by_field_name("value")?;
                if entry.kind() != "keyword_argument" || fields.insert(key, value).is_some() {
                    return None;
                }
            }
        }
        _ => return None,
    }
    Some(fields)
}

fn literal_value<'file, 'tree>(
    file: &PythonBindings<'file, 'tree>,
    value: Node<'tree>,
) -> Option<&'file str> {
    let mut node = unparenthesized(value);
    while node.kind() == "identifier" {
        node = file.bindings.value_with_module_scope(node)?.0;
    }
    plain_string(node, file.source)
}

pub(super) fn escaped_html_text<'tree>(
    file: &PythonBindings<'_, 'tree>,
    body: Node<'tree>,
) -> bool {
    let mut pending = vec![body];
    // A chain of reused string fragments can otherwise expand exponentially.
    for _ in 0..128 {
        let Some(node) = pending.pop().map(unparenthesized) else {
            return true;
        };
        match node.kind() {
            "identifier" => {
                let Some((value, _)) = file.bindings.value(node) else {
                    return false;
                };
                pending.push(value);
            }
            "call" => {
                let target = node
                    .child_by_field_name("function")
                    .and_then(|name| file.resolve(name));
                let keyword = if target.as_deref() == Some("django.utils.html.escape") {
                    "text"
                } else {
                    "s"
                };
                if !matches!(
                    target.as_deref(),
                    Some("html.escape" | "markupsafe.escape" | "django.utils.html.escape")
                ) || !matches!(
                    argument_at(node, 0, keyword, file.source),
                    Some(Argument::Value(_))
                ) {
                    return false;
                }
            }
            "binary_operator"
                if node
                    .child_by_field_name("operator")
                    .is_some_and(|operator| operator.kind() == "+") =>
            {
                pending.extend(children(node).filter(|part| !part.is_extra()));
            }
            "string" | "concatenated_string" => {
                pending.extend(children(node).filter(|part| !part.is_extra()));
            }
            "string_start"
                if text(node, file.source)
                    .starts_with(['\'', '"', 'f', 'F', 'r', 'R', 'u', 'U']) => {}
            "string_end" => {}
            "string_content" if text_only_markup(text(node, file.source)) => {}
            "interpolation"
                if node.child_by_field_name("format_specifier").is_none()
                    && node.child_by_field_name("type_conversion").is_none()
                    && !node
                        .children(&mut node.walk())
                        .any(|child| child.kind() == "=") =>
            {
                let Some(expression) = node.child_by_field_name("expression") else {
                    return false;
                };
                pending.push(expression);
            }
            _ => return false,
        }
    }
    false
}

fn text_only_markup(mut fragment: &str) -> bool {
    if fragment.contains('\\') {
        return false;
    }
    while let Some((_, rest)) = fragment.split_once('<') {
        let Some((tag, next)) = rest.split_once('>') else {
            return false;
        };
        // Fixed tags without attributes keep interpolations in HTML text.
        if !matches!(
            tag.strip_prefix('/')
                .unwrap_or(tag)
                .to_ascii_lowercase()
                .as_str(),
            "b" | "body"
                | "br"
                | "div"
                | "em"
                | "h1"
                | "h2"
                | "h3"
                | "hr"
                | "html"
                | "i"
                | "li"
                | "main"
                | "ol"
                | "p"
                | "section"
                | "span"
                | "strong"
                | "ul"
        ) {
            return false;
        }
        fragment = next;
    }
    true
}
