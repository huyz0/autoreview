use tree_sitter::Node;

use super::super::arguments::{argument_at, plain_string, static_value, Argument};
use super::super::{children, descendants, flask, text, unparenthesized, PythonBindings};

const FLASK_RESPONSE: &[&str] = &["flask.Response", "flask.wrappers.Response"];
const FLASK_MAKE_RESPONSE: &[&str] = &["flask.make_response", "flask.helpers.make_response"];

#[derive(Clone, Copy, Default)]
enum Media {
    #[default]
    DefaultHtml,
    ExplicitHtml,
    Other,
}

impl Media {
    fn effective(self, fallback: Self) -> Self {
        match self {
            Self::DefaultHtml => fallback,
            _ => self,
        }
    }

    fn matches(self, include_explicit_html: bool) -> bool {
        matches!(self, Self::DefaultHtml)
            || (include_explicit_html && matches!(self, Self::ExplicitHtml))
    }
}

struct Rendered<'tree> {
    body: Node<'tree>,
    media: Media,
    response_object: bool,
}

pub(super) fn html_bodies<'tree>(
    file: &PythonBindings<'_, 'tree>,
    value: Node<'tree>,
    at: Node<'tree>,
    function: Node<'tree>,
    include_explicit_html: bool,
) -> Vec<Node<'tree>> {
    let mut pending = vec![value];
    let mut bodies = Vec::new();
    while let Some(value) = pending.pop() {
        let value = resolve_value(file, value);
        if value.kind() == "conditional_expression" {
            pending.extend(children(value).filter(|part| !part.is_extra()).step_by(2));
            continue;
        }
        if let Some(result) = html_body(file, value, at, function) {
            if !result.media.matches(include_explicit_html) {
                continue;
            }
            let body = unparenthesized(result.body);
            if result.response_object {
                if matches!(body.kind(), "list" | "tuple") {
                    bodies.extend(
                        children(body)
                            .filter(|part| !part.is_extra())
                            .map(unparenthesized),
                    );
                } else {
                    bodies.push(body);
                }
            } else if !automatic_json(file, body) {
                bodies.push(body);
            }
        }
    }
    bodies
}

fn resolve_value<'tree>(file: &PythonBindings<'_, 'tree>, node: Node<'tree>) -> Node<'tree> {
    static_value(&file.bindings, node).0
}

fn html_body<'tree>(
    file: &PythonBindings<'_, 'tree>,
    value: Node<'tree>,
    at: Node<'tree>,
    function: Node<'tree>,
) -> Option<Rendered<'tree>> {
    let (mut body, mut media) = nested_parts(file, value, at)?;
    for _ in 0..12 {
        let expression = resolve_value(file, body);
        if expression.kind() != "call" {
            break;
        }
        let callee = expression.child_by_field_name("function")?;
        let (inner, configured) = if let Some(target) = flask::imported(file, callee) {
            if FLASK_RESPONSE.contains(&target.name.as_str()) {
                let (body, media) = response_constructor(file, expression, at, function, media)?;
                return Some(Rendered {
                    body,
                    media,
                    response_object: true,
                });
            }
            if !FLASK_MAKE_RESPONSE.contains(&target.name.as_str()) {
                break;
            }
            let args = expression.child_by_field_name("arguments")?;
            let arguments: Vec<_> = children(args).filter(|part| !part.is_extra()).collect();
            match arguments.as_slice() {
                [single] => nested_parts(file, *single, at)?,
                [_, ..] => response_parts(file, &arguments, at)?,
                _ => return None,
            }
        } else if let Some(("make_response", receiver)) =
            flask::member(file, unparenthesized(callee))
        {
            flask::app_origin(file, receiver)?;
            let Argument::Value(first) = argument_at(expression, 0, "rv", file.source)? else {
                return None;
            };
            nested_parts(file, first, at)?
        } else {
            break;
        };
        if !value_is_private(file, expression, at, function)
            || matches!(
                inner.kind(),
                "keyword_argument" | "list_splat" | "dictionary_splat"
            )
        {
            return None;
        }
        media = media.effective(configured);
        body = inner;
    }
    Some(Rendered {
        body,
        media,
        response_object: false,
    })
}

fn automatic_json<'tree>(file: &PythonBindings<'_, 'tree>, body: Node<'tree>) -> bool {
    let body = resolve_value(file, body);
    if matches!(
        body.kind(),
        "dictionary" | "list" | "list_comprehension" | "dictionary_comprehension"
    ) {
        return true;
    }
    if body.kind() == "call" {
        return body
            .child_by_field_name("function")
            .and_then(|callee| flask::imported(file, callee))
            .is_some_and(|target| {
                matches!(
                    target.name.as_str(),
                    "flask.jsonify"
                        | "flask.json.jsonify"
                        | "flask.render_template"
                        | "flask.templating.render_template"
                        | "flask.render_template_string"
                        | "flask.templating.render_template_string"
                        | "flask.redirect"
                        | "flask.helpers.redirect"
                        | "flask.send_file"
                        | "flask.helpers.send_file"
                        | "flask.send_from_directory"
                        | "flask.helpers.send_from_directory"
                )
            });
    }
    file.resolve(body).is_some_and(|target| {
        matches!(
            target.as_str(),
            "flask.request.args"
                | "flask.request.form"
                | "flask.request.values"
                | "flask.request.cookies"
                | "flask.request.view_args"
                | "flask.globals.request.args"
                | "flask.globals.request.form"
                | "flask.globals.request.values"
                | "flask.globals.request.cookies"
                | "flask.globals.request.view_args"
        )
    })
}

fn response_constructor<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
    at: Node<'tree>,
    function: Node<'tree>,
    mut media: Media,
) -> Option<(Node<'tree>, Media)> {
    if matches!(media, Media::DefaultHtml) {
        for (slot, name) in [(4, "content_type"), (3, "mimetype")] {
            if let Argument::Value(mime) = argument_at(call, slot, name, file.source)? {
                if resolve_value(file, mime).kind() != "none" {
                    media = classify_media(file, mime)?;
                    break;
                }
            }
        }
    }
    if matches!(media, Media::DefaultHtml) {
        if let Argument::Value(headers) = argument_at(call, 2, "headers", file.source)? {
            media = header_media(file, headers, at.end_byte())?;
        }
    }
    let Argument::Value(body) = argument_at(call, 0, "response", file.source)? else {
        return None;
    };
    value_is_private(file, call, at, function).then_some((body, media))
}

fn value_is_private<'tree>(
    file: &PythonBindings<'_, 'tree>,
    constructor: Node<'tree>,
    statement: Node<'tree>,
    function: Node<'tree>,
) -> bool {
    if statement.byte_range().contains(&constructor.start_byte()) {
        return true;
    }
    // Response objects are mutable. A different local reference before return
    // may replace their media type or body.
    let Some(value) = children(statement).find(|part| !part.is_extra()) else {
        return false;
    };
    let Some(value) = file
        .bindings
        .private_expression(value, statement.end_byte())
    else {
        return false;
    };
    if value.byte_range().contains(&constructor.start_byte()) {
        return true;
    }
    if !matches!(value.kind(), "tuple" | "expression_list") {
        return false;
    }
    let Some(body) = children(value).find(|part| !part.is_extra()) else {
        return false;
    };
    constructor.start_byte() >= function.start_byte()
        && file.bindings.private_expression(body, statement.end_byte()) == Some(constructor)
}

fn nested_parts<'tree>(
    file: &PythonBindings<'_, 'tree>,
    value: Node<'tree>,
    at: Node<'tree>,
) -> Option<(Node<'tree>, Media)> {
    let resolved = resolve_value(file, value);
    if matches!(resolved.kind(), "tuple" | "expression_list") {
        let parts: Vec<_> = children(resolved).filter(|part| !part.is_extra()).collect();
        response_parts(file, &parts, at)
    } else {
        Some((value, Media::DefaultHtml))
    }
}

fn response_parts<'tree>(
    file: &PythonBindings<'_, 'tree>,
    items: &[Node<'tree>],
    at: Node<'tree>,
) -> Option<(Node<'tree>, Media)> {
    if items.iter().any(|part| {
        matches!(
            part.kind(),
            "list_splat" | "dictionary_splat" | "keyword_argument"
        )
    }) {
        return None;
    }
    let (body, media) = match items {
        [body, status_or_headers] => {
            let second = resolve_value(file, *status_or_headers);
            let status_literal = matches!(second.kind(), "integer" | "string" | "none")
                || flask::imported(file, second)
                    .is_some_and(|target| target.name.starts_with("http.HTTPStatus."));
            let media = if status_literal {
                Media::DefaultHtml
            } else {
                header_media(file, *status_or_headers, at.end_byte())?
            };
            (*body, media)
        }
        [body, _, headers] => (*body, header_media(file, *headers, at.end_byte())?),
        _ => return None,
    };
    Some((body, media))
}

fn header_media<'tree>(
    file: &PythonBindings<'_, 'tree>,
    headers: Node<'tree>,
    until: usize,
) -> Option<Media> {
    let headers = file.bindings.private_expression(headers, until)?;
    if headers.kind() == "none" {
        return Some(Media::DefaultHtml);
    }
    let mut content_type = None;
    for part in children(headers).filter(|part| !part.is_extra()) {
        let (name, value) = match headers.kind() {
            "dictionary" => (
                part.child_by_field_name("key")?,
                part.child_by_field_name("value")?,
            ),
            "list" | "tuple" if matches!(part.kind(), "tuple" | "list") => {
                let mut fields = children(part).filter(|node| !node.is_extra());
                let values = (fields.next()?, fields.next()?);
                if fields.next().is_some() {
                    return None;
                }
                values
            }
            _ => return None,
        };
        let name = plain_string(resolve_value(file, name), file.source)?;
        if name.eq_ignore_ascii_case("Content-Type")
            && content_type.replace(classify_media(file, value)?).is_some()
        {
            return None;
        }
    }
    matches!(headers.kind(), "dictionary" | "tuple" | "list")
        .then(|| content_type.unwrap_or_default())
}

fn classify_media<'tree>(file: &PythonBindings<'_, 'tree>, node: Node<'tree>) -> Option<Media> {
    let value = plain_string(resolve_value(file, node), file.source)?;
    let mime = value.split(';').next()?.trim();
    Some(
        if ["text/html", "application/xhtml+xml"]
            .into_iter()
            .any(|html| mime.eq_ignore_ascii_case(html))
        {
            Media::ExplicitHtml
        } else {
            Media::Other
        },
    )
}

pub(super) fn json_dump<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
    app: Option<Node<'tree>>,
) -> bool {
    let Some(callee) = call.child_by_field_name("function") else {
        return false;
    };
    if flask::imported(file, callee).is_some_and(|target| target.name == "json.dumps") {
        return true;
    }
    let Some(("dumps", provider)) = flask::member(file, callee) else {
        return false;
    };
    let Some(("json", receiver)) = flask::member(file, provider) else {
        return false;
    };
    flask::app_origin(file, receiver)
        .is_some_and(|(factory, _)| Some(factory) == app && has_stock_json_class(file, factory))
}

pub(super) fn context_json_dump<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
) -> bool {
    let Some(callee) = call.child_by_field_name("function") else {
        return false;
    };
    if flask::imported(file, callee).is_some_and(|target| target.name == "flask.json.dumps") {
        return true;
    }
    let Some(("dumps", provider)) = flask::member(file, callee) else {
        return false;
    };
    let Some(("json", proxy)) = flask::member(file, provider) else {
        return false;
    };
    flask::imported(file, proxy).is_some_and(|target| current_app(&target.name))
}

pub(super) fn stock_context_provider<'tree>(
    file: &PythonBindings<'_, 'tree>,
    factory: Node<'tree>,
) -> bool {
    let Some(setup) = super::application_setup(factory) else {
        return false;
    };
    let Some(binding) = std::iter::successors(factory.parent(), Node::parent)
        .find(|node| node.kind() == "assignment")
        .and_then(|assignment| assignment.child_by_field_name("left"))
    else {
        return false;
    };
    has_stock_json_class(file, factory)
        && descendants(setup).all(|node| {
            if node.kind() == "identifier"
                && node != binding
                && text(node, file.source) == text(binding, file.source)
                && !node.parent().is_some_and(|parent| {
                    parent.child_by_field_name("attribute") == Some(node)
                        || (parent.kind() == "keyword_argument"
                            && parent.child_by_field_name("name") == Some(node))
                })
            {
                return node.parent().is_some_and(|access| {
                    let Some((field, object)) = flask::member(file, access) else {
                        return false;
                    };
                    node == object
                        && match field {
                            "json" => directly_dumps(file, access),
                            "route" | "get" | "post" | "put" | "delete" | "patch"
                            | "add_url_rule" | "register_blueprint" => is_called(access),
                            _ => false,
                        }
                });
            }
            if (node.kind() == "identifier"
                || flask::member(file, node).is_some_and(|(field, _)| field == "current_app"))
                && file
                    .bindings
                    .resolve_aliases_with_member_writes(node, |_| true)
                    .is_some_and(|target| current_app(&target.name))
            {
                return node.parent().is_some_and(|access| {
                    flask::member(file, access) == Some(("json", node))
                        && directly_dumps(file, access)
                });
            }
            true
        })
}

pub(super) fn ordinary_app_context<'tree>(
    file: &PythonBindings<'_, 'tree>,
    function: Node<'tree>,
    serializer: Node<'tree>,
) -> bool {
    let Some(body) = function.child_by_field_name("body") else {
        return false;
    };
    let block = std::iter::successors(serializer.parent(), Node::parent)
        .find(|node| node.kind() == "block");
    block == Some(body)
        && !descendants(body)
            .take_while(|node| node.start_byte() < serializer.start_byte())
            .any(|node| {
                node.kind() == "with_statement"
                    || (node.kind() == "call"
                        && node
                            .child_by_field_name("function")
                            .and_then(|callee| flask::member(file, callee))
                            .is_some_and(|(field, _)| {
                                matches!(
                                    field,
                                    "app_context"
                                        | "request_context"
                                        | "test_request_context"
                                        | "push"
                                        | "pop"
                                )
                            }))
            })
}

fn current_app(target: &str) -> bool {
    matches!(target, "flask.current_app" | "flask.globals.current_app")
}

fn has_stock_json_class<'tree>(file: &PythonBindings<'_, 'tree>, factory: Node<'tree>) -> bool {
    factory
        .child_by_field_name("function")
        .is_some_and(|class| !file.bindings.writes_through_object_alias(class, |_| true))
}

fn directly_dumps<'tree>(file: &PythonBindings<'_, 'tree>, provider: Node<'tree>) -> bool {
    provider.parent().is_some_and(|access| {
        flask::member(file, access) == Some(("dumps", provider)) && is_called(access)
    })
}

fn is_called(callee: Node<'_>) -> bool {
    callee.parent().is_some_and(|call| {
        call.kind() == "call" && call.child_by_field_name("function") == Some(callee)
    })
}
