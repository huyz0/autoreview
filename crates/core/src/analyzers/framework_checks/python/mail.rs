use autoreview_dataflow::lower::python::StatementEffect;
use tree_sitter::Node;

use super::arguments::{argument_at, plain_string, static_value, Argument};
use super::{children, flask, objects, outbound, routes, unparenthesized, PythonBindings};

pub(super) const LINK_ORIGIN: &str = "flask_mail.message.link_origin";
pub(super) const HOST_HEADER: &str = "python.flask_mail.host_header";

#[derive(Default)]
struct Content<'tree> {
    body: Option<Node<'tree>>,
    html: Option<Node<'tree>>,
}

pub(super) fn effects<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
    apps: &[Node<'tree>],
) -> Vec<StatementEffect<'tree>> {
    let Some((content, mut effects)) = sent_content(file, call, apps) else {
        return Vec::new();
    };
    let mut operands: Vec<_> = [(content.body, false), (content.html, true)]
        .into_iter()
        .filter_map(|(value, html)| Some((value?, html)))
        .flat_map(|(body, html)| {
            outbound::message_url_operands(file, body, html, |value| {
                complete_link(file, value, apps)
            })
        })
        .collect();
    operands.sort_unstable_by_key(Node::start_byte);
    operands.dedup();
    effects.extend(
        operands
            .into_iter()
            .filter(|operand| !outbound::has_fixed_allowlist(file, *operand, call))
            .map(|operand| StatementEffect {
                statement: call,
                operand,
                sink: Some(LINK_ORIGIN),
            }),
    );
    effects
}

fn sent_content<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
    apps: &[Node<'tree>],
) -> Option<(Content<'tree>, Vec<StatementEffect<'tree>>)> {
    let callee = unparenthesized(call.child_by_field_name("function")?);
    let (method, receiver) = flask::member(file, callee)?;
    if !matches!(method, "send" | "send_message") {
        return None;
    }
    let (mail, _) = flask::call_origin(file, receiver, |_| false)?;
    is_constructor(file, mail, "flask_mail.Mail").then_some(())?;
    if !initialized_for_request(file, mail, call, apps)? {
        return None;
    }
    if method == "send_message" {
        return Some((message_arguments(file, call)?, Vec::new()));
    }
    let Argument::Value(value) = argument_at(call, 0, "message", file.source)? else {
        return None;
    };
    let constructor = objects::local_constructor(file, value)?;
    is_constructor(file, constructor, "flask_mail.Message").then_some(())?;
    let mut content = message_arguments(file, constructor)?;
    if file.bindings.private_expression(value, call.end_byte()) == Some(constructor) {
        return Some((content, Vec::new()));
    }
    let statement = std::iter::successors(Some(call), Node::parent)
        .find(|node| node.parent().is_some_and(|parent| parent.kind() == "block"))?;
    let effects = objects::field_writes(file, constructor, value, statement, |target, value| {
        let (receiver, html) = field(file, target)?;
        if html {
            content.html = Some(value);
        } else {
            content.body = Some(value);
        }
        Some(receiver)
    })?;
    Some((content, effects))
}

fn initialized_for_request<'tree>(
    file: &PythonBindings<'_, 'tree>,
    mail: Node<'tree>,
    send: Node<'tree>,
    apps: &[Node<'tree>],
) -> Option<bool> {
    let [app] = apps else {
        return None;
    };
    let constructor_initializes = match argument_at(mail, 0, "app", file.source)? {
        Argument::Value(target) if static_value(&file.bindings, target).0.kind() != "none" => {
            if flask::app_origin(file, target)?.0 != *app {
                return Some(false);
            }
            true
        }
        _ => false,
    };
    let suite = routes::application_setup(*app)?;
    let mail_statement = std::iter::successors(Some(mail), Node::parent).find(|node| {
        node.parent()
            .is_some_and(|parent| matches!(parent.kind(), "block" | "module"))
    })?;
    let setup_event = |statement: Node<'tree>| {
        if constructor_initializes && statement == mail_statement {
            return Some(true);
        }
        let call = (statement.kind() == "expression_statement")
            .then(|| children(statement).find(|part| part.kind() == "call"))??;
        if initializes(file, call, mail, *app) {
            Some(true)
        } else {
            removes_extension(file, call, *app).then_some(false)
        }
    };
    for statement in std::iter::successors(Some(send), Node::parent)
        .take_while(|node| node.kind() != "function_definition")
        .filter(|node| node.parent().is_some_and(|parent| parent.kind() == "block"))
    {
        if constructor_initializes && statement == mail_statement {
            return Some(true);
        }
        if let Some(initialized) =
            std::iter::successors(statement.prev_named_sibling(), Node::prev_named_sibling)
                .find_map(setup_event)
        {
            return Some(initialized);
        }
    }
    // Mail.init_app registers the extension on the app. Unbound Mail
    // instances select the active request's application when connecting.
    Some(
        children(suite)
            .take_while(|statement| {
                !matches!(statement.kind(), "return_statement" | "raise_statement")
            })
            .filter_map(setup_event)
            .last()
            .unwrap_or(false),
    )
}

fn removes_extension<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
    app: Node<'tree>,
) -> bool {
    let removal = || {
        let (method, extensions) =
            flask::member(file, unparenthesized(call.child_by_field_name("function")?))?;
        let ("extensions", application) = flask::member(file, extensions)? else {
            return None;
        };
        if flask::app_origin(file, application)?.0 != app {
            return None;
        }
        match method {
            "clear" | "popitem" => Some(true),
            "pop" => match argument_at(call, 0, "key", file.source)? {
                Argument::Value(key) => Some(literal(file, key).is_none_or(|key| key == "mail")),
                Argument::Omitted => None,
            },
            _ => None,
        }
    };
    removal() == Some(true)
}

fn initializes<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
    mail: Node<'tree>,
    app: Node<'tree>,
) -> bool {
    let matches_call = || {
        let callee = unparenthesized(call.child_by_field_name("function")?);
        let ("init_app", receiver) = flask::member(file, callee)? else {
            return None;
        };
        let (initialized, _) = flask::call_origin(file, receiver, |_| false)?;
        let Argument::Value(target) = argument_at(call, 0, "app", file.source)? else {
            return None;
        };
        Some(initialized == mail && flask::app_origin(file, target)?.0 == app)
    };
    matches_call() == Some(true)
}

fn message_arguments<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
) -> Option<Content<'tree>> {
    let get = |slot, keyword| match argument_at(call, slot, keyword, file.source)? {
        Argument::Value(value) => Some(Some(value)),
        Argument::Omitted => Some(None),
    };
    Some(Content {
        body: get(2, "body")?,
        html: get(3, "html")?,
    })
}

fn is_constructor<'tree>(file: &PythonBindings<'_, 'tree>, call: Node<'tree>, name: &str) -> bool {
    call.child_by_field_name("function")
        .map(unparenthesized)
        .and_then(|callee| flask::imported(file, callee))
        .is_some_and(|target| target.name == name)
}

fn field<'tree>(
    file: &PythonBindings<'_, 'tree>,
    target: Node<'tree>,
) -> Option<(Node<'tree>, bool)> {
    if let Some((name, receiver)) = flask::member(file, target) {
        return match name {
            "body" => Some((receiver, false)),
            "html" => Some((receiver, true)),
            _ => None,
        };
    }
    let (object, key) = subscript(target)?;
    let ("alts", receiver) = flask::member(file, object)? else {
        return None;
    };
    (literal(file, key)? == "html").then_some((receiver, true))
}

fn subscript(node: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    if node.kind() != "subscript" {
        return None;
    }
    let object = unparenthesized(node.child_by_field_name("value")?);
    let mut cursor = node.walk();
    let mut keys = node.children_by_field_name("subscript", &mut cursor);
    let key = keys.next()?;
    keys.next().is_none().then_some((object, key))
}

fn literal<'file, 'tree>(
    file: &PythonBindings<'file, 'tree>,
    value: Node<'tree>,
) -> Option<&'file str> {
    plain_string(static_value(&file.bindings, value).0, file.source)
}

fn complete_link<'tree>(
    file: &PythonBindings<'_, 'tree>,
    value: Node<'tree>,
    apps: &[Node<'tree>],
) -> bool {
    let origin = static_value(&file.bindings, value).0;
    flask::imported(file, origin).is_some_and(|target| {
        flask_request_member(&target.name)
            .is_some_and(|name| matches!(name, "url" | "base_url" | "host_url" | "url_root"))
    }) || flask::url_origin::request_origin_registration(file, origin, apps).is_some()
}

pub(super) fn reads_host_header<'tree>(
    file: &PythonBindings<'_, 'tree>,
    value: Node<'tree>,
) -> bool {
    let access = match value.kind() {
        "call" => {
            let Some(callee) = value.child_by_field_name("function").map(unparenthesized) else {
                return false;
            };
            let Some(("get", headers)) = flask::member(file, callee) else {
                return false;
            };
            let Some(Argument::Value(key)) = argument_at(value, 0, "key", file.source) else {
                return false;
            };
            Some((headers, key))
        }
        "subscript" => subscript(value),
        _ => None,
    };
    let Some((headers, key)) = access else {
        return false;
    };
    literal(file, key).is_some_and(|key| key.eq_ignore_ascii_case("host"))
        && flask::imported(file, headers)
            .is_some_and(|target| flask_request_member(&target.name) == Some("headers"))
}

fn flask_request_member(target: &str) -> Option<&str> {
    [
        "flask.request.",
        "flask.globals.request.",
        "flask.helpers.request.",
    ]
    .into_iter()
    .find_map(|prefix| target.strip_prefix(prefix))
}
