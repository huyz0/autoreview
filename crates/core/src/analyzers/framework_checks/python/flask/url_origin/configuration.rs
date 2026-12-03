use tree_sitter::Node;

use super::super::super::arguments::{plain_string, static_value};
use super::super::super::{children, descendants, routes, text, unparenthesized, PythonBindings};
use super::super::{call_origin, member};

#[derive(Clone, Copy)]
pub(in crate::analyzers::framework_checks::python) enum ServerPort {
    Stable,
    SchemeNormalized(u16),
}

pub(super) fn server_port<'tree>(
    file: &PythonBindings<'_, 'tree>,
    factory: Node<'tree>,
) -> Option<ServerPort> {
    let assignment = std::iter::successors(factory.parent(), Node::parent)
        .find(|node| node.kind() != "parenthesized_expression")?;
    let declared = assignment.child_by_field_name("left")?;
    let statement = assignment.parent()?;
    let module = statement.parent()?;
    if assignment.kind() != "assignment"
        || declared.kind() != "identifier"
        || assignment.child_by_field_name("right").map(unparenthesized) != Some(factory)
        || module.kind() != "module"
    {
        return None;
    }
    let name = text(declared, file.source);
    let mut server = None;
    for node in descendants(module) {
        let same_name = node.kind() == "identifier" && text(node, file.source) == name;
        if same_name && node.start_byte() < statement.start_byte() {
            // A function defined earlier can read or mutate the app when called later.
            return None;
        }
        if same_name
            && node.start_byte() >= statement.end_byte()
            && call_origin(file, node, |_| true).is_some_and(|(origin, _)| origin == factory)
        {
            let attribute = node.parent()?;
            let (field, object) = member(file, attribute)?;
            if object != node {
                return None;
            }
            match field {
                "config" => config_reference(file, attribute, module, &mut server)?,
                "route" | "get" | "post" | "put" | "delete" | "patch" | "add_url_rule" => {
                    if !routes::ordinary_registration(file, called_attribute(attribute)?, factory) {
                        return None;
                    }
                }
                "url_for" | "redirect" => {
                    called_attribute(attribute)?;
                }
                _ => return None,
            }
        } else if matches!(node.kind(), "identifier" | "attribute")
            && file.bindings.resolve(node).is_some_and(|target| {
                matches!(
                    target.name.as_str(),
                    "flask.current_app"
                        | "flask.globals.current_app"
                        | "flask.helpers.current_app"
                        | "flask.globals.app_ctx"
                        | "flask.globals.request_ctx"
                        | "flask.helpers.request_ctx"
                )
            })
        {
            let attribute = node.parent()?;
            let (field, object) = member(file, attribute)?;
            if object != node || !matches!(field, "url_for" | "redirect") {
                return None;
            }
            called_attribute(attribute)?;
        }
    }
    server
}

fn called_attribute(node: Node<'_>) -> Option<Node<'_>> {
    node.parent()
        .filter(|call| call.kind() == "call" && call.child_by_field_name("function") == Some(node))
}

fn config_reference<'tree>(
    file: &PythonBindings<'_, 'tree>,
    config: Node<'tree>,
    module: Node<'tree>,
    server: &mut Option<ServerPort>,
) -> Option<()> {
    let access = config.parent()?;
    if access.kind() == "subscript" && access.child_by_field_name("value") == Some(config) {
        let statement = access.parent()?;
        if statement.kind() != "assignment"
            || statement.child_by_field_name("left") != Some(access)
            || statement.parent().and_then(|part| part.parent()) != Some(module)
        {
            return None;
        }
        let mut walk = access.walk();
        let mut keys = access.children_by_field_name("subscript", &mut walk);
        let key = plain_string(static_value(&file.bindings, keys.next()?).0, file.source)?;
        if keys.next().is_some() {
            return None;
        }
        assign_server(file, server, key, statement.child_by_field_name("right")?);
        return Some(());
    }
    let (method, object) = member(file, access)?;
    if object != config || !matches!(method, "update" | "from_mapping") {
        return None;
    }
    let call = called_attribute(access)?;
    if call
        .parent()
        .filter(|part| part.kind() == "expression_statement")
        .and_then(|part| part.parent())
        != Some(module)
    {
        return None;
    }
    let mut mapping = None;
    let mut keywords = Vec::new();
    for arg in children(call.child_by_field_name("arguments")?).filter(|part| !part.is_extra()) {
        match arg.kind() {
            "dictionary" if mapping.is_none() => mapping = Some(arg),
            "none" if method == "from_mapping" && mapping.is_none() => mapping = Some(arg),
            "keyword_argument" => {
                let key = text(arg.child_by_field_name("name")?, file.source);
                let value = unparenthesized(arg.child_by_field_name("value")?);
                if method == "from_mapping" && key == "mapping" {
                    if mapping.is_some() || !matches!(value.kind(), "dictionary" | "none") {
                        return None;
                    }
                    mapping = Some(value);
                } else {
                    keywords.push((key, value));
                }
            }
            _ => return None,
        }
    }
    for pair in mapping
        .into_iter()
        .flat_map(children)
        .filter(|part| !part.is_extra())
    {
        let key = plain_string(pair.child_by_field_name("key")?, file.source)?;
        assign_server(file, server, key, pair.child_by_field_name("value")?);
    }
    for (key, value) in keywords {
        assign_server(file, server, key, value);
    }
    Some(())
}

fn assign_server<'tree>(
    file: &PythonBindings<'_, 'tree>,
    server: &mut Option<ServerPort>,
    key: &str,
    value: Node<'tree>,
) {
    if key == "SERVER_NAME" {
        *server = plain_string(static_value(&file.bindings, value).0, file.source)
            .and_then(parse_authority);
    }
}

fn parse_authority(authority: &str) -> Option<ServerPort> {
    let (host, port) = match authority.split_once(':') {
        Some((host, port))
            if !port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit()) =>
        {
            let parsed: u16 = port.parse().ok()?;
            let behavior = if matches!(port, "80" | "443") {
                ServerPort::SchemeNormalized(parsed)
            } else {
                ServerPort::Stable
            };
            (host, behavior)
        }
        Some(_) => return None,
        None => (authority, ServerPort::Stable),
    };
    (host.bytes().any(|byte| byte.is_ascii_alphanumeric())
        && host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b".-".contains(&byte)))
    .then_some(port)
}
