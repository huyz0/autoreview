use std::collections::HashSet;

use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::super::{children, descendants, location, text, Rule};
use super::http::{handler_request, qualified};
use super::package::{
    declaration_names, functions, local_names, package_alias, unsigned_integer, File,
};
use super::package_calls::selector;

pub(in crate::analyzers::framework_checks) const RULE: Rule = Rule {
    id: "go-http-handler-mutates-shared-url",
    category: "correctness",
    subcategories: &["reliability.concurrency"],
    title: "HTTP handler mutates a URL shared across requests",
    message: "Create a URL value for each request before changing this field, or synchronize every access to the shared URL.",
    reference: "https://pkg.go.dev/net/http#Server.Serve",
};

pub(super) fn findings(file: &File, peers: &[&File]) -> Vec<AgentFinding> {
    if file.package != "main" || !file.source.contains("ListenAndServe") {
        return Vec::new();
    }
    let Some((http, url)) =
        package_alias(file, "net/http", "http").zip(package_alias(file, "net/url", "url"))
    else {
        return Vec::new();
    };
    let Some((serve, handlers)) = served_handlers(file, peers, http) else {
        return Vec::new();
    };
    handlers
        .into_iter()
        .filter_map(|(handler, registration)| {
            let (write, origin) = shared_write(file, peers, handler, url)?;
            let site = |node| location(&file.path, node, &file.source);
            Some(RULE.finding(
                site(write),
                vec![site(origin), site(registration), site(serve)],
            ))
        })
        .collect()
}

fn served_handlers<'file>(
    file: &'file File,
    peers: &[&'file File],
    http: &str,
) -> Option<(Node<'file>, Vec<(Node<'file>, Node<'file>)>)> {
    let source = &file.source;
    let main = same_file_function(file, peers, "main")?;
    let locals = local_names(main, source);
    if locals.contains(http) {
        return None;
    }
    let body = statements(main.child_by_field_name("body")?)?;
    let [mux, handlers @ .., server, serve] = body.as_slice() else {
        return None;
    };
    let (mux, factory) = short_binding(*mux, source)?;
    if parts(call_arguments(factory, http, "NewServeMux", source)?)
        .next()
        .is_some()
    {
        return None;
    }
    let (server, constructor) = short_binding(*server, source)?;
    if server == mux {
        return None;
    }
    let ty = address_literal(constructor)?;
    if !qualified(ty.child_by_field_name("type")?, source, http, "Server") {
        return None;
    }
    let time = package_alias(file, "time", "time").filter(|name| !locals.contains(name));
    if !server_fields(ty.child_by_field_name("body")?, mux, time, source) {
        return None;
    }
    let call = match serve.kind() {
        "expression_statement" => only(*serve)?,
        "if_statement" => short_binding(serve.child_by_field_name("initializer")?, source)?.1,
        _ => return None,
    };
    if parts(call_arguments(call, server, "ListenAndServe", source)?)
        .next()
        .is_some()
    {
        return None;
    }

    // A duplicate stock pattern would panic before the server reaches ListenAndServe.
    let mut patterns = HashSet::new();
    let mut registered = Vec::new();
    for registration in handlers {
        if registration.kind() != "expression_statement" {
            return None;
        }
        let args = call_arguments(only(*registration)?, mux, "HandleFunc", source)?;
        let arguments: Vec<_> = parts(args).collect();
        let [pattern, target] = arguments.as_slice() else {
            return None;
        };
        let pattern = plain_route(*pattern, source)?;
        if !patterns.insert(pattern) || target.kind() != "identifier" {
            return None;
        }
        let name = text(*target, source);
        if locals.contains(name) {
            return None;
        }
        let handler = same_file_function(file, peers, name)?;
        if handler.child_by_field_name("result").is_some()
            || handler_request(handler, source, http).is_none()
        {
            return None;
        }
        if !registered.iter().any(|(existing, _)| *existing == handler) {
            registered.push((handler, *registration));
        }
    }
    Some((call, registered))
}

fn server_fields(body: Node<'_>, mux: &str, time: Option<&str>, source: &str) -> bool {
    let mut fields = HashSet::new();
    parts(body).all(|node| {
        let Some((name, value)) = keyed_field(node, source) else {
            return false;
        };
        fields.insert(name)
            && match name {
                "Handler" => value.kind() == "identifier" && text(value, source) == mux,
                "Addr" => string_literal(value),
                "ReadTimeout" | "ReadHeaderTimeout" | "WriteTimeout" | "IdleTimeout" => {
                    literal_duration(value, time, source)
                }
                _ => false,
            }
    }) && fields.contains("Handler")
}

fn literal_duration(node: Node<'_>, time: Option<&str>, source: &str) -> bool {
    let duration_unit = |node| {
        selector(node, source).is_some_and(|(pkg, unit)| {
            Some(pkg) == time
                && matches!(
                    unit,
                    "Nanosecond" | "Microsecond" | "Millisecond" | "Second" | "Minute" | "Hour"
                )
        })
    };
    unsigned_integer(node, source).is_some()
        || duration_unit(node)
        || (node.kind() == "binary_expression"
            && node
                .child_by_field_name("operator")
                .is_some_and(|op| op.kind() == "*")
            && node
                .child_by_field_name("left")
                .is_some_and(|value| unsigned_integer(value, source).is_some())
            && node.child_by_field_name("right").is_some_and(duration_unit))
}

fn shared_write<'file>(
    file: &'file File,
    peers: &[&File],
    handler: Node<'file>,
    url: &str,
) -> Option<(Node<'file>, Node<'file>)> {
    let source = &file.source;
    let body = statements(handler.child_by_field_name("body")?)?;
    let [binding, write, ..] = body.as_slice() else {
        return None;
    };
    let (alias, original) = short_binding(*binding, source)?;
    if original.kind() != "identifier" {
        return None;
    }
    let shared = text(original, source);
    // The first two statements form an unguarded write. A copy, prior synchronization,
    // and any intermediary ownership transfer all require a different proof.
    if alias == shared
        || local_names(handler, source).contains(shared)
        || declaration_names(handler)
            .iter()
            .any(|name| text(*name, source) == shared)
        || write.kind() != "assignment_statement"
        || write.child_by_field_name("operator")?.kind() != "="
    {
        return None;
    }
    let target = only(write.child_by_field_name("left")?)?;
    let value = only(write.child_by_field_name("right")?)?;
    let (receiver, field) = selector(target, source)?;
    if receiver != alias || !url_string_field(field) || !string_literal(value) {
        return None;
    }
    let origin = shared_url_origin(file, url, shared)?;
    if peers.iter().any(|peer| pointer_may_change(peer, shared)) {
        return None;
    }
    Some((*write, origin))
}

fn shared_url_origin<'file>(file: &'file File, url: &str, name: &str) -> Option<Node<'file>> {
    let source = &file.source;
    let mut declarations = parts(file.root())
        .filter(|node| node.kind() == "var_declaration")
        .flat_map(parts)
        .filter(|node| node.kind() == "var_spec")
        .filter(|node| {
            let mut cursor = node.walk();
            let mut names = node.children_by_field_name("name", &mut cursor);
            names.any(|binding| text(binding, source) == name)
        });
    let spec = declarations.next()?;
    let mut cursor = spec.walk();
    if declarations.next().is_some()
        || spec.children_by_field_name("name", &mut cursor).count() != 1
        || spec.child_by_field_name("type").is_some()
    {
        return None;
    }
    let literal = address_literal(only(spec.child_by_field_name("value")?)?)?;
    if !qualified(literal.child_by_field_name("type")?, source, url, "URL") {
        return None;
    }
    let mut fields = HashSet::new();
    parts(literal.child_by_field_name("body")?)
        .all(|field| {
            keyed_field(field, source).is_some_and(|(name, value)| {
                fields.insert(name) && url_string_field(name) && string_literal(value)
            })
        })
        .then_some(spec)
}

fn pointer_may_change(file: &File, name: &str) -> bool {
    let named = |mut node: Node<'_>| {
        while node.kind() == "parenthesized_expression" {
            let Some(inner) = only(node) else {
                return false;
            };
            node = inner;
        }
        node.kind() == "identifier" && text(node, &file.source) == name
    };
    descendants(file.root()).any(|node| match node.kind() {
        "assignment_statement" | "range_clause" | "receive_statement" => node
            .child_by_field_name("left")
            .is_some_and(|left| parts(left).any(named)),
        "unary_expression" => {
            node.child_by_field_name("operator")
                .is_some_and(|op| op.kind() == "&")
                && node.child_by_field_name("operand").is_some_and(named)
        }
        _ => false,
    })
}

fn same_file_function<'file>(
    file: &'file File,
    peers: &[&'file File],
    name: &str,
) -> Option<Node<'file>> {
    let mut declared = functions(peers).filter(|(candidate, _, _)| *candidate == name);
    let (_, owner, function) = declared.next()?;
    (declared.next().is_none()
        && owner.path == file.path
        && !function.has_error()
        && function.child_by_field_name("type_parameters").is_none())
    .then_some(function)
}

fn call_arguments<'tree>(
    call: Node<'tree>,
    object: &str,
    method: &str,
    source: &str,
) -> Option<Node<'tree>> {
    if call.kind() != "call_expression"
        || selector(call.child_by_field_name("function")?, source) != Some((object, method))
    {
        return None;
    }
    call.child_by_field_name("arguments")
}

fn address_literal(value: Node<'_>) -> Option<Node<'_>> {
    let operand = value.child_by_field_name("operand")?;
    (value.kind() == "unary_expression"
        && value.child_by_field_name("operator")?.kind() == "&"
        && operand.kind() == "composite_literal")
        .then_some(operand)
}

fn short_binding<'tree, 'source>(
    node: Node<'tree>,
    source: &'source str,
) -> Option<(&'source str, Node<'tree>)> {
    let name = only(node.child_by_field_name("left")?)?;
    let value = only(node.child_by_field_name("right")?)?;
    (node.kind() == "short_var_declaration"
        && name.kind() == "identifier"
        && text(name, source) != "_")
        .then_some((text(name, source), value))
}

fn keyed_field<'tree, 'source>(
    node: Node<'tree>,
    source: &'source str,
) -> Option<(&'source str, Node<'tree>)> {
    let key = only(node.child_by_field_name("key")?)?;
    let value = only(node.child_by_field_name("value")?)?;
    (node.kind() == "keyed_element" && key.kind() == "identifier")
        .then_some((text(key, source), value))
}

fn plain_route<'source>(node: Node<'_>, source: &'source str) -> Option<&'source str> {
    let path = text(node, source).strip_prefix('"')?.strip_suffix('"')?;
    (node.kind() == "interpreted_string_literal"
        && path.starts_with('/')
        && path
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'_' | b'-'))
        && !path.contains("//"))
    .then_some(path)
}

fn string_literal(node: Node<'_>) -> bool {
    matches!(
        node.kind(),
        "interpreted_string_literal" | "raw_string_literal"
    )
}

fn url_string_field(name: &str) -> bool {
    matches!(
        name,
        "Scheme" | "Opaque" | "Host" | "Path" | "RawPath" | "RawQuery" | "Fragment" | "RawFragment"
    )
}

fn statements(block: Node<'_>) -> Option<Vec<Node<'_>>> {
    let list = only(block)?;
    (list.kind() == "statement_list").then(|| parts(list).collect())
}

fn only(node: Node<'_>) -> Option<Node<'_>> {
    let mut nodes = parts(node);
    let node = nodes.next()?;
    nodes.next().is_none().then_some(node)
}

fn parts(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    children(node).filter(|node| !node.is_extra())
}
