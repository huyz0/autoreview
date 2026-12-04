use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::arguments::{argument_at, call_arguments, Argument};
use super::calls::local_module;
use super::files::may_access_locals_indirectly;
use super::{children, descendants, location, text, PythonBindings, Rule};

pub(super) const RULE: Rule = Rule {
    id: "python-socket-close-skipped-after-shutdown-error",
    category: "correctness",
    subcategories: &["correctness.socket-lifetime"],
    title: "An ignored socket shutdown error skips close",
    message: "Ensure close runs when shutdown raises. Move it into a finally block or let a context manager close the socket.",
    reference: "https://docs.python.org/3/library/socket.html#socket.socket.close",
};

pub(super) fn inspect<'tree>(
    file: &PythonBindings<'_, 'tree>,
    attempt: Node<'tree>,
) -> Option<AgentFinding> {
    let source = file.source;
    let suite = attempt.parent().filter(|node| node.kind() == "block")?;
    let function = suite.parent()?;
    if function.kind() != "function_definition"
        || function.child_by_field_name("body") != Some(suite)
        || parts(suite).last()? != attempt
    {
        return None;
    }
    let body = attempt.child_by_field_name("body")?;
    let context = match attempt.kind() {
        "try_statement" => {
            ignores_os_error(file, attempt, body)?;
            None
        }
        "with_statement" => Some(suppresses_os_error(file, attempt)?),
        _ => return None,
    };
    let mut statements = parts(body);
    let shutdown = method_call(statements.next()?, "shutdown", source)?;
    let close = method_call(statements.next()?, "close", source)?;
    if statements.next().is_some()
        || text(shutdown.receiver, source) != text(close.receiver, source)
        || parts(close.arguments).next().is_some()
    {
        return None;
    }
    let direction = one(parts(shutdown.arguments))?;
    if !(direction.kind() == "integer" && matches!(text(direction, source), "0" | "1" | "2")
        || file.bindings.resolve(direction).is_some_and(|target| {
            matches!(
                target.name.as_str(),
                "socket.SHUT_RD" | "socket.SHUT_WR" | "socket.SHUT_RDWR"
            )
        }))
    {
        return None;
    }
    let (socket, declarations) = file.bindings.call_origin(shutdown.receiver)?;
    let constructor = socket.child_by_field_name("function")?;
    let target = file
        .bindings
        .resolve_aliases_with_member_writes(constructor, |_| false)?;
    let is_factory = match target.name.as_str() {
        "socket.socket" => false,
        "socket.create_connection"
            if matches!(
                argument_at(socket, 0, "address", source),
                Some(Argument::Value(_))
            ) =>
        {
            true
        }
        _ => return None,
    };
    let [binding] = declarations.as_slice() else {
        return None;
    };
    if target.import.is_none()
        || local_module(file.project, file.path, &target.name)
        || file.bindings.has_alias_member_write(constructor)
        || binding.parent()?.parent()? != suite
        || binding.child_by_field_name("right") != Some(socket)
        || file.bindings.call_origin(close.receiver)?.0 != socket
        || may_access_locals_indirectly(suite, &file.bindings)
    {
        return None;
    }
    let name = text(shutdown.receiver, source);
    if parts(suite)
        .filter(|statement| statement.start_byte() > binding.end_byte() && *statement != attempt)
        .flat_map(descendants)
        .any(|node| {
            node.kind() == "identifier" && text(node, source) == name && !routine_use(node, source)
        })
    {
        return None;
    }
    let related = std::iter::once(close.call)
        .chain(context)
        .chain(is_factory.then_some(socket))
        .map(|node| location(file.path, node, source))
        .collect();
    Some(RULE.finding(location(file.path, shutdown.call, source), related))
}

fn ignores_os_error<'tree>(
    file: &PythonBindings<'_, 'tree>,
    attempt: Node<'tree>,
    body: Node<'tree>,
) -> Option<()> {
    let handler = one(parts(attempt).filter(|node| *node != body))
        .filter(|node| node.kind() == "except_clause")?;
    if handler.child_by_field_name("alias").is_some()
        || handler
            .children(&mut handler.walk())
            .any(|node| node.kind() == "*")
        || !is_os_error(file, handler.child_by_field_name("value")?)
    {
        return None;
    }
    let handler_body = one(parts(handler).filter(|node| node.kind() == "block"))?;
    (one(parts(handler_body))?.kind() == "pass_statement").then_some(())
}

fn suppresses_os_error<'tree>(
    file: &PythonBindings<'_, 'tree>,
    attempt: Node<'tree>,
) -> Option<Node<'tree>> {
    if attempt
        .children(&mut attempt.walk())
        .any(|node| node.kind() == "async")
    {
        return None;
    }
    let clause = parts(attempt).find(|node| node.kind() == "with_clause")?;
    let call = super::unparenthesized(one(parts(clause))?.child_by_field_name("value")?);
    let (arguments, keywords) = call_arguments(file.source, call)?;
    let [error] = arguments.as_slice() else {
        return None;
    };
    let target = file
        .bindings
        .resolve_aliases_with_member_writes(call.child_by_field_name("function")?, |_| false)?;
    (target.name == "contextlib.suppress"
        && target.import.is_some()
        && !local_module(file.project, file.path, &target.name)
        && keywords.is_empty()
        && is_os_error(file, *error))
    .then_some(call)
}

fn is_os_error<'tree>(file: &PythonBindings<'_, 'tree>, error: Node<'tree>) -> bool {
    file.bindings
        .resolve(super::unparenthesized(error))
        .is_some_and(|target| matches!(target.name.as_str(), "OSError" | "builtins.OSError"))
}

struct MethodCall<'tree> {
    call: Node<'tree>,
    receiver: Node<'tree>,
    arguments: Node<'tree>,
}

fn method_call<'tree>(
    statement: Node<'tree>,
    method: &str,
    source: &str,
) -> Option<MethodCall<'tree>> {
    if statement.kind() != "expression_statement" {
        return None;
    }
    let call = one(parts(statement)).filter(|node| node.kind() == "call")?;
    let attribute = call
        .child_by_field_name("function")?
        .child_by_field_name("attribute")?;
    let receiver = attribute.parent()?.child_by_field_name("object")?;
    if receiver.kind() != "identifier" || text(attribute, source) != method {
        return None;
    }
    Some(MethodCall {
        call,
        receiver,
        arguments: call.child_by_field_name("arguments")?,
    })
}

fn routine_use(node: Node<'_>, source: &str) -> bool {
    node.parent().is_some_and(|part| {
        let attribute = part.child_by_field_name("attribute");
        attribute == Some(node)
            || part.child_by_field_name("object") == Some(node)
                && attribute.is_some_and(|attribute| {
                    matches!(
                        text(attribute, source),
                        "connect"
                            | "connect_ex"
                            | "bind"
                            | "listen"
                            | "settimeout"
                            | "setblocking"
                            | "setsockopt"
                    )
                })
                && part.parent().is_some_and(|call| {
                    call.kind() == "call" && call.child_by_field_name("function") == Some(part)
                })
    })
}

fn parts(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    children(node).filter(|child| !child.is_extra())
}

fn one<'tree>(mut nodes: impl Iterator<Item = Node<'tree>>) -> Option<Node<'tree>> {
    let node = nodes.next()?;
    nodes.next().is_none().then_some(node)
}
