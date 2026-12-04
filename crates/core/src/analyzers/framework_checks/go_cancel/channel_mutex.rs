pub(super) mod unowned_receive;

use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::super::{Rule, children, descendants, location, text};
use super::package::{
    File, declaration_names, local_names, package_alias, package_declares, unsigned_integer,
};
use super::package_calls::selector;

pub(in crate::analyzers::framework_checks) const RULE: Rule = Rule {
    id: "go-channel-receive-blocked-by-held-mutex",
    category: "correctness",
    subcategories: &["reliability.concurrency"],
    title: "Channel receive waits for a goroutine blocked by the held mutex",
    message: "The only goroutine that can send on or close this empty channel must acquire the same mutex first. Release the mutex before receiving, or move the peer's channel operation outside the dependency on that mutex.",
    reference: "https://go.dev/ref/spec#Receive_operator",
};

pub(super) fn findings(file: &File, peers: &[&File]) -> Vec<AgentFinding> {
    let source = &file.source;
    if !source.contains("Mutex") || !source.contains("<-") {
        return Vec::new();
    }
    let Some(sync) = package_alias(file, "sync", "sync") else {
        return Vec::new();
    };
    let stock_builtin =
        |name| !peers.iter().any(|peer| package_declares(peer, name)) && !imports_name(file, name);
    if !stock_builtin("make") {
        return Vec::new();
    }
    let stock_close = stock_builtin("close");
    file.functions()
        .filter(|function| !function.has_error())
        .filter_map(|function| inspect_function(file, function, sync, stock_close))
        .collect()
}

fn inspect_function(
    file: &File,
    function: Node<'_>,
    sync: &str,
    stock_close: bool,
) -> Option<AgentFinding> {
    let source = &file.source;
    let locals = local_names(function, source);
    let declared = declaration_names(function);
    let local_binding = |name| {
        locals.contains(name)
            || declared
                .iter()
                .any(|binding| text(*binding, source) == name)
    };
    if local_binding(sync) || local_binding("make") {
        return None;
    }
    let statements = statements(function.child_by_field_name("body")?)?;
    let [first, second, acquire, rest @ ..] = statements.as_slice() else {
        return None;
    };
    // Only a straight-line prefix of fresh declarations and a local acquisition
    // can establish the absence of an earlier writer, closer, or mutex escape.
    let (mutex, channel) = match local_mutex(*first, sync, source) {
        Some(mutex) => (mutex, empty_channel(*second, source)?),
        None => (
            local_mutex(*second, sync, source)?,
            empty_channel(*first, source)?,
        ),
    };
    if mutex == channel || !lock_call(*acquire, mutex, "Lock", source) {
        return None;
    }
    let after_acquire = match rest {
        [defer, remaining @ ..]
            if defer.kind() == "defer_statement" && lock_call(*defer, mutex, "Unlock", source) =>
        {
            remaining
        }
        _ => rest,
    };
    let [launch, wait, ..] = after_acquire else {
        return None;
    };
    let receive = direct_receive(*wait, channel, source)?;
    let progress = guarded_progress(
        *launch,
        mutex,
        channel,
        source,
        stock_close && !local_binding("close"),
    )?;
    Some(RULE.finding(
        location(&file.path, receive, source),
        vec![
            location(&file.path, *acquire, source),
            location(&file.path, progress, source),
        ],
    ))
}

fn local_mutex<'src>(statement: Node<'_>, sync: &str, source: &'src str) -> Option<&'src str> {
    if statement.kind() != "var_declaration" {
        return None;
    }
    let spec = only(statement)?;
    let ty = spec.child_by_field_name("type")?;
    let mut cursor = spec.walk();
    let mut names = spec.children_by_field_name("name", &mut cursor);
    let name = names.next()?;
    (spec.kind() == "var_spec"
        && spec.child_by_field_name("value").is_none()
        && names.next().is_none()
        && text(name, source) != "_"
        && ty.kind() == "qualified_type"
        && text(ty.child_by_field_name("package")?, source) == sync
        && text(ty.child_by_field_name("name")?, source) == "Mutex")
        .then_some(text(name, source))
}

fn empty_channel<'src>(statement: Node<'_>, source: &'src str) -> Option<&'src str> {
    if statement.kind() != "short_var_declaration" {
        return None;
    }
    let name = only(statement.child_by_field_name("left")?)?;
    let expression = only(statement.child_by_field_name("right")?)?;
    if name.kind() != "identifier"
        || text(name, source) == "_"
        || expression.kind() != "call_expression"
        || !is_identifier(expression.child_by_field_name("function")?, "make", source)
    {
        return None;
    }
    let args: Vec<_> = parts(expression.child_by_field_name("arguments")?).collect();
    let channel = match args.as_slice() {
        [channel] => *channel,
        [channel, capacity] if i32::try_from(unsigned_integer(*capacity, source)?).is_ok() => {
            *channel
        }
        _ => return None,
    };
    let directed = channel
        .children(&mut channel.walk())
        .any(|part| part.kind() == "<-");
    (channel.kind() == "channel_type" && !directed).then_some(text(name, source))
}

fn guarded_progress<'tree>(
    launch: Node<'tree>,
    mutex: &str,
    channel: &str,
    source: &str,
    stock_close: bool,
) -> Option<Node<'tree>> {
    if launch.kind() != "go_statement" {
        return None;
    }
    let call = only(launch)?;
    let closure = call.child_by_field_name("function")?;
    if call.kind() != "call_expression"
        || closure.kind() != "func_literal"
        || closure.child_by_field_name("result").is_some()
        || parts(call.child_by_field_name("arguments")?)
            .next()
            .is_some()
        || parts(closure.child_by_field_name("parameters")?)
            .next()
            .is_some()
    {
        return None;
    }
    let body = statements(closure.child_by_field_name("body")?)?;
    let [lock, tail @ ..] = body.as_slice() else {
        return None;
    };
    if !lock_call(*lock, mutex, "Lock", source) {
        return None;
    }
    let progress = match tail {
        [progress] => *progress,
        [release, progress] if lock_call(*release, mutex, "Unlock", source) => *progress,
        [progress, release] if lock_call(*release, mutex, "Unlock", source) => *progress,
        _ => return None,
    };
    match progress.kind() {
        "send_statement" => {
            is_identifier(progress.child_by_field_name("channel")?, channel, source)
                .then_some(progress)
        }
        "expression_statement" if stock_close => {
            let call = only(progress)?;
            (call.kind() == "call_expression"
                && is_identifier(call.child_by_field_name("function")?, "close", source)
                && is_identifier(
                    only(call.child_by_field_name("arguments")?)?,
                    channel,
                    source,
                ))
            .then_some(progress)
        }
        _ => None,
    }
}

fn direct_receive<'tree>(
    statement: Node<'tree>,
    channel: &str,
    source: &str,
) -> Option<Node<'tree>> {
    let value = match statement.kind() {
        "expression_statement" => only(statement)?,
        "return_statement" => only(only(statement)?)?,
        "short_var_declaration" => only(statement.child_by_field_name("right")?)?,
        _ => return None,
    };
    (value.kind() == "unary_expression"
        && value.child_by_field_name("operator")?.kind() == "<-"
        && is_identifier(value.child_by_field_name("operand")?, channel, source))
    .then_some(value)
}

fn lock_call(statement: Node<'_>, receiver: &str, method: &str, source: &str) -> bool {
    if statement.kind() != "expression_statement"
        && !(method == "Unlock" && statement.kind() == "defer_statement")
    {
        return false;
    }
    only(statement)
        .filter(|call| call.kind() == "call_expression")
        .is_some_and(|call| {
            call.child_by_field_name("function")
                .and_then(|callee| selector(callee, source))
                == Some((receiver, method))
                && call
                    .child_by_field_name("arguments")
                    .is_some_and(|args| parts(args).next().is_none())
        })
}

fn imports_name(file: &File, name: &str) -> bool {
    descendants(file.root())
        .filter(|part| part.kind() == "import_spec")
        .filter_map(|part| {
            if let Some(alias) = part.child_by_field_name("name") {
                return Some(text(alias, &file.source));
            }
            let path =
                text(part.child_by_field_name("path")?, &file.source).trim_matches(['"', '`']);
            path.rsplit('/').next()
        })
        .any(|alias| alias == name)
}

fn is_identifier(node: Node<'_>, name: &str, source: &str) -> bool {
    node.kind() == "identifier" && text(node, source) == name
}

fn statements(body: Node<'_>) -> Option<Vec<Node<'_>>> {
    let body = only(body)?;
    (body.kind() == "statement_list").then(|| parts(body).collect())
}

fn only(node: Node<'_>) -> Option<Node<'_>> {
    let mut parts = parts(node);
    let first = parts.next()?;
    parts.next().is_none().then_some(first)
}

fn parts(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    children(node).filter(|node| !node.is_extra())
}
