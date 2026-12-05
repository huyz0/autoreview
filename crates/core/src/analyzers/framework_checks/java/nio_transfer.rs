use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::super::{adjacent_statement, Rule};
use super::{bindings, children, descendants, jdk, sql, transport, Hierarchy, Java};

pub(in crate::analyzers::framework_checks) const PARTIAL_WRITE: Rule = Rule {
    id: "java-nio-clears-buffer-after-partial-write",
    category: "correctness",
    subcategories: &["persistence.data-integrity"],
    title: "Clearing a partially written buffer loses pending output",
    message: "This branch confirms that the write left pending bytes in the same buffer. Drain them or compact the buffer before reading more data into it.",
    reference: "https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/nio/ByteBuffer.html#compact()",
};

pub(in crate::analyzers::framework_checks) const ACTIVE_VIEW: Rule = Rule {
    id: "java-async-channel-write-shares-reused-buffer",
    category: "correctness",
    subcategories: &["persistence.data-integrity"],
    title: "Pending asynchronous write shares the buffer being modified",
    message: "The submitted ByteBuffer view shares storage with this buffer. The pending path modifies the same bytes before write completion is observed. Pass an independent copy or wait for the write to finish before modifying the buffer.",
    reference: "https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/nio/channels/AsynchronousFileChannel.html#write(java.nio.ByteBuffer,long)",
};

const BUFFER: &[&str] = &["java.nio.ByteBuffer"];
const DUPLEX: &[&str] = &[
    "java.nio.channels.ByteChannel",
    "java.nio.channels.SeekableByteChannel",
    "java.nio.channels.FileChannel",
    "java.nio.channels.SocketChannel",
    "java.nio.channels.DatagramChannel",
];

pub(super) fn findings(java: &Java<'_>, types: &Hierarchy) -> Vec<AgentFinding> {
    if java.root.has_error() {
        return Vec::new();
    }
    descendants(java.root)
        .filter(|node| node.kind() == "if_statement")
        .filter_map(|guard| {
            let remaining = sql::unwrap(guard.child_by_field_name("condition")?);
            let buffer = buffer_operation(java, types, remaining, "hasRemaining")?;
            let write_statement = adjacent_statement(guard, Node::prev_named_sibling)?;
            let write = statement_call(write_statement)?;
            let flip = statement_call(adjacent_statement(
                write_statement,
                Node::prev_named_sibling,
            )?)?;
            if write.kind() != "method_invocation"
                || java.field(write, "name") != Some("write")
                || channel_operand(java, types, write, "java.nio.channels.WritableByteChannel")?
                    != buffer
                || buffer_operation(java, types, flip, "flip")? != buffer
            {
                return None;
            }

            let block = guard.child_by_field_name("consequence")?;
            if block.kind() != "block" {
                return None;
            }
            let mut body = children(block).filter(|part| !part.is_extra());
            let clear = statement_call(body.next()?)?;
            let read = statement_call(body.next()?)?;
            if buffer_operation(java, types, clear, "clear")? != buffer
                || read.kind() != "method_invocation"
                || java.field(read, "name") != Some("read")
                || channel_operand(java, types, read, "java.nio.channels.ReadableByteChannel")?
                    != buffer
            {
                return None;
            }
            Some(
                PARTIAL_WRITE.finding(
                    java.location(clear),
                    [flip, write, remaining, read, buffer]
                        .into_iter()
                        .map(|node| java.location(node))
                        .collect(),
                ),
            )
        })
        .collect()
}

pub(super) fn async_findings(java: &Java<'_>, types: &Hierarchy) -> Vec<AgentFinding> {
    if java.root.has_error() {
        return Vec::new();
    }
    descendants(java.root)
        .filter(|node| node.kind() == "if_statement")
        .filter_map(|guard| {
            let pending = sql::unwrap(guard.child_by_field_name("condition")?);
            let future = incomplete_future(java, types, pending)?;
            let declaration = adjacent_statement(guard, Node::prev_named_sibling)?;
            if future.parent()? != declaration
                || declaration.kind() != "local_variable_declaration"
                || children(declaration)
                    .filter(|part| part.kind() == "variable_declarator")
                    .count()
                    != 1
            {
                return None;
            }
            let submit = future.child_by_field_name("value")?;
            let (view, buffer) = async_write(java, types, submit)?;
            let body = guard.child_by_field_name("consequence")?;
            let head = if body.kind() == "block" {
                children(body).find(|part| !part.is_extra())?
            } else {
                body
            };
            let reuse = statement_call(head)?;
            if modified_byte(java, types, reuse)? != buffer {
                return None;
            }
            Some(
                ACTIVE_VIEW.finding(
                    java.location(reuse),
                    [submit, view, pending]
                        .into_iter()
                        .map(|part| java.location(part))
                        .collect(),
                ),
            )
        })
        .collect()
}

fn incomplete_future<'t>(
    java: &Java<'t>,
    types: &Hierarchy,
    pending: Node<'t>,
) -> Option<Node<'t>> {
    if pending.kind() != "unary_expression" || java.field(pending, "operator") != Some("!") {
        return None;
    }
    let test = sql::unwrap(pending.child_by_field_name("operand")?);
    if test.kind() != "method_invocation"
        || java.field(test, "name") != Some("isDone")
        || transport::arguments(test)?.next().is_some()
    {
        return None;
    }
    local_of_type(
        java,
        types,
        test.child_by_field_name("object")?,
        &["java.util.concurrent.Future"],
    )
}

fn async_write<'t>(
    java: &Java<'t>,
    types: &Hierarchy,
    submit: Node<'t>,
) -> Option<(Node<'t>, Node<'t>)> {
    if submit.kind() != "method_invocation" || java.field(submit, "name") != Some("write") {
        return None;
    }
    let receiver = submit.child_by_field_name("object")?;
    local_of_type(
        java,
        types,
        receiver,
        &["java.nio.channels.AsynchronousFileChannel"],
    )?;
    let mut args = transport::arguments(submit)?;
    let view = args.next()?;
    let position = args.next()?;
    if args.next().is_some()
        || position.kind() != "decimal_integer_literal"
        || view.kind() != "method_invocation"
        || !matches!(
            java.field(view, "name")?,
            "slice" | "duplicate" | "asReadOnlyBuffer"
        )
        || transport::arguments(view)?.next().is_some()
    {
        return None;
    }
    let owner = local_of_type(java, types, view.child_by_field_name("object")?, BUFFER)?;
    Some((view, owner))
}

fn modified_byte<'t>(java: &Java<'t>, types: &Hierarchy, call: Node<'t>) -> Option<Node<'t>> {
    if call.kind() != "method_invocation" || java.field(call, "name") != Some("put") {
        return None;
    }
    let byte = transport::one_argument(call)?;
    if byte.kind() != "cast_expression"
        || java.field(byte, "type") != Some("byte")
        || byte.child_by_field_name("value")?.kind() != "decimal_integer_literal"
    {
        return None;
    }
    local_of_type(java, types, call.child_by_field_name("object")?, BUFFER)
}

fn buffer_operation<'t>(
    java: &Java<'t>,
    types: &Hierarchy,
    call: Node<'t>,
    operation: &str,
) -> Option<Node<'t>> {
    if call.kind() != "method_invocation"
        || java.field(call, "name") != Some(operation)
        || transport::arguments(call)?.next().is_some()
    {
        return None;
    }
    local_of_type(java, types, call.child_by_field_name("object")?, BUFFER)
}

fn channel_operand<'t>(
    java: &Java<'t>,
    types: &Hierarchy,
    call: Node<'t>,
    channel: &str,
) -> Option<Node<'t>> {
    let receiver = call.child_by_field_name("object")?;
    local_of_type(java, types, receiver, &[channel])
        .or_else(|| local_of_type(java, types, receiver, DUPLEX))?;
    local_of_type(java, types, transport::one_argument(call)?, BUFFER)
}

fn local_of_type<'t>(
    java: &Java<'t>,
    types: &Hierarchy,
    reference: Node<'t>,
    candidates: &[&str],
) -> Option<Node<'t>> {
    let reference = sql::unwrap(reference);
    if reference.kind() != "identifier" {
        return None;
    }
    let (binding, ty) = bindings::visible_value(java, reference, java.text(reference))?;
    if binding
        .parent()
        .and_then(|parent| parent.parent())
        .is_some_and(|parent| parent.kind() == "field_declaration")
    {
        return None;
    }
    candidates
        .iter()
        .any(|qualified| jdk::type_name_is(java, types, ty, qualified))
        .then_some(binding)
}

fn statement_call(statement: Node<'_>) -> Option<Node<'_>> {
    (statement.kind() == "expression_statement")
        .then(|| children(statement).find(|part| !part.is_extra()))
        .flatten()
}
