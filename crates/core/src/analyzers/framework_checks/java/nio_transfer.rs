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
