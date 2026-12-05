use autoreview_schema::{AgentFinding, Severity};
use tree_sitter::Node;

use super::web::node_calls::{BindingWrites, NodeCalls};
use super::{children, descendants, location, text, Rule};

const FILESYSTEM: &[&str] = &["node:fs", "fs"];

pub(super) const CHUNK_DECODING: Rule = Rule {
    id: "javascript-node-stream-decodes-utf8-per-chunk",
    category: "correctness",
    subcategories: &["io.framing"],
    title: "File stream decodes UTF-8 one buffer at a time",
    message: "A UTF-8 character can span multiple stream chunks. Set the stream encoding or use one streaming decoder that retains incomplete characters.",
    reference: "https://nodejs.org/api/string_decoder.html",
};

pub(super) const BACKPRESSURE: Rule = Rule {
    id: "javascript-node-file-write-loop-ignores-backpressure",
    category: "performance",
    subcategories: &["io.buffer-lifecycle"],
    title: "File write loop ignores the stream's backpressure signal",
    message: "This loop submits every chunk to the same file stream without observing write's return value. Pause on a false result until drain, or use a pipeline that propagates backpressure and errors.",
    reference: "https://nodejs.org/api/stream.html#writablewritechunk-encoding-callback",
};

pub(super) fn inspect(path: &str, source: &str, root: Node<'_>) -> Vec<AgentFinding> {
    if root.has_error()
        || !(source.contains("createReadStream") || source.contains("createWriteStream"))
    {
        return Vec::new();
    }
    let calls = NodeCalls::new(root, source);
    let writes = BindingWrites::new(root, &calls, FILESYSTEM);
    let mut findings = Vec::new();
    for node in descendants(root) {
        if let Some((decode, stream)) = decodes_data_event(node, source, &calls, &writes) {
            findings.push(CHUNK_DECODING.finding(
                location(path, decode, source),
                vec![location(path, stream, source)],
            ));
        }
        if let Some((write, stream)) = ignores_write_signal(node, &calls, &writes) {
            let mut finding = BACKPRESSURE.finding(
                location(path, write, source),
                vec![location(path, stream, source), location(path, node, source)],
            );
            finding.severity = Severity::Low;
            findings.push(finding);
        }
    }
    findings
}

fn decodes_data_event<'t>(
    on: Node<'t>,
    source: &str,
    calls: &NodeCalls<'t, '_>,
    writes: &BindingWrites<'_>,
) -> Option<(Node<'t>, Node<'t>)> {
    let (stream, "on") = call_member(on, calls)? else {
        return None;
    };
    let (_, "createReadStream") = calls.stable_api_method(stream, FILESYSTEM, writes)? else {
        return None;
    };
    // No options means the stream emits Buffer objects and chooses chunk boundaries.
    only_child(stream.child_by_field_name("arguments")?)?;
    let mut args = children(on.child_by_field_name("arguments")?).filter(|node| !node.is_extra());
    if !literal_is(args.next()?, source, "data") {
        return None;
    }
    let listener = args.next()?;
    if args.next().is_some() || !matches!(listener.kind(), "arrow_function" | "function_expression")
    {
        return None;
    }
    let parameter = listener.child_by_field_name("parameter").or_else(|| {
        let entry = only_child(listener.child_by_field_name("parameters")?)?;
        if entry.kind() == "required_parameter" {
            if entry.child_by_field_name("value").is_some() {
                return None;
            }
            entry.child_by_field_name("pattern")
        } else {
            Some(entry)
        }
    })?;
    if parameter.kind() != "identifier" {
        return None;
    }

    let action = single_action(listener.child_by_field_name("body")?)?;
    let decode = match action.kind() {
        "augmented_assignment_expression"
            if action.child_by_field_name("operator")?.kind() == "+="
                && action.child_by_field_name("left")?.kind() == "identifier" =>
        {
            action.child_by_field_name("right")?
        }
        "call_expression" if action.child_by_field_name("function")?.kind() == "identifier" => {
            only_child(action.child_by_field_name("arguments")?)?
        }
        _ => return None,
    };
    let (buffer, "toString") = call_member(decode, calls)? else {
        return None;
    };
    if calls.unique_binding(buffer)? != parameter {
        return None;
    }
    let mut encodings =
        children(decode.child_by_field_name("arguments")?).filter(|node| !node.is_extra());
    match (encodings.next(), encodings.next()) {
        (None, None) => Some((decode, stream)),
        (Some(encoding), None)
            if literal_is(encoding, source, "utf8") || literal_is(encoding, source, "utf-8") =>
        {
            Some((decode, stream))
        }
        _ => None,
    }
}

fn ignores_write_signal<'t>(
    repeat: Node<'t>,
    calls: &NodeCalls<'t, '_>,
    writes: &BindingWrites<'_>,
) -> Option<(Node<'t>, Node<'t>)> {
    if repeat.kind() != "for_in_statement"
        || repeat.child_by_field_name("operator")?.kind() != "of"
        || repeat.child_by_field_name("kind")?.kind() != "const"
    {
        return None;
    }
    let loop_binding = repeat.child_by_field_name("left")?;
    let iterable = repeat.child_by_field_name("right")?;
    // A parameter can provide an arbitrary number of chunks.
    let parameter = calls.unique_binding(iterable)?;
    if !matches!(
        parameter.parent()?.kind(),
        "formal_parameters" | "required_parameter"
    ) {
        return None;
    }
    let write = single_action(repeat.child_by_field_name("body")?)?;
    let (writer, "write") = call_member(write, calls)? else {
        return None;
    };
    let chunk = only_child(write.child_by_field_name("arguments")?)?;
    if calls.unique_binding(chunk)? != loop_binding {
        return None;
    }
    let writer_binding = calls.unique_binding(writer)?;
    let stream = calls.const_initializer(writer)?;
    let declarator = writer_binding.parent()?;
    let declaration = declarator.parent()?;
    let previous = std::iter::successors(repeat.prev_named_sibling(), Node::prev_named_sibling)
        .find(|node| !node.is_extra())?;
    if declaration != previous || only_child(declaration)? != declarator {
        return None;
    }
    let (_, "createWriteStream") = calls.stable_api_method(stream, FILESYSTEM, writes)? else {
        return None;
    };
    Some((write, stream))
}

fn single_action(body: Node<'_>) -> Option<Node<'_>> {
    let statement = if body.kind() == "statement_block" {
        only_child(body)?
    } else {
        body
    };
    if statement.kind() == "expression_statement" {
        only_child(statement)
    } else {
        Some(statement)
    }
}

fn call_member<'t, 's>(call: Node<'t>, calls: &NodeCalls<'t, 's>) -> Option<(Node<'t>, &'s str)> {
    if call.kind() != "call_expression" || call.child_by_field_name("optional_chain").is_some() {
        return None;
    }
    let callee = call.child_by_field_name("function")?;
    if callee.child_by_field_name("optional_chain").is_some() {
        return None;
    }
    calls.member(callee)
}

fn only_child(node: Node<'_>) -> Option<Node<'_>> {
    let mut parts = children(node).filter(|node| !node.is_extra());
    let part = parts.next()?;
    parts.next().is_none().then_some(part)
}

fn literal_is(node: Node<'_>, source: &str, value: &str) -> bool {
    let raw = text(node, source);
    node.kind() == "string"
        && (raw
            .strip_prefix('\'')
            .and_then(|value| value.strip_suffix('\''))
            == Some(value)
            || raw
                .strip_prefix('"')
                .and_then(|value| value.strip_suffix('"'))
                == Some(value))
}
