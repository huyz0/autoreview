use autoreview_schema::Severity;
use tree_sitter::Node;

use super::basics::call_path;
use super::syntax::{
    arguments, attributes, borrowed_binding, children, is_comment, preceding, try_operand,
    visible_first_byte, Source,
};
use super::{Review, RustReviewRule};

pub(super) const RULE: RustReviewRule = RustReviewRule {
    id: "rust-response-read-waits-before-request-eof",
    category: "correctness",
    severity: Severity::Medium,
    semantic: false,
    title: "Response read starts while the peer is waiting for request EOF",
    message: "The peer reads the request to EOF before writing a response. This endpoint waits for that response with its write half still open. Shut down the write half after sending the request or use explicit framing on both endpoints.",
    reference: "https://doc.rust-lang.org/std/os/unix/net/struct.UnixStream.html#method.shutdown",
    cwe: None,
};

pub(super) fn check<'t>(review: &mut Review<'t, '_>, node: Node<'t>) {
    if node.kind() != "expression_statement" {
        return;
    }
    if let Some((read, evidence)) = waits_before_eof(&review.source, node) {
        review.report_related(&RULE, read, &evidence);
    }
}

fn waits_before_eof<'t>(
    source: &Source<'t, '_>,
    statement: Node<'t>,
) -> Option<(Node<'t>, [Node<'t>; 3])> {
    let read = try_operand(statement.named_child(0)?)?;
    if call_path(source, read).as_deref() != Some("std::io::Read::read_exact") {
        return None;
    }
    let mut args = arguments(read);
    let client = borrowed_binding(source, args.next()?, true)?;
    let buffer = source.declaration(args.next()?)?;
    if !nonempty_response_buffer(source, buffer) {
        return None;
    }

    let send = preceding(statement)?;
    if send.kind() != "expression_statement" {
        return None;
    }
    let send_call = try_operand(send.named_child(0)?)?;
    if call_path(source, send_call).as_deref() != Some("std::io::Write::write_all")
        || borrowed_binding(source, arguments(send_call).next()?, true)? != client
    {
        return None;
    }
    let worker = preceding(send)?;
    let server = preceding(worker)?;
    let pair = preceding(client)?;
    if client.kind() != "let_declaration"
        || preceding(server)? != client
        || [pair, client, server, worker]
            .iter()
            .any(|node| node.kind() != "let_declaration" || attributes(*node).next().is_some())
    {
        return None;
    }
    let pair_call = try_operand(pair.child_by_field_name("value")?)?;
    if call_path(source, pair_call).as_deref() != Some("std::os::unix::net::UnixStream::pair")
        || field_of(source, client, "0")? != pair
        || field_of(source, server, "1")? != pair
    {
        return None;
    }
    let spawn = worker.child_by_field_name("value")?;
    if call_path(source, spawn).as_deref() != Some("std::thread::spawn") {
        return None;
    }
    let peer_read = eof_before_reply(
        source,
        arguments(spawn).next()?,
        source.text(server.child_by_field_name("pattern")?),
    )?;
    Some((read, [pair_call, send_call, peer_read]))
}

fn nonempty_response_buffer<'t>(source: &Source<'t, '_>, binding: Node<'t>) -> bool {
    (|| {
        if binding.kind() != "parameter" || attributes(binding).next().is_some() {
            return None;
        }
        let reference = binding.child_by_field_name("type")?;
        if reference.kind() != "reference_type" {
            return None;
        }
        let array = reference.child_by_field_name("type")?;
        if array.kind() != "array_type"
            || !source.unshadowed_primitive(array.child_by_field_name("element")?, "u8")
        {
            return None;
        }
        let length = array.child_by_field_name("length")?;
        Some(length.kind() == "integer_literal" && source.text(length).parse::<u16>().ok()? > 0)
    })()
    .unwrap_or(false)
}

fn field_of<'t>(source: &Source<'t, '_>, binding: Node<'t>, field: &str) -> Option<Node<'t>> {
    let value = binding.child_by_field_name("value")?;
    if value.kind() != "field_expression"
        || source.text(value.child_by_field_name("field")?) != field
    {
        return None;
    }
    source.local_binding(value.child_by_field_name("value")?)
}

fn eof_before_reply<'t>(
    source: &Source<'t, '_>,
    closure: Node<'t>,
    server: &str,
) -> Option<Node<'t>> {
    if closure.kind() != "closure_expression"
        || closure.child(0)?.kind() != "move"
        || children(closure.child_by_field_name("parameters")?).any(|part| !is_comment(part))
    {
        return None;
    }
    let body = closure.child_by_field_name("body")?;
    let mut statements = children(body).filter(|node| !is_comment(*node));
    let intake = statements.next()?;
    if intake.kind() != "let_declaration" {
        return None;
    }
    let intake_name = intake.child_by_field_name("pattern")?;
    if intake_name.kind() != "identifier"
        || source.text(intake_name) == server
        || !fresh_vec(source, intake.child_by_field_name("value")?)
    {
        return None;
    }
    let read = try_operand(statements.next()?.named_child(0)?)?;
    let reply = statements.next()?;
    let send = if reply.kind() == "expression_statement" {
        let action = reply.named_child(0)?;
        try_operand(action).unwrap_or(action)
    } else {
        reply
    };
    if call_path(source, read).as_deref() != Some("std::io::Read::read_to_end")
        || call_path(source, send).as_deref() != Some("std::io::Write::write_all")
    {
        return None;
    }
    let mut read_args = arguments(read);
    let mut send_args = arguments(send);
    (borrows_name(source, read_args.next()?, server)
        && borrows_name(source, read_args.next()?, source.text(intake_name))
        && borrows_name(source, send_args.next()?, server)
        && visible_first_byte(source, send_args.next()?))
    .then_some(read)
}

fn fresh_vec<'t>(source: &Source<'t, '_>, value: Node<'t>) -> bool {
    if value.kind() != "call_expression" || arguments(value).next().is_some() {
        return false;
    }
    if matches!(
        call_path(source, value).as_deref(),
        Some("std::vec::Vec::new" | "alloc::vec::Vec::new")
    ) {
        return true;
    }
    value
        .child_by_field_name("function")
        .is_some_and(|function| {
            function
                .child_by_field_name("path")
                .is_some_and(|owner| source.unshadowed_prelude(owner, "Vec"))
                && function
                    .child_by_field_name("name")
                    .is_some_and(|name| source.text(name) == "new")
        })
}

fn borrows_name(source: &Source<'_, '_>, value: Node<'_>, expected: &str) -> bool {
    value.kind() == "reference_expression"
        && children(value).any(|part| part.kind() == "mutable_specifier")
        && value
            .child_by_field_name("value")
            .is_some_and(|name| name.kind() == "identifier" && source.text(name) == expected)
}

#[cfg(test)]
mod tests {
    use super::RULE;
    use crate::analyzers::rust_review::analyze_file;

    fn hits(source: &str) -> usize {
        analyze_file("src/lib.rs", source)
            .iter()
            .filter(|finding| finding.source.rule_id.as_deref() == Some(RULE.id))
            .count()
    }

    #[test]
    fn relates_both_socket_endpoints_to_an_eof_gated_response() {
        let source = r#"
            use std::{io::{Read, Result, Write}, os::unix::net::UnixStream, thread};
            pub fn exchange(reply: &mut [u8; 2]) -> Result<()> {
                let pair = UnixStream::pair()?;
                let mut client = pair.0;
                let mut server = pair.1;
                let _peer = thread::spawn(move || {
                    let mut intake = Vec::new();
                    Read::read_to_end(&mut server, &mut intake)?;
                    Write::write_all(&mut server, b"ok")
                });
                Write::write_all(&mut client, b"request")?;
                Read::read_exact(&mut client, reply)?;
                Ok(())
            }
        "#;
        assert_eq!(hits(source), 1);
        for clean in [
            source.replace(
                "Read::read_exact(&mut client",
                "client.shutdown(std::net::Shutdown::Write)?; Read::read_exact(&mut client",
            ),
            source.replace("Read::read_to_end", "Read::read"),
            source.replace(
                "Vec::new()",
                "{ Write::write_all(&mut server, b\"ok\")?; Vec::new() }",
            ),
            source.replace("reply: &mut [u8; 2]", "reply: &mut [u8; 0]"),
            source.replace(
                "Write::write_all(&mut server",
                "Write::write_all(&mut other",
            ),
            source.replace("let mut server = pair.1;", "let mut server = other_pair.1;"),
            source.replace(
                "Write::write_all(&mut client",
                "Write::write_all(&mut different",
            ),
        ] {
            assert_eq!(hits(&clean), 0, "{clean}");
        }
    }
}
