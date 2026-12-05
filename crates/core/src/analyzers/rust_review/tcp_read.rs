use autoreview_schema::Severity;
use tree_sitter::Node;

use super::basics::call_path;
use super::syntax::{
    arguments, attributes, borrowed_binding, children, is_comment, preceding, try_operand, Source,
};
use super::{Review, RustReviewRule};

pub(super) const CONNECT_ONLY: RustReviewRule = RustReviewRule {
    id: "rust-connect-timeout-leaves-blocking-read-unbounded",
    category: "correctness",
    severity: Severity::Low,
    semantic: false,
    title: "TCP connect timeout leaves the next read without a timeout",
    message: "The connection timeout applies only while connecting. This read uses the newly opened socket before a read timeout is configured. Set a read timeout or use a deadline around the read if it needs to finish within a budget.",
    reference: "https://doc.rust-lang.org/std/net/struct.TcpStream.html#method.set_read_timeout",
    cwe: None,
};

pub(super) const FIXED_FIELD: RustReviewRule = RustReviewRule {
    id: "rust-tcp-read-assumes-complete-fixed-width-field",
    category: "correctness",
    severity: Severity::Medium,
    semantic: false,
    title: "One TCP read is used as a complete fixed-width field",
    message: "TCP can split these field bytes across reads. The conversion expects an exact width but uses only the bytes from this one read. Accumulate the complete field before decoding it.",
    reference: "https://doc.rust-lang.org/std/io/trait.Read.html#method.read_exact",
    cwe: None,
};

pub(super) fn check<'t>(review: &mut Review<'t, '_>, statement: Node<'t>) {
    if matches!(statement.kind(), "let_declaration" | "expression_statement") {
        if let Some((read, connect)) = unbounded_read(&review.source, statement) {
            review.report_related(&CONNECT_ONLY, read, &[connect]);
        }
    }
    if statement.kind() == "let_declaration" {
        if let Some((parse, read)) = fixed_field(&review.source, statement) {
            review.report_related(&FIXED_FIELD, parse, &[read]);
        }
    }
}

fn unbounded_read<'t>(
    source: &Source<'t, '_>,
    statement: Node<'t>,
) -> Option<(Node<'t>, Node<'t>)> {
    let consumed = if statement.kind() == "let_declaration" {
        statement.child_by_field_name("value")?
    } else {
        statement.named_child(0)?
    };
    let read = try_operand(consumed)?;
    if !matches!(
        call_path(source, read).as_deref(),
        Some(
            "std::io::Read::read"
                | "std::io::Read::read_exact"
                | "std::io::Read::read_to_end"
                | "std::io::Read::read_to_string"
        )
    ) {
        return None;
    }
    let mut args = arguments(read);
    let stream = mutable_receiver(source, args.next()?)?;
    let destination = args.next()?;
    if destination.kind() != "identifier" && borrowed_binding(source, destination, true).is_none() {
        return None;
    }
    if stream.kind() != "let_declaration"
        || preceding(statement)? != stream
        || attributes(stream).next().is_some()
    {
        return None;
    }
    let connect = try_operand(stream.child_by_field_name("value")?)?;
    (call_path(source, connect).as_deref() == Some("std::net::TcpStream::connect_timeout"))
        .then_some((read, connect))
}

fn fixed_field<'t>(source: &Source<'t, '_>, statement: Node<'t>) -> Option<(Node<'t>, Node<'t>)> {
    let parse = statement.child_by_field_name("value")?;
    if !fixed_integer_decoder(source, parse) {
        return None;
    }
    let converted = try_operand(arguments(parse).next()?)?;
    if !matches!(
        call_path(source, converted).as_deref(),
        Some("std::convert::TryInto::try_into" | "core::convert::TryInto::try_into")
    ) {
        return None;
    }
    let bytes = argument_borrow(arguments(converted).next()?, false)?;
    if bytes.kind() != "index_expression" {
        return None;
    }
    let mut index = children(bytes).filter(|part| !is_comment(*part));
    let buffer = source.declaration(index.next()?)?;
    let range = index.next()?;
    if range.kind() != "range_expression" || range.child(0)?.kind() != ".." {
        return None;
    }
    let mut ends = children(range).filter(|part| !is_comment(*part));
    let count = source.local_binding(ends.next()?)?;
    if ends.next().is_some() || preceding(statement)? != count || attributes(count).next().is_some()
    {
        return None;
    }

    let read = try_operand(count.child_by_field_name("value")?)?;
    if call_path(source, read).as_deref() != Some("std::io::Read::read") {
        return None;
    }
    let mut args = arguments(read);
    let stream = mutable_receiver(source, args.next()?)?;
    let destination = args.next()?;
    if mutable_receiver(source, destination)? != buffer || !standard_byte_buffer(source, buffer) {
        return None;
    }
    let stream_type = stream.child_by_field_name("type")?;
    let stream_type = if stream_type.kind() == "reference_type" {
        stream_type.child_by_field_name("type")?
    } else {
        stream_type
    };
    (attributes(stream).next().is_none()
        && source.external_path(stream_type).as_deref() == Some("std::net::TcpStream"))
    .then_some((parse, read))
}

fn fixed_integer_decoder<'t>(source: &Source<'t, '_>, parse: Node<'t>) -> bool {
    const TYPES: &[&str] = &["u16", "u32", "u64", "u128", "i16", "i32", "i64", "i128"];
    if parse.kind() != "call_expression" {
        return false;
    }
    parse
        .child_by_field_name("function")
        .is_some_and(|function| {
            let Some(owner) = function.child_by_field_name("path") else {
                return false;
            };
            let Some(method) = function.child_by_field_name("name") else {
                return false;
            };
            if !matches!(
                source.text(method),
                "from_be_bytes" | "from_le_bytes" | "from_ne_bytes"
            ) {
                return false;
            }
            let path = source.external_path(owner);
            let primitive = path.as_deref().and_then(|path| {
                path.strip_prefix("std::primitive::")
                    .or_else(|| path.strip_prefix("core::primitive::"))
            });
            TYPES.iter().any(|ty| {
                primitive == Some(*ty)
                    || source.unshadowed_primitive(owner, ty)
                    || source.unshadowed_prelude(owner, ty)
            })
        })
}

fn standard_byte_buffer<'t>(source: &Source<'t, '_>, binding: Node<'t>) -> bool {
    if attributes(binding).next().is_some() {
        return false;
    }
    let Some(mut ty) = binding.child_by_field_name("type") else {
        return false;
    };
    if ty.kind() == "reference_type" {
        let Some(inner) = ty.child_by_field_name("type") else {
            return false;
        };
        ty = inner;
    }
    ty.kind() == "array_type"
        && ty.child_by_field_name("element").is_some_and(|element| {
            source.unshadowed_primitive(element, "u8")
                || matches!(
                    source.external_path(element).as_deref(),
                    Some("std::primitive::u8" | "core::primitive::u8")
                )
        })
}

fn argument_borrow(node: Node<'_>, mutable: bool) -> Option<Node<'_>> {
    if node.kind() != "reference_expression"
        || children(node).any(|part| part.kind() == "mutable_specifier") != mutable
    {
        return None;
    }
    node.child_by_field_name("value")
}

fn mutable_receiver<'t>(source: &Source<'t, '_>, receiver: Node<'t>) -> Option<Node<'t>> {
    borrowed_binding(source, receiver, true).or_else(|| source.declaration(receiver))
}

#[cfg(test)]
mod tests {
    use super::{CONNECT_ONLY, FIXED_FIELD};
    use crate::analyzers::rust_review::analyze_file;

    fn hits(source: &str, id: &str) -> usize {
        analyze_file("src/lib.rs", source)
            .iter()
            .filter(|finding| finding.source.rule_id.as_deref() == Some(id))
            .count()
    }

    #[test]
    fn distinguishes_the_connect_budget_from_the_next_blocking_read() {
        let source = r#"
            use std::{io::{Read, Result}, net::{SocketAddr, TcpStream as Stream}, time::Duration};
            pub fn receive(addr: &SocketAddr, budget: Duration, buf: &mut [u8]) -> Result<()> {
                let mut socket = Stream::connect_timeout(addr, budget)?;
                Read::read_exact(&mut socket, buf)?;
                Ok(())
            }
        "#;
        assert_eq!(hits(source, CONNECT_ONLY.id), 1);
        for clean in [
            source.replace("Read::read_exact", "custom::read_exact"),
            source.replace(
                "Read::read_exact(&mut socket",
                "Read::read_exact(&mut different",
            ),
            source.replace(
                "let mut socket = Stream::connect_timeout(addr, budget)?;",
                "let mut socket = Stream::connect(addr)?;",
            ),
            source.replace(
                "Read::read_exact",
                "socket.set_read_timeout(Some(budget))?; Read::read_exact",
            ),
            source.replace("socket, buf", "socket, { configure(); buf }"),
            source.replace("TcpStream as Stream", "Other as Stream"),
        ] {
            assert_eq!(hits(&clean, CONNECT_ONLY.id), 0, "{clean}");
        }
    }

    #[test]
    fn detects_a_single_tcp_chunk_being_used_as_an_exact_width_integer() {
        let source = r#"
            use std::{io::Read, net::TcpStream as Stream};
            pub fn receive(socket: &mut Stream, buf: &mut [u8]) -> Result<u32, Box<dyn std::error::Error>> {
                let count = Read::read(socket, buf)?;
                let field = u32::from_be_bytes(std::convert::TryInto::try_into(&buf[..count])?);
                Ok(field)
            }
        "#;
        assert_eq!(hits(source, FIXED_FIELD.id), 1);
        assert_eq!(
            hits(
                &source.replace(
                    "u32::from_be_bytes",
                    "::core::primitive::u32::from_le_bytes"
                ),
                FIXED_FIELD.id
            ),
            1
        );
        for clean in [
            source.replace("TcpStream as Stream", "SocketAddr as Stream"),
            source.replace("&buf[..count]", "&other[..count]"),
            source.replace("&buf[..count]", "&buf[..4]"),
            source.replace("&buf[..count]", "&buf[..=count]"),
            source.replace("Read::read(socket", "custom::read(socket"),
            source.replace(
                "let count = Read::read(socket, buf)?;",
                "Read::read_exact(socket, &mut buf[..4])?;",
            ),
            source.replace("TryInto::try_into", "custom::adapt"),
            format!("type u32 = Custom;\n{source}"),
        ] {
            assert_eq!(hits(&clean, FIXED_FIELD.id), 0, "{clean}");
        }
    }
}
