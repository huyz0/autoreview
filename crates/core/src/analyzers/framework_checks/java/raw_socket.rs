use std::net::IpAddr;

use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{
    children, descendants, jdk,
    transport::{arguments, constructor_of, local_origin, one_argument},
    Hierarchy, Java,
};
use crate::analyzers::framework_checks::{location, Rule};

pub(super) const SOCKET: &str = "java.net.Socket";

const JAVA: Rule = Rule {
    id: "java-plain-socket-cleartext-write",
    category: "security",
    subcategories: &["transport.cleartext"],
    title: "Java writes to a remote socket without TLS",
    message: "Establish a verified TLS connection before writing to the remote socket.",
    reference: "https://docs.oracle.com/en/java/javase/25/docs/api/java.base/java/net/Socket.html",
};

pub(super) const KOTLIN: Rule = Rule {
    id: "kotlin-plain-socket-cleartext-write",
    title: "Kotlin writes to a remote socket without TLS",
    ..JAVA
};

pub(in crate::analyzers::framework_checks) const RULES: [&Rule; 2] = [&JAVA, &KOTLIN];

pub(super) fn java_findings(java: &Java<'_>, types: &Hierarchy) -> Vec<AgentFinding> {
    descendants(java.root)
        .filter(|node| {
            node.kind() == "method_invocation" && java.field(*node, "name") == Some("write")
        })
        .filter_map(|call| java_write(java, types, call))
        .collect()
}

fn java_write<'tree>(
    java: &Java<'tree>,
    types: &Hierarchy,
    call: Node<'tree>,
) -> Option<AgentFinding> {
    if call.has_error() {
        return None;
    }
    let statement = call
        .parent()
        .filter(|node| node.kind() == "expression_statement")?;
    if statement.parent()?.kind() != "block"
        || !one_argument(call).is_some_and(|payload| java_payload(java, payload))
    {
        return None;
    }
    let stream = call.child_by_field_name("object")?;
    if stream.kind() != "method_invocation"
        || java.field(stream, "name") != Some("getOutputStream")
        || arguments(stream)?.next().is_some()
    {
        return None;
    }
    let receiver = stream.child_by_field_name("object")?;
    if receiver.kind() != "identifier" {
        return None;
    }
    let (creation, binding) = local_origin(java, receiver, true)?;
    let declaration = binding?.parent()?;
    let previous = std::iter::successors(statement.prev_named_sibling(), Node::prev_named_sibling)
        .find(|node| !node.is_extra())?;
    if declaration != previous
        || children(declaration)
            .filter(|node| node.kind() == "variable_declarator")
            .count()
            != 1
        || !constructor_of(java, types, creation, SOCKET)
    {
        return None;
    }
    let mut target = arguments(creation)?;
    let host = jdk::literal(java, target.next()?)?;
    let port = target.next()?;
    if port.kind() != "decimal_integer_literal"
        || target.next().is_some()
        || !remote_endpoint(host, java.text(port))
    {
        return None;
    }
    Some(JAVA.finding(
        location(java.path, call.child_by_field_name("name")?, java.source),
        vec![location(java.path, creation, java.source)],
    ))
}

fn java_payload(java: &Java<'_>, node: Node<'_>) -> bool {
    if node.kind() == "decimal_integer_literal" {
        return decimal_payload(java.text(node));
    }
    if node.kind() != "array_creation_expression" || java.field(node, "type") != Some("byte") {
        return false;
    }
    let mut dimensions =
        children(node).filter(|part| matches!(part.kind(), "dimensions" | "dimensions_expr"));
    dimensions
        .next()
        .is_some_and(|part| java.text(part) == "[]")
        && dimensions.next().is_none()
        && node
            .child_by_field_name("value")
            .is_some_and(|initializer| {
                initializer.kind() == "array_initializer"
                    && children(initializer).any(|part| !part.is_extra())
            })
}

pub(super) fn decimal_payload(value: &str) -> bool {
    value.bytes().all(|byte| byte.is_ascii_digit()) && value.parse::<i32>().is_ok()
}

pub(super) fn remote_endpoint(host: &str, port: &str) -> bool {
    if port.is_empty()
        || !port.bytes().all(|byte| byte.is_ascii_digit())
        || !port.parse::<u16>().is_ok_and(|port| port > 0)
    {
        return false;
    }
    let address = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(address) = address.parse::<IpAddr>() {
        let address = match address {
            IpAddr::V6(addr) => addr.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(address),
            IpAddr::V4(_) => address,
        };
        return !address.is_loopback()
            && !address.is_unspecified()
            && !address.is_multicast()
            && !matches!(address, IpAddr::V4(ipv4) if ipv4.is_broadcast());
    }
    let normalized = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
    let Some((_, suffix)) = normalized.rsplit_once('.') else {
        return false;
    };
    normalized != "localhost.localdomain"
        && normalized.len() <= 253
        && suffix != "localhost"
        && suffix.bytes().any(|byte| byte.is_ascii_alphabetic())
        && normalized.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_writes_on_the_same_plain_remote_socket() {
        let workspace = tempfile::tempdir().unwrap();
        let path = "SocketUse.java";
        let source = r#"import java.net.Socket;
class SocketUse {
    void plain() throws Exception {
        Socket transport = new Socket("socket.example.invalid", 443);
        transport.getOutputStream().write(1);
    }
    void local() throws Exception {
        Socket transport = new Socket("[::ffff:127.0.0.1]", 443);
        transport.getOutputStream().write(1);
    }
    void unresolved(Socket other) throws Exception {
        Socket transport = new Socket("socket.example.invalid", 443);
        other.getOutputStream().write(1);
    }
}
"#;
        std::fs::write(workspace.path().join(path), source).unwrap();
        let findings = super::super::run(workspace.path(), &[path.into()]);
        let hits: Vec<_> = findings
            .iter()
            .filter(|hit| hit.source.rule_id.as_deref() == Some(JAVA.id))
            .map(|hit| hit.location.range.start_line)
            .collect();
        assert_eq!(hits, [5]);
    }
}
