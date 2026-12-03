use tree_sitter::Node;

use super::{
    children,
    data::{local_binding, previous},
    descendants, location, plain_string, text, AgentFinding,
};
use crate::analyzers::framework_checks::java::raw_socket::{
    decimal_payload, remote_endpoint, KOTLIN, SOCKET,
};

pub(super) fn inspect<'source>(
    path: &str,
    source: &'source str,
    root: Node<'_>,
    resolve: &impl Fn(&'source str) -> Option<&'source str>,
) -> Vec<AgentFinding> {
    descendants(root)
        .filter(|node| node.kind() == "call_expression" && !node.has_error())
        .filter_map(|write| {
            if write.parent()?.kind() != "block" {
                return None;
            }
            let (stream, method) = member_call(write, "write", source)?;
            let args = arguments(write)?;
            let [payload] = args.as_slice() else {
                return None;
            };
            if !decimal_payload(text(*payload, source)) {
                return None;
            }
            let (receiver, _) = member_call(stream, "getOutputStream", source)?;
            if !arguments(stream)?.is_empty() || receiver.kind() != "identifier" {
                return None;
            }
            let (name, declared_type, constructor) = local_binding(previous(write)?)?;
            if text(name, source).trim_matches('`') != text(receiver, source).trim_matches('`')
                || declared_type.is_some_and(|ty| resolve(text(ty, source)) != Some(SOCKET))
                || constructor.kind() != "call_expression"
            {
                return None;
            }
            let callee = constructor.named_child(0)?;
            let args = arguments(constructor)?;
            let [host, port] = args.as_slice() else {
                return None;
            };
            if resolve(text(callee, source)) != Some(SOCKET)
                || !remote_endpoint(plain_string(*host, source)?, text(*port, source))
            {
                return None;
            }
            Some(KOTLIN.finding(
                location(path, method, source),
                vec![location(path, constructor, source)],
            ))
        })
        .collect()
}

fn member_call<'tree>(
    call: Node<'tree>,
    expected: &str,
    source: &str,
) -> Option<(Node<'tree>, Node<'tree>)> {
    if call.kind() != "call_expression" {
        return None;
    }
    let navigation = call
        .named_child(0)
        .filter(|node| node.kind() == "navigation_expression")?;
    let receiver = navigation.named_child(0)?;
    let method = navigation.named_child(1)?;
    (navigation.child(1)?.kind() == "." && text(method, source) == expected)
        .then_some((receiver, method))
}

fn arguments(call: Node<'_>) -> Option<Vec<Node<'_>>> {
    let mut children = children(call).filter(|node| !node.is_extra());
    children.next()?;
    let args = children
        .next()
        .filter(|node| node.kind() == "value_arguments")?;
    if children.next().is_some() {
        return None;
    }
    super::children(args)
        .filter(|node| !node.is_extra())
        .map(|node| {
            if node.kind() != "value_argument" {
                return None;
            }
            let mut parts = super::children(node).filter(|part| !part.is_extra());
            let expression = parts.next()?;
            parts.next().is_none().then_some(expression)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use autoreview_langsupport::{parser_for, Language};

    #[test]
    fn tracks_the_same_resolved_raw_socket_from_kotlin() {
        let source = r#"import java.net.Socket as PlainSocket
fun send() {
    val socket = PlainSocket("socket.example.invalid", 443)
    socket.getOutputStream().write(1)
}
fun local() {
    val socket = PlainSocket("::ffff:127.0.0.1", 443)
    socket.getOutputStream().write(1)
}
fun wrapper() {
    val socket = PlainSocket("socket.example.invalid", 443)
    val tls = wrap(socket)
    tls.getOutputStream().write(1)
}
"#;
        let tree = parser_for(Language::Kotlin)
            .unwrap()
            .parse(source, None)
            .unwrap();
        assert!(!tree.root_node().has_error());
        let hits = super::super::inspect("SocketUse.kt", source, tree.root_node());
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].location.range.start_line, 4);
    }
}
