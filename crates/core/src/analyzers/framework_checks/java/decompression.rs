use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::super::Rule;
use super::{bindings, children, descendants, jdk, transport, Hierarchy, Java};

pub(in crate::analyzers::framework_checks) const RULE: Rule = Rule {
    id: "java-encoded-input-limit-leaves-decoded-bytes-uncapped",
    category: "security",
    subcategories: &["resource-limits.decompression"],
    title: "Compressed input limit leaves decoded bytes uncapped",
    message: "The byte limit applies before decompression. This read accumulates all decoded bytes without an explicit output limit. Bound the decoded bytes and handle input that exceeds that bound.",
    reference: "https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/io/InputStream.html#readAllBytes()",
};

pub(super) fn findings(java: &Java<'_>, types: &Hierarchy) -> Vec<AgentFinding> {
    if java.root.has_error() {
        return Vec::new();
    }
    descendants(java.root)
        .filter(|node| node.kind() == "return_statement")
        .filter_map(|returned| {
            let read = sole_child(returned)?;
            if read.kind() != "method_invocation"
                || java.field(read, "name") != Some("readAllBytes")
                || transport::arguments(read)?.next().is_some()
            {
                return None;
            }
            let (decoded, decoded_type) = receiver(java, read)?;
            let body = returned.parent()?;
            let managed = body.parent()?;
            if decoded.kind() != "resource"
                || managed.kind() != "try_with_resources_statement"
                || sole_child(body)? != returned
                || decoded.parent()?.parent()? != managed
                || sole_child(decoded.parent()?)? != decoded
            {
                return None;
            }
            let factory = decoded.child_by_field_name("value")?;
            let capped_stream = [
                "java.util.zip.GZIPInputStream",
                "java.util.zip.InflaterInputStream",
            ]
            .into_iter()
            .find_map(|api| {
                if !jdk::type_name_is(java, types, decoded_type, api) {
                    return None;
                }
                constructor_arg(java, types, factory, api)
            })?;
            let cap = constructor_arg(java, types, capped_stream, "java.io.ByteArrayInputStream")?;
            if cap.kind() != "method_invocation" || java.field(cap, "name") != Some("readNBytes") {
                return None;
            }
            let (_, input) = receiver(java, cap)?;
            let count = transport::one_argument(cap)?;
            if !jdk::type_name_is(java, types, input, "java.io.InputStream")
                || !positive_count(java, count)
            {
                return None;
            }
            Some(
                RULE.finding(
                    java.location(read),
                    [factory, cap]
                        .into_iter()
                        .map(|node| java.location(node))
                        .collect(),
                ),
            )
        })
        .collect()
}

fn receiver<'t>(java: &Java<'t>, call: Node<'t>) -> Option<(Node<'t>, Node<'t>)> {
    let name = call.child_by_field_name("object")?;
    (name.kind() == "identifier").then_some(())?;
    bindings::visible_value(java, name, java.text(name))
}

fn constructor_arg<'t>(
    java: &Java<'t>,
    types: &Hierarchy,
    value: Node<'t>,
    api: &str,
) -> Option<Node<'t>> {
    if value.kind() != "object_creation_expression"
        || !jdk::type_name_is(java, types, value.child_by_field_name("type")?, api)
        || children(value).any(|part| part.kind() == "class_body")
    {
        return None;
    }
    transport::one_argument(value)
}

fn positive_count(java: &Java<'_>, count: Node<'_>) -> bool {
    match count.kind() {
        "decimal_integer_literal" => java.text(count).parse::<i32>().is_ok_and(|count| count > 0),
        "identifier" => bindings::visible_value(java, count, java.text(count))
            .is_some_and(|(_, ty)| java.text(ty) == "int"),
        _ => false,
    }
}

fn sole_child(node: Node<'_>) -> Option<Node<'_>> {
    let mut parts = children(node).filter(|part| !part.is_extra());
    let only = parts.next()?;
    parts.next().is_none().then_some(only)
}
