use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::super::{Rule, adjacent_statement, only_statement};
use super::{Hierarchy, Java, bindings, jdk, transport};

pub(in crate::analyzers::framework_checks) const STALE_READER: Rule = Rule {
    id: "java-jackson-reader-retains-stale-mapper-configuration",
    category: "correctness",
    subcategories: &["compatibility.serialization", "validation.input"],
    title: "Jackson ObjectReader retains the earlier mapper policy",
    message: "This ObjectReader captured the mapper configuration at creation. Changing FAIL_ON_UNKNOWN_PROPERTIES on the mapper afterwards does not change the reader used here. Configure the mapper first or configure the reader directly.",
    reference: "https://javadoc.io/doc/com.fasterxml.jackson.core/jackson-databind/latest/com/fasterxml/jackson/databind/ObjectReader.html",
};

pub(super) fn findings(java: &Java<'_>, hierarchy: &Hierarchy) -> Vec<AgentFinding> {
    if !java.source.contains("readerFor") || !java.source.contains("FAIL_ON_UNKNOWN_PROPERTIES") {
        return Vec::new();
    }
    java.parsed_nodes("return_statement")
        .filter_map(|returned| {
            let (read, related) = stale_read(java, hierarchy, returned)?;
            Some(java.finding(&STALE_READER, read, related))
        })
        .collect()
}

fn stale_read<'t>(
    java: &Java<'t>,
    hierarchy: &Hierarchy,
    returned: Node<'t>,
) -> Option<(Node<'t>, [Node<'t>; 2])> {
    let read = only_statement(returned)?;
    let reader = binding(java, receiver(java, read, "readValue")?)?;
    transport::one_argument(read)?;
    let toggle = previous(returned)?;
    let reader_statement = previous(toggle)?;
    if !bindings::is_single_local(reader, reader_statement) {
        return None;
    }
    let captured = reader.child_by_field_name("value")?;
    let mapper = binding(java, receiver(java, captured, "readerFor")?)?;
    let payload = transport::one_argument(captured)?;
    if payload.kind() != "class_literal" {
        return None;
    }
    let enable = previous(reader_statement)?;
    if updated_mapper(java, hierarchy, enable, "enable")? != mapper
        || updated_mapper(java, hierarchy, toggle, "disable")? != mapper
        || !fresh_object_mapper(java, hierarchy, previous(enable)?, mapper)
    {
        return None;
    }
    Some((read, [captured, only_statement(toggle)?]))
}

fn fresh_object_mapper<'t>(
    java: &Java<'t>,
    hierarchy: &Hierarchy,
    declaration: Node<'t>,
    mapper: Node<'t>,
) -> bool {
    let Some(create) = mapper.child_by_field_name("value") else {
        return false;
    };
    bindings::is_single_local(mapper, declaration)
        && create.kind() == "object_creation_expression"
        && create.child_by_field_name("type").is_some_and(|ty| {
            jdk::type_name_is(
                java,
                hierarchy,
                ty,
                "com.fasterxml.jackson.databind.ObjectMapper",
            )
        })
        && transport::arguments(create).is_some_and(|mut args| args.next().is_none())
        && create.named_child_count() == 2
}

fn updated_mapper<'t>(
    java: &Java<'t>,
    hierarchy: &Hierarchy,
    statement: Node<'t>,
    operation: &str,
) -> Option<Node<'t>> {
    let call = only_statement(statement)?;
    let mapper = binding(java, receiver(java, call, operation)?)?;
    let field = transport::one_argument(call)?;
    let feature = field.child_by_field_name("object")?;
    (field.kind() == "field_access"
        && java.field(field, "field") == Some("FAIL_ON_UNKNOWN_PROPERTIES")
        && jdk::standard_receiver(
            java,
            hierarchy,
            feature,
            "com.fasterxml.jackson.databind.DeserializationFeature",
        ))
    .then_some(mapper)
}

fn previous(node: Node<'_>) -> Option<Node<'_>> {
    adjacent_statement(node, Node::prev_named_sibling)
}

fn binding<'t>(java: &Java<'t>, value: Node<'t>) -> Option<Node<'t>> {
    (value.kind() == "identifier").then_some(())?;
    bindings::visible_value(java, value, java.text(value)).map(|(binding, _)| binding)
}

fn receiver<'t>(java: &Java<'t>, call: Node<'t>, method: &str) -> Option<Node<'t>> {
    (call.kind() == "method_invocation" && java.field(call, "name") == Some(method))
        .then(|| call.child_by_field_name("object"))
        .flatten()
}
