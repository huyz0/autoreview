use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::super::{Rule, adjacent_statement, only_statement};
use super::{Hierarchy, Java, bindings, jdk, transport};
use transport::one_argument;

pub(in crate::analyzers::framework_checks) const RULE: Rule = Rule {
    id: "java-webflux-releases-response-buffer-before-write",
    category: "correctness",
    subcategories: &["resource.lifecycle"],
    title: "WebFlux receives a pooled buffer after its final release",
    message: "This newly allocated buffer is released before the response publisher can consume it. Transfer the still-owned buffer to writeWith and release only on the path that retains ownership.",
    reference: "https://docs.spring.io/spring-framework/reference/core/databuffer-codec.html#databuffers",
};

const FACTORY: &str = "org.springframework.core.io.buffer.NettyDataBufferFactory";
const UTIL: &str = "org.springframework.core.io.buffer.DataBufferUtils";
const RESPONSE: &str = "org.springframework.http.server.reactive.ServerHttpResponse";
const MONO: &str = "reactor.core.publisher.Mono";

pub(super) fn findings(java: &Java<'_>, hierarchy: &Hierarchy) -> Vec<AgentFinding> {
    if !java.source.contains("DataBufferUtils") || !java.source.contains("writeWith") {
        return Vec::new();
    }
    java.parsed_nodes("return_statement")
        .filter_map(|returned| {
            let (allocation, release, write) = released_response_buffer(java, hierarchy, returned)?;
            Some(java.finding(&RULE, write, [allocation, release]))
        })
        .collect()
}

fn released_response_buffer<'t>(
    java: &Java<'t>,
    hierarchy: &Hierarchy,
    returned: Node<'t>,
) -> Option<(Node<'t>, Node<'t>, Node<'t>)> {
    let write = only_statement(returned)?;
    let output = response_buffer(java, hierarchy, write)?;
    let release = only_statement(adjacent_statement(returned, Node::prev_named_sibling)?)?;
    let owner = receiver(java, release, "release")?;
    if !jdk::standard_receiver(java, hierarchy, owner, UTIL) {
        return None;
    }
    let released = one_argument(release)?;
    let binding = buffer_binding(java, output)?;
    if buffer_binding(java, released)? != binding {
        return None;
    }
    let declaration = binding.parent()?;
    if declaration != adjacent_statement(release.parent()?, Node::prev_named_sibling)?
        || !bindings::is_single_local(binding, declaration)
    {
        return None;
    }
    let allocation = binding.child_by_field_name("value")?;
    let factory = receiver(java, allocation, "allocateBuffer")?;
    if !allocates_fresh_buffer(java, allocation)?
        || !typed_receiver(java, hierarchy, factory, FACTORY)
    {
        return None;
    }
    Some((allocation, release, write))
}

fn response_buffer<'t>(
    java: &Java<'t>,
    hierarchy: &Hierarchy,
    write: Node<'t>,
) -> Option<Node<'t>> {
    let response = receiver(java, write, "writeWith")?;
    if !typed_receiver(java, hierarchy, response, RESPONSE) {
        return None;
    }
    let just = one_argument(write)?;
    let owner = receiver(java, just, "just")?;
    if !jdk::standard_receiver(java, hierarchy, owner, MONO) {
        return None;
    }
    one_argument(just)
}

fn allocates_fresh_buffer(java: &Java<'_>, allocation: Node<'_>) -> Option<bool> {
    let mut arguments = transport::arguments(allocation)?;
    Some(arguments.next().is_none_or(|capacity| {
        capacity.kind() == "decimal_integer_literal"
            && java
                .text(capacity)
                .parse::<i32>()
                .is_ok_and(|size| size > 0)
            && arguments.next().is_none()
    }))
}

fn buffer_binding<'t>(java: &Java<'t>, node: Node<'t>) -> Option<Node<'t>> {
    (node.kind() == "identifier").then_some(())?;
    bindings::visible_value(java, node, java.text(node)).map(|(binding, _)| binding)
}

fn typed_receiver<'t>(java: &Java<'t>, hierarchy: &Hierarchy, node: Node<'t>, ty: &str) -> bool {
    node.kind() == "identifier"
        && bindings::visible_value(java, node, java.text(node))
            .is_some_and(|(_, declared)| jdk::type_name_is(java, hierarchy, declared, ty))
}

fn receiver<'t>(java: &Java<'t>, call: Node<'t>, method: &str) -> Option<Node<'t>> {
    if call.kind() != "method_invocation" || java.field(call, "name") != Some(method) {
        return None;
    }
    call.child_by_field_name("object")
}
