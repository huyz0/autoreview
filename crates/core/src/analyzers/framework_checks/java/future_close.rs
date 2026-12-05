use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::super::{adjacent_statement, Rule};
use super::{bindings, children, descendants, jdk, transport, Hierarchy, Java};

pub(in crate::analyzers::framework_checks) const RULE: Rule = Rule {
    id: "java-completable-future-cancel-closes-active-resource",
    category: "correctness",
    subcategories: &["resource.lifecycle"],
    title: "Closing the supplier's stream after future cancellation can race with the supplier",
    message: "CompletableFuture.cancel does not wait for a running supplier. Keep the stream open until the producer has finished, or let the producer acquire and close it within its own lifetime.",
    reference: "https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/util/concurrent/CompletableFuture.html#cancel(boolean)",
};

const FUTURE: &str = "java.util.concurrent.CompletableFuture";
const STREAM: &str = "java.util.stream.Stream";
const FILES: &str = "java.nio.file.Files";

pub(super) fn findings(java: &Java<'_>, types: &Hierarchy) -> Vec<AgentFinding> {
    if java.root.has_error() {
        return Vec::new();
    }
    descendants(java.root)
        .filter(|node| node.kind() == "expression_statement")
        .filter_map(|statement| {
            let close = call_statement(java, statement, "close")?;
            if transport::arguments(close)?.next().is_some() {
                return None;
            }
            let cancel_statement = adjacent_statement(statement, Node::prev_named_sibling)?;
            let cancel = call_statement(java, cancel_statement, "cancel")?;
            let (future, future_type) = binding(java, cancel.child_by_field_name("object")?)?;
            let declaration = adjacent_statement(cancel_statement, Node::prev_named_sibling)?;
            if future.parent()? != declaration
                || declaration.kind() != "local_variable_declaration"
                || children(declaration)
                    .filter(|part| part.kind() == "variable_declarator")
                    .count()
                    != 1
                || !jdk::type_name_is(java, types, future_type, FUTURE)
                || !matches!(transport::one_argument(cancel)?.kind(), "true" | "false")
            {
                return None;
            }

            let launch = future.child_by_field_name("value")?;
            let captured = supplier_receiver(java, types, launch)?;
            let (stream, stream_type) = binding(java, captured)?;
            let (at_close, _) = binding(java, close.child_by_field_name("object")?)?;
            if stream != at_close || !jdk::type_name_is(java, types, stream_type, STREAM) {
                return None;
            }
            let opened = stream_origin(java, types, stream, declaration)?;
            Some(
                RULE.finding(
                    java.location(close),
                    [opened, launch, cancel]
                        .into_iter()
                        .map(|node| java.location(node))
                        .collect(),
                ),
            )
        })
        .collect()
}

fn supplier_receiver<'t>(java: &Java<'t>, types: &Hierarchy, launch: Node<'t>) -> Option<Node<'t>> {
    let owner = launch.child_by_field_name("object")?;
    if launch.kind() != "method_invocation"
        || java.field(launch, "name") != Some("supplyAsync")
        || !jdk::standard_receiver(java, types, owner, FUTURE)
    {
        return None;
    }
    let supplier = transport::one_argument(launch)?;
    if supplier.kind() != "method_reference" {
        return None;
    }
    let mut parts = children(supplier).filter(|part| !part.is_extra());
    let stream = parts.next()?;
    let method = java.text(parts.next()?);
    (parts.next().is_none()
        && matches!(
            method,
            "count" | "findFirst" | "findAny" | "toArray" | "toList"
        ))
    .then_some(stream)
}

fn stream_origin<'t>(
    java: &Java<'t>,
    types: &Hierarchy,
    stream: Node<'t>,
    launch_declaration: Node<'t>,
) -> Option<Node<'t>> {
    let declaration = stream.parent()?;
    let sole_resource = stream.kind() == "resource"
        && children(declaration)
            .filter(|part| part.kind() == "resource")
            .count()
            == 1;
    let adjacent_local = declaration.kind() == "local_variable_declaration"
        && children(declaration)
            .filter(|part| part.kind() == "variable_declarator")
            .count()
            == 1
        && adjacent_statement(launch_declaration, Node::prev_named_sibling) == Some(declaration);
    (sole_resource || adjacent_local).then_some(())?;
    let open = stream.child_by_field_name("value")?;
    let owner = open.child_by_field_name("object")?;
    if open.kind() != "method_invocation"
        || java.field(open, "name") != Some("lines")
        || !jdk::standard_receiver(java, types, owner, FILES)
        || transport::one_argument(open).is_none()
    {
        return None;
    }
    Some(open)
}

fn call_statement<'t>(java: &Java<'t>, statement: Node<'t>, method: &str) -> Option<Node<'t>> {
    if statement.kind() != "expression_statement" {
        return None;
    }
    let call = children(statement).find(|part| !part.is_extra())?;
    (call.kind() == "method_invocation" && java.field(call, "name") == Some(method)).then_some(call)
}

fn binding<'t>(java: &Java<'t>, reference: Node<'t>) -> Option<(Node<'t>, Node<'t>)> {
    (reference.kind() == "identifier").then_some(())?;
    bindings::visible_value(java, reference, java.text(reference))
}
