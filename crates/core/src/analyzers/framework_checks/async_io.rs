use tree_sitter::Node;

use super::web::ambient::{Ambient, Environment};
use super::web::node_calls::{literal_property, BindingWrites, NodeCalls};
use super::web::string_flow::meaningful_children;
use super::{descendants, location, AgentFinding, Rule};

const STREAM_PROMISES: &[&str] = &["node:stream/promises", "stream/promises"];

pub(super) const BODY_DEADLINE: Rule = Rule {
    id: "javascript-fetch-clears-deadline-before-body-read",
    category: "correctness",
    subcategories: &["io.deadline", "protocol.response-lifecycle"],
    title: "Fetch cancels its deadline before reading the response body",
    message: "This clears the abort timer after Fetch returns the response headers. Keep the same deadline active until body consumption settles, then clear it in finally.",
    reference: "https://developer.mozilla.org/en-US/docs/Web/API/Fetch_API/Using_Fetch#canceling_a_request",
};

pub(super) const PIPELINE_SUCCESS: Rule = Rule {
    id: "javascript-node-pipeline-error-reports-success",
    category: "correctness",
    subcategories: &["io.finalization"],
    title: "Rejected stream pipeline is reported as successful",
    message: "The pipeline rejection is discarded before returning an explicit success result. Propagate the failure or return a distinct error outcome.",
    reference: "https://nodejs.org/api/stream.html#streampipelinesource-transforms-destination-options",
};

pub(super) fn inspect(path: &str, source: &str, root: Node<'_>) -> Vec<AgentFinding> {
    let fetch = source.contains("clearTimeout")
        && source.contains("AbortController")
        && source.contains("fetch");
    let pipeline = source.contains("stream/promises") && source.contains("pipeline");
    if root.has_error() || !(fetch || pipeline) {
        return Vec::new();
    }

    let calls = NodeCalls::new(root, source);
    let writes = BindingWrites::new(root, &calls, STREAM_PROMISES);
    let ambient = fetch.then(|| Ambient::new(root, &calls, source, &writes, Environment::Browser));
    let mut findings = Vec::new();
    for statement in descendants(root).filter(|node| node.kind() == "return_statement") {
        if let Some((body, evidence)) = ambient
            .as_ref()
            .and_then(|ambient| early_timeout_clear(statement, source, &calls, ambient, &writes))
        {
            findings.push(
                BODY_DEADLINE.finding(
                    location(path, body, source),
                    evidence
                        .into_iter()
                        .map(|node| location(path, node, source))
                        .collect(),
                ),
            );
        }
        if pipeline {
            if let Some((catch, run)) = discarded_pipeline_error(statement, source, &calls, &writes)
            {
                findings.push(PIPELINE_SUCCESS.finding(
                    location(path, catch, source),
                    vec![
                        location(path, run, source),
                        location(path, statement, source),
                    ],
                ));
            }
        }
    }
    findings
}

fn early_timeout_clear<'t>(
    result: Node<'t>,
    source: &str,
    calls: &NodeCalls<'t, '_>,
    ambient: &Ambient<'_, 't, '_>,
    writes: &BindingWrites<'_>,
) -> Option<(Node<'t>, [Node<'t>; 3])> {
    let body = awaited_call(only_child(result)?)?;
    let (response, kind) = call_member(body, calls)?;
    if !matches!(
        kind,
        "json" | "text" | "arrayBuffer" | "blob" | "formData" | "bytes"
    ) || meaningful_children(body.child_by_field_name("arguments")?)
        .next()
        .is_some()
    {
        return None;
    }

    let clear_statement = previous(result)?;
    let clear = expression_statement(clear_statement)?;
    if ambient.name(clear.child_by_field_name("function")?)? != "clearTimeout" {
        return None;
    }
    let handle = only_child(clear.child_by_field_name("arguments")?)?;
    let (response_name, response_value) = const_binding(previous(clear_statement)?)?;
    if calls.unique_binding(response)? != response_name {
        return None;
    }
    let fetch = awaited_call(response_value)?;
    if ambient.name(fetch.child_by_field_name("function")?)? != "fetch" {
        return None;
    }
    let mut args = meaningful_children(fetch.child_by_field_name("arguments")?);
    if args.next()?.kind() != "identifier" {
        return None;
    }
    let options = args.next()?;
    if options.kind() != "object" || args.next().is_some() {
        return None;
    }
    let signal = literal_property(options, "signal", source)??;
    let (controller, "signal") = calls.member(signal)? else {
        return None;
    };

    let timer_statement = previous(previous(clear_statement)?)?;
    let (handle_name, timer) = const_binding(timer_statement)?;
    if calls.unique_binding(handle)? != handle_name {
        return None;
    }
    let (controller_name, constructor) = const_binding(previous(timer_statement)?)?;
    if constructor.kind() != "new_expression"
        || ambient.name(constructor.child_by_field_name("constructor")?)? != "AbortController"
        || calls.unique_binding(controller)? != controller_name
        || writes.member_changed(controller_name, |member| {
            matches!(member, "signal" | "abort")
        })
    {
        return None;
    }
    abort_timer(timer, controller_name, source, calls, ambient)?;
    Some((body, [timer, fetch, clear]))
}

fn abort_timer<'t>(
    timer: Node<'t>,
    controller: Node<'t>,
    source: &str,
    calls: &NodeCalls<'t, '_>,
    ambient: &Ambient<'_, 't, '_>,
) -> Option<()> {
    if timer.kind() != "call_expression"
        || ambient.name(timer.child_by_field_name("function")?)? != "setTimeout"
    {
        return None;
    }
    let mut args = meaningful_children(timer.child_by_field_name("arguments")?);
    let handler = args.next()?;
    let delay = args.next()?;
    if args.next().is_some()
        || delay.kind() != "number"
        || super::text(delay, source).parse::<u32>().ok()? == 0
        || !empty_arrow_parameters(handler)
    {
        return None;
    }
    let abort = handler.child_by_field_name("body")?;
    let (receiver, "abort") = call_member(abort, calls)? else {
        return None;
    };
    (calls.unique_binding(receiver)? == controller
        && meaningful_children(abort.child_by_field_name("arguments")?)
            .next()
            .is_none())
    .then_some(())
}

fn discarded_pipeline_error<'t>(
    result: Node<'t>,
    source: &str,
    calls: &NodeCalls<'t, '_>,
    writes: &BindingWrites<'_>,
) -> Option<(Node<'t>, Node<'t>)> {
    let value = only_child(result)?;
    if value.kind() != "object"
        || only_child(value)?.kind() != "pair"
        || literal_property(value, "ok", source)??.kind() != "true"
    {
        return None;
    }
    let catch = awaited_call(expression_statement(previous(result)?)?)?;
    let (run, "catch") = call_member(catch, calls)? else {
        return None;
    };
    let (_, "pipeline") = calls.stable_api_method(run, STREAM_PROMISES, writes)? else {
        return None;
    };
    let handler = only_child(catch.child_by_field_name("arguments")?)?;
    if !empty_arrow_parameters(handler) {
        return None;
    }
    let handler_body = handler.child_by_field_name("body")?;
    (handler_body.kind() == "statement_block" && meaningful_children(handler_body).next().is_none())
        .then_some((catch, run))
}

fn empty_arrow_parameters(node: Node<'_>) -> bool {
    node.kind() == "arrow_function"
        && node
            .child_by_field_name("parameters")
            .is_some_and(|params| meaningful_children(params).next().is_none())
}

fn const_binding(statement: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    if statement.kind() != "lexical_declaration"
        || statement.child_by_field_name("kind")?.kind() != "const"
    {
        return None;
    }
    let declaration = only_child(statement)?;
    let name = declaration.child_by_field_name("name")?;
    (name.kind() == "identifier").then_some((name, declaration.child_by_field_name("value")?))
}

fn expression_statement(statement: Node<'_>) -> Option<Node<'_>> {
    (statement.kind() == "expression_statement").then_some(only_child(statement)?)
}

fn awaited_call(expression: Node<'_>) -> Option<Node<'_>> {
    if expression.kind() != "await_expression" {
        return None;
    }
    let call = only_child(expression)?;
    (call.kind() == "call_expression").then_some(call)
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
    let mut parts = meaningful_children(node);
    let part = parts.next()?;
    parts.next().is_none().then_some(part)
}

fn previous(node: Node<'_>) -> Option<Node<'_>> {
    std::iter::successors(node.prev_named_sibling(), Node::prev_named_sibling)
        .find(|node| !node.is_extra())
}
