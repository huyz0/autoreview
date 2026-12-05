use tree_sitter::Node;

use super::web::node_calls::{unparenthesized, BindingWrites, NodeCalls};
use super::web::string_flow::meaningful_children;
use super::{descendants, location, text, AgentFinding, Rule};

const FILES: &[&str] = &["node:fs", "fs"];
const ZLIB: &[&str] = &["node:zlib", "zlib"];
const HTTP: &[&str] = &["node:http", "http"];
const MODULES: &[&str] = &["node:fs", "fs", "node:zlib", "zlib", "node:http", "http"];

pub(super) const DECODED_LIMIT: Rule = Rule {
    id: "javascript-node-compressed-limit-leaves-decoded-output-uncapped",
    category: "security",
    subcategories: &["resource-limits.decompression"],
    title: "Compressed byte limit leaves decoded output uncapped",
    message: "The guard bounds the input file's compressed size. The decoder can produce more bytes than that limit. Also enforce a decoded-output budget.",
    reference: "https://nodejs.org/api/zlib.html#class-options",
};

pub(super) const EARLY_RESPONSE: Rule = Rule {
    id: "javascript-node-http-success-before-file-write-finishes",
    category: "correctness",
    subcategories: &["io.finalization"],
    title: "HTTP success is sent before the file stream finishes",
    message: "Ending the file stream starts asynchronous finalization. Observe successful stream completion before sending this response, and handle write errors.",
    reference: "https://nodejs.org/api/stream.html#event-finish",
};

pub(super) fn inspect(path: &str, source: &str, root: Node<'_>) -> Vec<AgentFinding> {
    let decodes = source.contains("zlib") && source.contains("readFileSync");
    let file_response = source.contains("createServer") && source.contains("createWriteStream");
    if root.has_error() || !(decodes || file_response) {
        return Vec::new();
    }

    let calls = NodeCalls::new(root, source);
    let writes = BindingWrites::new(root, &calls, MODULES);
    let mut findings = Vec::new();
    for node in descendants(root) {
        let report = match node.kind() {
            "return_statement" if decodes => {
                decode_after_input_limit(node, source, &calls, &writes)
                    .map(|(site, guard, read)| (&DECODED_LIMIT, site, [guard, read]))
            }
            "call_expression" if file_response => {
                response_before_file_finish(node, source, &calls, &writes)
                    .map(|(site, write, open)| (&EARLY_RESPONSE, site, [write, open]))
            }
            _ => None,
        };
        if let Some((rule, site, evidence)) = report {
            findings.push(
                rule.finding(
                    location(path, site, source),
                    evidence
                        .into_iter()
                        .map(|node| location(path, node, source))
                        .collect(),
                ),
            );
        }
    }
    findings
}

fn decode_after_input_limit<'t>(
    statement: Node<'t>,
    source: &str,
    calls: &NodeCalls<'t, '_>,
    writes: &BindingWrites<'_>,
) -> Option<(Node<'t>, Node<'t>, Node<'t>)> {
    let decoder = only_child(statement)?;
    let (_, method) = calls.stable_api_method(decoder, ZLIB, writes)?;
    if decoder.kind() != "call_expression"
        || !matches!(
            method,
            "gunzipSync" | "inflateSync" | "inflateRawSync" | "unzipSync" | "brotliDecompressSync"
        )
    {
        return None;
    }
    let compressed =
        calls.unique_binding(only_child(decoder.child_by_field_name("arguments")?)?)?;
    let guard = previous(statement)?;
    let guarded = size_guard(guard, source, calls)?;
    let (binding, read) = const_initializer(previous(guard)?)?;
    if compressed != binding || calls.unique_binding(guarded)? != binding {
        return None;
    }
    let (_, "readFileSync") = calls.stable_api_method(read, FILES, writes)? else {
        return None;
    };
    let path = only_child(read.child_by_field_name("arguments")?)?;
    (read.kind() == "call_expression" && path.kind() == "identifier")
        .then_some((decoder, guard, read))
}

fn size_guard<'t>(guard: Node<'t>, source: &str, calls: &NodeCalls<'t, '_>) -> Option<Node<'t>> {
    if guard.kind() != "if_statement" || guard.child_by_field_name("alternative").is_some() {
        return None;
    }
    let condition = unparenthesized(guard.child_by_field_name("condition")?)?;
    let (buffer, "byteLength" | "length") = calls.member(condition.child_by_field_name("left")?)?
    else {
        return None;
    };
    let limit = condition.child_by_field_name("right")?;
    if condition.kind() != "binary_expression"
        || condition.child_by_field_name("operator")?.kind() != ">"
        || limit.kind() != "number"
        || text(limit, source).parse::<u32>().ok()? == 0
    {
        return None;
    }
    let consequence = guard.child_by_field_name("consequence")?;
    let action = if consequence.kind() == "statement_block" {
        only_child(consequence)?
    } else {
        consequence
    };
    (action.kind() == "throw_statement").then_some(buffer)
}

fn response_before_file_finish<'t>(
    server: Node<'t>,
    source: &str,
    calls: &NodeCalls<'t, '_>,
    writes: &BindingWrites<'_>,
) -> Option<(Node<'t>, Node<'t>, Node<'t>)> {
    let (_, "createServer") = calls.stable_api_method(server, HTTP, writes)? else {
        return None;
    };
    let handler = only_child(server.child_by_field_name("arguments")?)?;
    let response = response_parameter(handler)?;
    let body = handler.child_by_field_name("body")?;
    if body.kind() != "statement_block" {
        return None;
    }
    let mut statements = meaningful_children(body);
    let (binding, open) = const_initializer(statements.next()?)?;
    let write = expression_call(statements.next()?)?;
    let status = expression_call(statements.next()?)?;
    let send = expression_call(statements.next()?)?;
    if statements.next().is_some() {
        return None;
    }

    let (_, "createWriteStream") = calls.stable_api_method(open, FILES, writes)? else {
        return None;
    };
    only_child(open.child_by_field_name("arguments")?)?;
    let (writer, "end") = calls.direct_member_call(write)? else {
        return None;
    };
    let (head_receiver, "writeHead") = calls.direct_member_call(status)? else {
        return None;
    };
    let (send_receiver, "end") = calls.direct_member_call(send)? else {
        return None;
    };
    if calls.unique_binding(writer)? != binding
        || calls.unique_binding(head_receiver)? != response
        || calls.unique_binding(send_receiver)? != response
    {
        return None;
    }
    let code = only_child(status.child_by_field_name("arguments")?)?;
    let payload = only_child(write.child_by_field_name("arguments")?)?;
    let response_body = only_child(send.child_by_field_name("arguments")?)?;
    (code.kind() == "number"
        && text(code, source) == "201"
        && matches!(payload.kind(), "identifier" | "string")
        && response_body.kind() == "string")
        .then_some((send, write, open))
}

fn response_parameter(handler: Node<'_>) -> Option<Node<'_>> {
    if !matches!(handler.kind(), "arrow_function" | "function_expression") {
        return None;
    }
    let mut params = meaningful_children(handler.child_by_field_name("parameters")?);
    let _request = params.next()?;
    let response = params.next()?;
    if params.next().is_some() {
        return None;
    }
    let response = if response.kind() == "required_parameter"
        && response.child_by_field_name("value").is_none()
    {
        response.child_by_field_name("pattern")?
    } else {
        response
    };
    (response.kind() == "identifier").then_some(response)
}

fn const_initializer(statement: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    if statement.kind() != "lexical_declaration"
        || statement.child_by_field_name("kind")?.kind() != "const"
    {
        return None;
    }
    let binding = only_child(statement)?;
    let name = binding.child_by_field_name("name")?;
    (name.kind() == "identifier").then_some((name, binding.child_by_field_name("value")?))
}

fn expression_call(statement: Node<'_>) -> Option<Node<'_>> {
    let inner = only_child(statement)?;
    (statement.kind() == "expression_statement" && inner.kind() == "call_expression")
        .then_some(inner)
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
