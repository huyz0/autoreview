use autoreview_schema::{AgentFinding, Severity};
use tree_sitter::Node;

use super::web::node_calls::{BindingWrites, NodeCalls};
use super::{children, descendants, location, text, Rule};

const MODULES: &[&str] = &["zlib", "node:zlib"];
const DOCUMENTED_FANOUT: u32 = 30_000;

pub(super) const RULE: Rule = Rule {
    id: "javascript-zlib-large-callback-loop",
    category: "performance",
    subcategories: &["performance.concurrency"],
    title: "Node.js loop can queue a large number of zlib jobs",
    message: "Bound the number of outstanding compression jobs. Cache the compressed result when the input repeats.",
    reference: "https://nodejs.org/api/zlib.html#threadpool-usage-and-performance-considerations",
};

pub(super) fn inspect(path: &str, source: &str, root: Node<'_>) -> Vec<AgentFinding> {
    if !source.contains("zlib") {
        return Vec::new();
    }
    let mut bindings = None;
    let mut findings = Vec::new();
    for node in descendants(root).filter(|node| node.kind() == "for_statement") {
        let Some(site) = counted_loop_call(node, source) else {
            continue;
        };
        let (calls, writes) = bindings.get_or_insert_with(|| {
            let calls = NodeCalls::new(root, source);
            let writes = BindingWrites::new(root, &calls, MODULES);
            (calls, writes)
        });
        let Some((_, method)) = calls.stable_api_method(site, MODULES, writes) else {
            continue;
        };
        if !matches!(
            method,
            "deflate"
                | "deflateRaw"
                | "inflate"
                | "inflateRaw"
                | "gzip"
                | "gunzip"
                | "unzip"
                | "brotliCompress"
                | "brotliDecompress"
        ) || writes.namespace_member_changed(MODULES, |member| member == method)
        {
            continue;
        }
        let mut finding = RULE.finding(
            location(path, site, source),
            node.child_by_field_name("condition")
                .map(|condition| location(path, condition, source))
                .into_iter()
                .collect(),
        );
        finding.severity = Severity::Low;
        findings.push(finding);
    }
    findings
}

fn counted_loop_call<'tree>(node: Node<'tree>, source: &str) -> Option<Node<'tree>> {
    let init = node.child_by_field_name("initializer")?;
    if init.kind() != "lexical_declaration" || init.child_by_field_name("kind")?.kind() != "let" {
        return None;
    }
    let variable = only_named(init)?;
    let name = variable
        .child_by_field_name("name")
        .filter(|name| name.kind() == "identifier")?;
    let start = decimal(variable.child_by_field_name("value")?, source)?;
    let test = node.child_by_field_name("condition")?;
    let update = node.child_by_field_name("increment")?;
    let bound = test.child_by_field_name("right")?;
    if same_name(bound, name, source) {
        return None;
    }
    let end = loop_limit(node, bound, source)?;
    let inclusive = match test.child_by_field_name("operator")?.kind() {
        "<" => 0u64,
        "<=" => 1,
        _ => return None,
    };
    if test.kind() != "binary_expression"
        || !same_name(test.child_by_field_name("left")?, name, source)
        || !increments_one(update, name, source)
        || u64::from(end) + inclusive < u64::from(start) + u64::from(DOCUMENTED_FANOUT)
    {
        return None;
    }
    let body = node.child_by_field_name("body")?;
    let statement = if body.kind() == "statement_block" {
        only_named(body)?
    } else {
        body
    };
    let call = only_named(statement)?;
    if statement.kind() != "expression_statement" || call.kind() != "call_expression" {
        return None;
    }
    let mut arguments =
        children(call.child_by_field_name("arguments")?).filter(|node| !node.is_extra());
    let input = arguments.next()?;
    let second = arguments.next()?;
    let callback = if second.kind() == "object" {
        if !children(second)
            .filter(|node| !node.is_extra())
            .all(|node| {
                node.kind() == "pair"
                    && node
                        .child_by_field_name("key")
                        .is_some_and(|key| matches!(key.kind(), "property_identifier" | "string"))
            })
        {
            return None;
        }
        arguments.next()?
    } else {
        second
    };
    (matches!(input.kind(), "identifier" | "string")
        && matches!(callback.kind(), "arrow_function" | "function_expression")
        && arguments.next().is_none())
    .then_some(call)
}

fn loop_limit(loop_node: Node<'_>, value: Node<'_>, source: &str) -> Option<u32> {
    if value.kind() != "identifier" {
        return decimal(value, source);
    }
    let parent = loop_node.parent()?;
    if !matches!(parent.kind(), "program" | "statement_block") {
        return None;
    }
    let preceding = std::iter::successors(loop_node.prev_named_sibling(), Node::prev_named_sibling)
        .find(|node| !node.is_extra())?;
    if preceding.kind() != "lexical_declaration"
        || preceding.child_by_field_name("kind")?.kind() != "const"
    {
        return None;
    }
    let binding = only_named(preceding)?;
    let name = binding.child_by_field_name("name")?;
    let initializer = binding.child_by_field_name("value")?;
    same_name(value, name, source).then_some(decimal(initializer, source)?)
}

fn same_name(left: Node<'_>, right: Node<'_>, source: &str) -> bool {
    left.kind() == "identifier" && text(left, source) == text(right, source)
}

fn increments_one(update: Node<'_>, name: Node<'_>, source: &str) -> bool {
    let operator = update
        .child_by_field_name("operator")
        .map(|node| node.kind());
    match (update.kind(), operator) {
        ("update_expression", Some("++")) => update
            .child_by_field_name("argument")
            .is_some_and(|argument| same_name(argument, name, source)),
        ("augmented_assignment_expression", Some("+=")) => {
            update
                .child_by_field_name("left")
                .is_some_and(|left| same_name(left, name, source))
                && update
                    .child_by_field_name("right")
                    .and_then(|right| decimal(right, source))
                    == Some(1)
        }
        _ => false,
    }
}

fn decimal(node: Node<'_>, source: &str) -> Option<u32> {
    if node.kind() != "number" {
        return None;
    }
    let literal = text(node, source);
    if literal.len() > 1 && literal.starts_with('0')
        || literal
            .split('_')
            .any(|digits| digits.is_empty() || !digits.bytes().all(|digit| digit.is_ascii_digit()))
    {
        return None;
    }
    literal.replace('_', "").parse().ok()
}

fn only_named(node: Node<'_>) -> Option<Node<'_>> {
    let mut parts = children(node).filter(|node| !node.is_extra());
    let part = parts.next()?;
    parts.next().is_none().then_some(part)
}
