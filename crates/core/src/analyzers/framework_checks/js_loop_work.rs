use autoreview_schema::{AgentFinding, Severity};
use tree_sitter::Node;

use super::web::ambient::{Ambient, Environment};
use super::web::node_calls::{unparenthesized, BindingWrites, NodeCalls};
use super::web::string_flow::meaningful_children;
use super::{descendants, location, text, Rule};

const BUFFERS: &[&str] = &["node:buffer", "buffer"];

pub(super) const BUFFER_COPY: Rule = Rule {
    id: "javascript-node-concat-recopies-growing-buffer",
    category: "performance",
    subcategories: &["performance.allocations"],
    title: "Buffer concatenation copies the accumulated prefix on each iteration",
    message: "This loop repeatedly allocates a buffer and copies bytes it has already collected. Collect the chunks and concatenate once, or write to a preallocated buffer when the final size is known.",
    reference: "https://nodejs.org/api/buffer.html#static-method-bufferconcatlist-totallength",
};

pub(super) const SET_REBUILD: Rule = Rule {
    id: "javascript-loop-rebuilds-literal-membership-set",
    category: "performance",
    subcategories: &["performance.collections"],
    title: "Loop reconstructs the same set for each membership test",
    message: "The loop creates a fresh Set from the same primitive values for every item. Construct the lookup set once before the loop.",
    reference: "https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/Set",
};

pub(super) fn inspect(path: &str, source: &str, root: Node<'_>) -> Vec<AgentFinding> {
    let buffer = source.contains("buffer") && source.contains("concat");
    let set = source.contains("Set") && source.contains("has");
    if root.has_error() || !(buffer || set) {
        return Vec::new();
    }
    let calls = NodeCalls::new(root, source);
    let writes = BindingWrites::new(root, &calls, BUFFERS);
    let ambient = set.then(|| Ambient::new(root, &calls, source, &writes, Environment::Browser));
    let mut findings = Vec::new();
    for node in descendants(root).filter(|node| node.kind() == "for_in_statement") {
        let Some(iteration) = Iteration::from_parameter(node, &calls) else {
            continue;
        };
        if buffer {
            if let Some((concat, allocation)) = grows_buffer(iteration, source, &calls, &writes) {
                let mut finding = BUFFER_COPY.finding(
                    location(path, concat, source),
                    vec![
                        location(path, allocation, source),
                        location(path, node, source),
                    ],
                );
                finding.severity = Severity::Low;
                findings.push(finding);
            }
        }
        if let Some(set) = ambient
            .as_ref()
            .and_then(|ambient| rebuilds_set(iteration, &calls, ambient))
        {
            let mut finding = SET_REBUILD.finding(
                location(path, set, source),
                vec![location(path, node, source)],
            );
            finding.severity = Severity::Low;
            findings.push(finding);
        }
    }
    findings
}

#[derive(Clone, Copy)]
struct Iteration<'t> {
    node: Node<'t>,
    item: Node<'t>,
    statement: Node<'t>,
}

impl<'t> Iteration<'t> {
    fn from_parameter(node: Node<'t>, calls: &NodeCalls<'t, '_>) -> Option<Self> {
        if node.child_by_field_name("operator")?.kind() != "of"
            || node.child_by_field_name("kind")?.kind() != "const"
        {
            return None;
        }
        let item = node.child_by_field_name("left")?;
        let collection = calls.unique_binding(node.child_by_field_name("right")?)?;
        if item.kind() != "identifier"
            || !matches!(
                collection.parent()?.kind(),
                "formal_parameters" | "required_parameter"
            )
        {
            return None;
        }
        let body = node.child_by_field_name("body")?;
        let statement = if body.kind() == "statement_block" {
            only_child(body)?
        } else {
            body
        };
        Some(Self {
            node,
            item,
            statement,
        })
    }
}

fn grows_buffer<'t>(
    iteration: Iteration<'t>,
    source: &str,
    calls: &NodeCalls<'t, '_>,
    writes: &BindingWrites<'_>,
) -> Option<(Node<'t>, Node<'t>)> {
    let assignment = only_child(iteration.statement)?;
    if iteration.statement.kind() != "expression_statement"
        || assignment.kind() != "assignment_expression"
    {
        return None;
    }
    let result = calls.unique_binding(assignment.child_by_field_name("left")?)?;
    let concat = assignment.child_by_field_name("right")?;
    let (_, "Buffer", "concat") = calls.stable_api_export_method(concat, BUFFERS, writes)? else {
        return None;
    };
    if concat.kind() != "call_expression" {
        return None;
    }
    let arguments = only_child(concat.child_by_field_name("arguments")?)?;
    if arguments.kind() != "array" {
        return None;
    }
    let mut pieces = meaningful_children(arguments);
    if calls.unique_binding(pieces.next()?)? != result
        || calls.unique_binding(pieces.next()?)? != iteration.item
        || pieces.next().is_some()
    {
        return None;
    }

    let previous = std::iter::successors(
        iteration.node.prev_named_sibling(),
        Node::prev_named_sibling,
    )
    .find(|node| !node.is_extra())?;
    let declarator = result.parent()?;
    if previous.kind() != "lexical_declaration"
        || previous.child_by_field_name("kind")?.kind() != "let"
        || only_child(previous)? != declarator
    {
        return None;
    }
    let allocation = declarator.child_by_field_name("value")?;
    let (_, "Buffer", "alloc") = calls.stable_api_export_method(allocation, BUFFERS, writes)?
    else {
        return None;
    };
    let size = only_child(allocation.child_by_field_name("arguments")?)?;
    if allocation.kind() != "call_expression"
        || size.kind() != "number"
        || text(size, source) != "0"
    {
        return None;
    }
    let returned = std::iter::successors(
        iteration.node.next_named_sibling(),
        Node::next_named_sibling,
    )
    .find(|node| !node.is_extra())?;
    (returned.kind() == "return_statement"
        && calls.unique_binding(only_child(returned)?)? == result)
        .then_some((concat, allocation))
}

fn rebuilds_set<'t>(
    iteration: Iteration<'t>,
    calls: &NodeCalls<'t, '_>,
    ambient: &Ambient<'_, 't, '_>,
) -> Option<Node<'t>> {
    if iteration.statement.kind() != "if_statement" {
        return None;
    }
    let test = unparenthesized(iteration.statement.child_by_field_name("condition")?)?;
    let (collection, "has") = calls.member(test.child_by_field_name("function")?)? else {
        return None;
    };
    if test.kind() != "call_expression"
        || test.child_by_field_name("optional_chain").is_some()
        || calls.unique_binding(only_child(test.child_by_field_name("arguments")?)?)?
            != iteration.item
    {
        return None;
    }
    let collection = unparenthesized(collection)?;
    if collection.kind() != "new_expression"
        || ambient.name(collection.child_by_field_name("constructor")?)? != "Set"
    {
        return None;
    }
    let keys = only_child(collection.child_by_field_name("arguments")?)?;
    let mut values = meaningful_children(keys);
    (keys.kind() == "array"
        && values.next().is_some_and(is_literal_key)
        && values.all(is_literal_key))
    .then_some(collection)
}

fn is_literal_key(node: Node<'_>) -> bool {
    matches!(node.kind(), "string" | "number" | "true" | "false" | "null")
}

fn only_child(node: Node<'_>) -> Option<Node<'_>> {
    let mut parts = meaningful_children(node);
    let part = parts.next()?;
    parts.next().is_none().then_some(part)
}
