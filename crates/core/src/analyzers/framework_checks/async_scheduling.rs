use tree_sitter::Node;

use super::web::ambient::{Ambient, Environment};
use super::web::node_calls::{BindingWrites, NodeCalls};
use super::web::string_flow::meaningful_children;
use super::{descendants, location, text, AgentFinding, Rule};

const LIMITERS: &[&str] = &["p-limit"];
const WORKERS: &[&str] = &["node:worker_threads", "worker_threads"];
const PROCESS: &[&str] = &["node:process", "process"];
const MODULES: &[&str] = &[
    "p-limit",
    "node:worker_threads",
    "worker_threads",
    "node:process",
    "process",
];

pub(super) const LIMIT_AFTER_FETCH: Rule = Rule {
    id: "javascript-p-limit-wraps-started-fetch",
    category: "correctness",
    subcategories: &["concurrency.scheduling"],
    title: "Fetch starts before reaching the concurrency limiter",
    message: "This request starts before p-limit invokes its callback. Start Fetch inside the callback so the configured limit governs request creation.",
    reference: "https://github.com/sindresorhus/p-limit#limitfn-args",
};

pub(super) const EXIT_DURING_TERMINATION: Rule = Rule {
    id: "javascript-node-exits-before-worker-termination",
    category: "correctness",
    subcategories: &["concurrency.task-lifecycle"],
    title: "Forced process exit skips observing worker termination",
    message: "Worker termination is asynchronous. Wait for the termination promise to settle before exiting, or let the process exit naturally after cleanup.",
    reference: "https://nodejs.org/api/worker_threads.html#workerterminate",
};

pub(super) fn inspect(path: &str, source: &str, root: Node<'_>) -> Vec<AgentFinding> {
    let limiter = source.contains("p-limit") && source.contains("fetch");
    let workers = source.contains("worker_threads")
        && source.contains("terminate")
        && source.contains("exit");
    if root.has_error() || !(limiter || workers) {
        return Vec::new();
    }
    let calls = NodeCalls::new(root, source);
    let writes = BindingWrites::new(root, &calls, MODULES);
    let ambient =
        limiter.then(|| Ambient::new(root, &calls, source, &writes, Environment::Browser));
    let mut findings = Vec::new();

    for node in descendants(root) {
        if node.kind() == "return_statement" {
            if let Some((run, request, factory)) = ambient
                .as_ref()
                .and_then(|ambient| limits_started_fetch(node, source, &calls, ambient, &writes))
            {
                findings.push(LIMIT_AFTER_FETCH.finding(
                    location(path, run, source),
                    vec![
                        location(path, request, source),
                        location(path, factory, source),
                    ],
                ));
            }
        } else if workers && node.kind() == "expression_statement" {
            if let Some((exit, terminate, worker)) =
                exits_during_termination(node, source, &calls, &writes)
            {
                findings.push(EXIT_DURING_TERMINATION.finding(
                    location(path, exit, source),
                    vec![
                        location(path, terminate, source),
                        location(path, worker, source),
                    ],
                ));
            }
        }
    }
    findings
}

fn limits_started_fetch<'t>(
    returned: Node<'t>,
    source: &str,
    calls: &NodeCalls<'t, '_>,
    ambient: &Ambient<'_, 't, '_>,
    writes: &BindingWrites<'_>,
) -> Option<(Node<'t>, Node<'t>, Node<'t>)> {
    let run = only_child(returned)?;
    if run.kind() != "call_expression" || run.child_by_field_name("optional_chain").is_some() {
        return None;
    }
    let limit = run.child_by_field_name("function")?;
    if limit.kind() != "identifier" || writes.reassigned(calls.unique_binding(limit)?) {
        return None;
    }
    let factory = calls.const_initializer(limit)?;
    let (_, "default") = calls.stable_api_method(factory, LIMITERS, writes)? else {
        return None;
    };
    let capacity = only_child(factory.child_by_field_name("arguments")?)?;
    if factory.kind() != "call_expression"
        || capacity.kind() != "number"
        || text(capacity, source).parse::<u32>().ok()? == 0
    {
        return None;
    }

    let callback = only_child(run.child_by_field_name("arguments")?)?;
    if callback.kind() != "arrow_function"
        || meaningful_children(callback.child_by_field_name("parameters")?)
            .next()
            .is_some()
    {
        return None;
    }
    let captured = callback.child_by_field_name("body")?;
    let (pending, fetch) = const_binding(previous(returned)?)?;
    (calls.unique_binding(captured)? == pending
        && fetch.kind() == "call_expression"
        && ambient.name(fetch.child_by_field_name("function")?) == Some("fetch")
        && only_child(fetch.child_by_field_name("arguments")?)?.kind() == "identifier")
        .then_some((run, fetch, factory))
}

fn exits_during_termination<'t>(
    statement: Node<'t>,
    source: &str,
    calls: &NodeCalls<'t, '_>,
    writes: &BindingWrites<'_>,
) -> Option<(Node<'t>, Node<'t>, Node<'t>)> {
    let exit = only_child(statement)?;
    let (_, "exit") = calls.stable_api_method(exit, PROCESS, writes)? else {
        return None;
    };
    let code = only_child(exit.child_by_field_name("arguments")?)?;
    if exit.kind() != "call_expression" || code.kind() != "number" || text(code, source) != "0" {
        return None;
    }

    let preceding = previous(statement)?;
    let discarded = only_child(preceding)?;
    if preceding.kind() != "expression_statement"
        || discarded.kind() != "unary_expression"
        || discarded.child_by_field_name("operator")?.kind() != "void"
    {
        return None;
    }
    let terminate = discarded.child_by_field_name("argument")?;
    let (handle, "terminate") = calls.direct_member_call(terminate)? else {
        return None;
    };
    let (binding, worker) = const_binding(previous(preceding)?)?;
    if calls.unique_binding(handle)? != binding
        || meaningful_children(terminate.child_by_field_name("arguments")?)
            .next()
            .is_some()
        || worker.kind() != "new_expression"
    {
        return None;
    }
    let (_, "Worker") = calls.stable_api_method(worker, WORKERS, writes)? else {
        return None;
    };
    Some((exit, terminate, worker))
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

fn only_child(node: Node<'_>) -> Option<Node<'_>> {
    let mut parts = meaningful_children(node);
    let part = parts.next()?;
    parts.next().is_none().then_some(part)
}

fn previous(node: Node<'_>) -> Option<Node<'_>> {
    std::iter::successors(node.prev_named_sibling(), Node::prev_named_sibling)
        .find(|node| !node.is_extra())
}
