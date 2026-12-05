use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::super::{Rule, adjacent_statement, only_statement};
use super::{Hierarchy, Java, bindings, children, jdk, transport};

pub(in crate::analyzers::framework_checks) const CACHED_FAILURE: Rule = Rule {
    id: "java-reactor-retry-replays-cached-file-read-failure",
    category: "correctness",
    subcategories: &["reliability.retry"],
    title: "Reactor retries a cached file read failure",
    message: "The cache retains an upstream error. The downstream retry resubscribes to the cached error without repeating this file read. Retry before caching or use a cache policy that expires errors.",
    reference: "https://projectreactor.io/docs/core/release/api/reactor/core/publisher/Mono.html#cache()",
};

pub(in crate::analyzers::framework_checks) const CLOSE_FROM_TASK: Rule = Rule {
    id: "java-executor-task-closes-own-executor",
    category: "correctness",
    subcategories: &["concurrency.task-lifecycle"],
    title: "Executor task waits for its own termination",
    message: "ExecutorService.close waits for active work to finish. This task calls close on the executor that runs it, so the executor waits for the task to return while the task waits for close. Close from the owner after the task finishes.",
    reference: "https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/util/concurrent/ExecutorService.html#close()",
};

pub(super) fn findings(java: &Java<'_>, hierarchy: &Hierarchy) -> Vec<AgentFinding> {
    let cached = java.source.contains("cache") && java.source.contains("retry");
    let executor =
        java.source.contains("newSingleThreadExecutor") && java.source.contains("submit");
    if !cached && !executor {
        return Vec::new();
    }
    let mut found = Vec::new();
    for call in java.parsed_nodes("method_invocation") {
        if let Some(related) = cached
            .then(|| cached_failure(java, hierarchy, call))
            .flatten()
        {
            found.push(java.finding(&CACHED_FAILURE, call, related));
        }
        if let Some((close, related)) = executor
            .then(|| closes_executor(java, hierarchy, call))
            .flatten()
        {
            found.push(java.finding(&CLOSE_FROM_TASK, close, related));
        }
    }
    found
}

fn cached_failure<'t>(
    java: &Java<'t>,
    hierarchy: &Hierarchy,
    retry: Node<'t>,
) -> Option<[Node<'t>; 2]> {
    let cache = receiver(java, retry, "retry")?;
    let attempts = transport::one_argument(retry)?;
    if attempts.kind() != "decimal_integer_literal"
        || !java
            .text(attempts)
            .parse::<i32>()
            .is_ok_and(|count| count > 0)
    {
        return None;
    }
    let mono = receiver(java, cache, "cache")?;
    if transport::arguments(cache)?.next().is_some() {
        return None;
    }
    let owner = receiver(java, mono, "fromCallable")?;
    if !jdk::standard_receiver(java, hierarchy, owner, "reactor.core.publisher.Mono") {
        return None;
    }
    let body = lambda_body(transport::one_argument(mono)?)?;
    let files = receiver(java, body, "readString")?;
    jdk::standard_receiver(java, hierarchy, files, "java.nio.file.Files").then_some([cache, body])
}

fn closes_executor<'t>(
    java: &Java<'t>,
    hierarchy: &Hierarchy,
    submit: Node<'t>,
) -> Option<(Node<'t>, [Node<'t>; 2])> {
    let owner = receiver(java, submit, "submit")?;
    let executor = binding(java, owner)?;
    let declaration = executor.parent()?;
    let returned = submit.parent()?;
    if returned.kind() != "return_statement"
        || !bindings::is_single_local(executor, declaration)
        || adjacent_statement(returned, Node::prev_named_sibling)? != declaration
    {
        return None;
    }
    let constructor = executor.child_by_field_name("value")?;
    let factory = receiver(java, constructor, "newSingleThreadExecutor")?;
    if transport::arguments(constructor)?.next().is_some()
        || !jdk::standard_receiver(java, hierarchy, factory, "java.util.concurrent.Executors")
    {
        return None;
    }
    let callback = transport::one_argument(submit)?;
    let (closed, close) = closes_in_callback(java, callback)?;
    (binding(java, closed)? == executor).then_some((close, [constructor, submit]))
}

fn closes_in_callback<'t>(java: &Java<'t>, callback: Node<'t>) -> Option<(Node<'t>, Node<'t>)> {
    if callback.kind() == "method_reference" {
        let [owner, name]: [Node<'t>; 2] =
            children(callback).collect::<Vec<_>>().try_into().ok()?;
        return (java.text(name) == "close").then_some((owner, callback));
    }
    let close = lambda_body(callback)?;
    let owner = receiver(java, close, "close")?;
    transport::arguments(close)?
        .next()
        .is_none()
        .then_some((owner, close))
}

fn lambda_body(lambda: Node<'_>) -> Option<Node<'_>> {
    if lambda.kind() != "lambda_expression" {
        return None;
    }
    let body = lambda.child_by_field_name("body")?;
    if body.kind() == "block" {
        only_statement(only_statement(body)?)
    } else {
        Some(body)
    }
}

fn binding<'t>(java: &Java<'t>, owner: Node<'t>) -> Option<Node<'t>> {
    (owner.kind() == "identifier").then_some(())?;
    bindings::visible_value(java, owner, java.text(owner)).map(|(key, _)| key)
}

fn receiver<'t>(java: &Java<'t>, call: Node<'t>, method: &str) -> Option<Node<'t>> {
    (call.kind() == "method_invocation" && java.field(call, "name") == Some(method))
        .then(|| call.child_by_field_name("object"))
        .flatten()
}
