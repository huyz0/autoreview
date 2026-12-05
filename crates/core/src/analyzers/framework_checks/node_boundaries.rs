use autoreview_schema::{AgentFinding, Severity};
use tree_sitter::Node;

use super::web::ambient::{Ambient, Environment};
use super::web::node_calls::{BindingWrites, NodeCalls};
use super::web::string_flow::meaningful_children;
use super::{descendants, location, text, Rule};

const PROCESS: &[&str] = &["node:process", "process"];
const CONSOLE: &[&str] = &["node:console", "console"];
const TIMERS: &[&str] = &["node:timers", "timers"];
const MODULES: &[&str] = &[
    "node:process",
    "process",
    "node:console",
    "console",
    "node:timers",
    "timers",
];

pub(super) const CREDENTIAL_LOG: Rule = Rule {
    id: "javascript-node-console-logs-environment-credential",
    category: "security",
    subcategories: &["secrets.logging"],
    title: "Node console receives an environment credential",
    message: "This console call prints a recognized runtime credential. Log an opaque diagnostic or use an approved redacted representation.",
    reference: "https://nodejs.org/api/console.html",
};

pub(super) const RACE_TIMER: Rule = Rule {
    id: "javascript-node-fetch-race-discards-timeout-handle",
    category: "correctness",
    subcategories: &["io.deadline", "concurrency.cancellation-safety"],
    title: "Fetch race leaves its Node timer queued after early completion",
    message: "The timeout handle is discarded. If Fetch settles first, the referenced Node timer stays queued and can keep the process alive. Clear the timer when the race settles.",
    reference: "https://nodejs.org/api/timers.html#class-timeout",
};

pub(super) fn inspect(path: &str, source: &str, root: Node<'_>) -> Vec<AgentFinding> {
    let credentials = source.contains("console") && source.contains("process");
    let timeouts =
        source.contains("timers") && source.contains("Promise") && source.contains("fetch");
    if root.has_error() || !(credentials || timeouts) {
        return Vec::new();
    }
    let calls = NodeCalls::new(root, source);
    let writes = BindingWrites::new(root, &calls, MODULES);
    let ambient = timeouts.then(|| Ambient::new(root, &calls, source, &writes, Environment::Node));
    let mut findings = Vec::new();
    for node in descendants(root).filter(|node| node.kind() == "call_expression") {
        if credentials {
            if let Some(origin) = logs_credential(node, &calls, &writes) {
                let mut primary = location(path, node, source);
                primary.snippet = "Node console call with a credential argument".into();
                let mut evidence = location(path, origin, source);
                evidence.snippet = "Recognized Node process environment credential".into();
                findings.push(CREDENTIAL_LOG.finding(primary, vec![evidence]));
            }
        }
        if let Some((timer, request)) = ambient
            .as_ref()
            .and_then(|ambient| leaked_race_timer(node, source, &calls, ambient, &writes))
        {
            let mut finding = RACE_TIMER.finding(
                location(path, timer, source),
                vec![
                    location(path, node, source),
                    location(path, request, source),
                ],
            );
            finding.severity = Severity::Low;
            findings.push(finding);
        }
    }
    findings
}

fn logs_credential<'t>(
    log: Node<'t>,
    calls: &NodeCalls<'t, '_>,
    writes: &BindingWrites<'_>,
) -> Option<Node<'t>> {
    let (_, method) = calls.stable_api_method(log, CONSOLE, writes)?;
    if !matches!(method, "log" | "info" | "warn" | "error" | "debug" | "dir") {
        return None;
    }
    meaningful_children(log.child_by_field_name("arguments")?).find_map(|argument| {
        let origin = calls
            .stable_initializer(argument, writes)
            .unwrap_or(argument);
        let (_, "env", key) = calls.stable_api_export_member(origin, PROCESS, writes)? else {
            return None;
        };
        matches!(
            key,
            "AWS_SECRET_ACCESS_KEY"
                | "AWS_SESSION_TOKEN"
                | "GITHUB_TOKEN"
                | "GH_TOKEN"
                | "OPENAI_API_KEY"
                | "ANTHROPIC_API_KEY"
                | "STRIPE_SECRET_KEY"
        )
        .then_some(origin)
    })
}

fn leaked_race_timer<'t>(
    race: Node<'t>,
    source: &str,
    calls: &NodeCalls<'t, '_>,
    ambient: &Ambient<'_, 't, '_>,
    writes: &BindingWrites<'_>,
) -> Option<(Node<'t>, Node<'t>)> {
    let (promise, "race") = calls.direct_member_call(race)? else {
        return None;
    };
    if ambient.name(promise) != Some("Promise") {
        return None;
    }
    let contenders = only_child(race.child_by_field_name("arguments")?)?;
    if contenders.kind() != "array" {
        return None;
    }
    let mut entries = meaningful_children(contenders);
    let fetch = entries.next()?;
    let own_timeout = entries.next()?;
    if entries.next().is_some()
        || fetch.kind() != "call_expression"
        || ambient.name(fetch.child_by_field_name("function")?) != Some("fetch")
        || only_child(fetch.child_by_field_name("arguments")?)?.kind() != "identifier"
        || own_timeout.kind() != "new_expression"
        || ambient.name(own_timeout.child_by_field_name("constructor")?) != Some("Promise")
    {
        return None;
    }
    let execute = only_child(own_timeout.child_by_field_name("arguments")?)?;
    let reject = promise_reject_binding(execute)?;
    let body = execute.child_by_field_name("body")?;
    let statement = only_child(body)?;
    if body.kind() != "statement_block" || statement.kind() != "expression_statement" {
        return None;
    }
    let timer = only_child(statement)?;
    let (_, "setTimeout") = calls.stable_api_method(timer, TIMERS, writes)? else {
        return None;
    };
    let mut args = meaningful_children(timer.child_by_field_name("arguments")?);
    let callback = args.next()?;
    let delay = args.next()?;
    if args.next().is_some()
        || delay.kind() != "number"
        || text(delay, source).parse::<u32>().ok()? <= 1
        || callback.kind() != "arrow_function"
        || meaningful_children(callback.child_by_field_name("parameters")?)
            .next()
            .is_some()
    {
        return None;
    }
    let reject_call = callback.child_by_field_name("body")?;
    (reject_call.kind() == "call_expression"
        && calls.unique_binding(reject_call.child_by_field_name("function")?)? == reject)
        .then_some((timer, fetch))
}

fn promise_reject_binding(execute: Node<'_>) -> Option<Node<'_>> {
    if execute.kind() != "arrow_function" {
        return None;
    }
    let mut parameters = meaningful_children(execute.child_by_field_name("parameters")?);
    let _resolve = parameters.next()?;
    let entry = parameters.next()?;
    if parameters.next().is_some() {
        return None;
    }
    let name =
        if entry.kind() == "required_parameter" && entry.child_by_field_name("value").is_none() {
            entry.child_by_field_name("pattern")?
        } else {
            entry
        };
    (name.kind() == "identifier").then_some(name)
}

fn only_child(node: Node<'_>) -> Option<Node<'_>> {
    let mut parts = meaningful_children(node);
    let part = parts.next()?;
    parts.next().is_none().then_some(part)
}
