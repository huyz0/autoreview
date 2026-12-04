use super::super::web::node_calls::{unparenthesized, BindingWrites, NodeCalls};
use super::observer::Observers;
use super::{children, descendants, first_argument, location, AgentFinding, Node, Rule};

pub(in crate::analyzers::framework_checks) const ASYNC_SETUP: Rule = Rule {
    id: "react-effect-async-setup",
    category: "correctness",
    subcategories: &["frontend.effect-cleanup"],
    title: "React effect setup returns a promise",
    message: "Keep the setup function synchronous. Start the async work inside it and return a synchronous cleanup when the operation needs cancellation.",
    reference: "https://react.dev/reference/react/useEffect",
};

pub(in crate::analyzers::framework_checks) const INVALID_CLEANUP: Rule = Rule {
    id: "react-effect-non-function-cleanup",
    category: "correctness",
    subcategories: &["frontend.effect-cleanup"],
    title: "React effect setup returns a non-function cleanup",
    message: "Return a cleanup function or leave the return value undefined. React cannot use the returned value as a cleanup function.",
    reference: "https://react.dev/reference/react/useEffect",
};

const REACT: &[&str] = &["react"];

pub(super) fn inspect(path: &str, source: &str, root: Node<'_>) -> Vec<AgentFinding> {
    if !source.contains("react")
        || !["useEffect", "useLayoutEffect", "useInsertionEffect"]
            .iter()
            .any(|name| source.contains(name))
    {
        return Vec::new();
    }
    let calls = NodeCalls::new(root, source);
    let writes = BindingWrites::new(root, &calls, REACT);
    let observers = source
        .contains("Observer")
        .then(|| Observers::new(root, &calls, source, &writes));
    let mut findings = Vec::new();
    for call in descendants(root).filter(|node| node.kind() == "call_expression") {
        if !matches!(
            calls
                .stable_api_method(call, REACT, &writes)
                .map(|(_, name)| name)
                .or_else(|| calls
                    .stable_api_export_method(call, REACT, &writes)
                    .and_then(|(_, export, name)| (export == "default").then_some(name))),
            Some("useEffect" | "useLayoutEffect" | "useInsertionEffect")
        ) {
            continue;
        }
        let Some(setup) = first_argument(call).and_then(|arg| calls.stable_function(arg, &writes))
        else {
            continue;
        };
        if let Some((rule, anchor)) = invalid_setup(setup) {
            findings.push(rule.finding(
                location(path, anchor, source),
                vec![location(path, call, source)],
            ));
        } else if let Some(observers) = &observers {
            findings.extend(observers.findings(path, setup));
        }
    }
    findings
}

fn invalid_setup(setup: Node<'_>) -> Option<(&'static Rule, Node<'_>)> {
    if setup.child(0).is_some_and(|first| first.kind() == "async") {
        return Some((&ASYNC_SETUP, setup));
    }
    let body = setup.child_by_field_name("body")?;
    let returned = if body.kind() == "statement_block" {
        // Only a final return in a single straight-line statement. Further
        // control flow needs reachability evidence.
        let mut statements = children(body).filter(|node| node.kind() != "comment");
        let statement = statements.next()?;
        if statement.kind() != "return_statement" || statements.next().is_some() {
            return None;
        }
        children(statement).find(|node| node.kind() != "comment")?
    } else {
        body
    };
    let literal = unparenthesized(returned)?;
    matches!(
        literal.kind(),
        "true"
            | "false"
            | "null"
            | "number"
            | "string"
            | "object"
            | "array"
            | "regex"
            | "template_string"
            | "jsx_element"
            | "jsx_self_closing_element"
    )
    .then_some((&INVALID_CLEANUP, literal))
}
