use tree_sitter::Node;

use super::super::{imported, scopes, text, Scope};
use super::{
    argument_at, children, member, request_finding, unparenthesized, AgentFinding, Argument,
    PythonBindings, Rule,
};

pub(in crate::analyzers::framework_checks::python) const RESPONSE_STATUS: Rule = Rule {
    id: "python-requests-response-status-unchecked",
    category: "correctness",
    subcategories: &["network.response"],
    title: "Requests response body is returned without checking HTTP status",
    message: "Check the expected HTTP status before returning this body so callers can distinguish a successful response from an HTTP error.",
    reference: "https://requests.readthedocs.io/en/latest/user/quickstart/#response-status-codes",
};

pub(in crate::analyzers::framework_checks::python::transport) fn unchecked_status<'t>(
    file: &PythonBindings<'_, 't>,
    call: Node<'t>,
    import: Option<Node<'t>>,
) -> Option<AgentFinding> {
    if !no_response_hooks(file, call) {
        return None;
    }
    let (scope, Scope::Function(_)) = scopes(call).next()? else {
        return None;
    };
    let assignment = outside_parentheses(call).parent()?;
    let binding = assignment.child_by_field_name("left")?;
    if assignment.kind() != "assignment"
        || unparenthesized(assignment.child_by_field_name("right")?) != call
        || binding.kind() != "identifier"
    {
        return None;
    }
    let statement = assignment
        .parent()
        .filter(|node| node.kind() == "expression_statement")?;
    let name = text(binding, file.source);
    if file
        .bindings
        .redirected_names(scope)
        .is_some_and(|names| names.contains(name))
    {
        return None;
    }
    let producer = if statement.parent()? == scope {
        statement
    } else {
        transport_guard(file, statement, scope)?
    };
    let consumer = std::iter::successors(producer.next_named_sibling(), |node| {
        node.next_named_sibling()
    })
    .filter(|statement| !statement.is_extra())
    .find(|statement| !unrelated_status_check(file, *statement, call, name))?;
    if consumer.kind() != "return_statement" {
        return None;
    }
    let result = unparenthesized(only_child(consumer)?);
    let response = response_body_receiver(file, result)?;
    if response.kind() != "identifier" || text(response, file.source) != name {
        return None;
    }
    if parts(scope)
        .take_while(|statement| *statement != producer)
        .any(|statement| matches!(statement.kind(), "return_statement" | "raise_statement"))
    {
        return None;
    }
    Some(request_finding(
        file,
        call,
        &RESPONSE_STATUS,
        std::iter::once(result).chain(import),
        "Requests call whose response body is returned",
    ))
}

fn no_response_hooks(file: &PythonBindings<'_, '_>, call: Node<'_>) -> bool {
    argument_at(call, usize::MAX, "hooks", file.source).is_some_and(|argument| match argument {
        Argument::Omitted => true,
        Argument::Value(value) => unparenthesized(value).kind() == "none",
    })
}

fn transport_guard<'t>(
    file: &PythonBindings<'_, 't>,
    statement: Node<'t>,
    function_body: Node<'t>,
) -> Option<Node<'t>> {
    let body = statement.parent()?;
    let attempt = body.parent()?;
    if attempt.kind() != "try_statement"
        || attempt.parent()? != function_body
        || attempt.child_by_field_name("body")? != body
        || only_child(body)? != statement
    {
        return None;
    }
    let mut clauses = parts(attempt).filter(|node| *node != body);
    let handler = clauses
        .next()
        .filter(|node| node.kind() == "except_clause")?;
    let exception = imported(file, handler.child_by_field_name("value")?, |_| false)?;
    let name = exception.name.strip_prefix("requests.")?;
    let name = name.strip_prefix("exceptions.").unwrap_or(name);
    let fallback = parts(handler).find(|node| node.kind() == "block")?;
    (clauses.next().is_none()
        && matches!(
            name,
            "RequestException" | "ConnectionError" | "Timeout" | "ConnectTimeout" | "ReadTimeout"
        )
        && matches!(
            only_child(fallback)?.kind(),
            "return_statement" | "raise_statement"
        ))
    .then_some(attempt)
}

fn response_body_receiver<'t>(file: &PythonBindings<'_, 't>, result: Node<'t>) -> Option<Node<'t>> {
    let accessor = if result.kind() == "call" {
        let callee = unparenthesized(result.child_by_field_name("function")?);
        if member(file, callee) != Some("json")
            || parts(result.child_by_field_name("arguments")?)
                .next()
                .is_some()
        {
            return None;
        }
        callee
    } else {
        if !matches!(member(file, result)?, "text" | "content") {
            return None;
        }
        result
    };
    accessor.child_by_field_name("object").map(unparenthesized)
}

fn unrelated_status_check<'tree>(
    file: &PythonBindings<'_, 'tree>,
    statement: Node<'tree>,
    candidate: Node<'tree>,
    response: &str,
) -> bool {
    let check = || {
        if statement.kind() != "expression_statement" {
            return None;
        }
        let call = only_child(statement)?;
        let method = call.child_by_field_name("function")?;
        let object = method.child_by_field_name("object")?;
        if member(file, method) != Some("raise_for_status")
            || object.kind() != "identifier"
            || text(object, file.source) == response
            || parts(call.child_by_field_name("arguments")?)
                .next()
                .is_some()
        {
            return None;
        }
        let (origin, _) = file.bindings.call_origin(object)?;
        if origin == candidate || !no_response_hooks(file, origin) {
            return None;
        }
        let callee = origin.child_by_field_name("function")?;
        let target = imported(file, callee, |_| false)?;
        let method = super::requests_method(&target.name)?;
        super::request_url_slot(method).map(|_| ())
    };
    check().is_some()
}

fn outside_parentheses(mut expression: Node<'_>) -> Node<'_> {
    while let Some(parent) = expression
        .parent()
        .filter(|node| node.kind() == "parenthesized_expression")
    {
        expression = parent;
    }
    expression
}

fn parts(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    children(node).filter(|part| !part.is_extra())
}

fn only_child(node: Node<'_>) -> Option<Node<'_>> {
    let mut parts = parts(node);
    let first = parts.next()?;
    parts.next().is_none().then_some(first)
}

#[cfg(test)]
mod tests {
    use super::RESPONSE_STATUS;
    use crate::analyzers::framework_checks::run_framework_checks;

    #[test]
    fn python_requests_status_check_requires_returning_the_same_unchecked_body() {
        let source = r#"
import requests as http
from requests import get as fetch

def body_without_its_status():
    other = http.get("https://service.example.test/health")
    response = fetch("https://service.example.test/items?key=fixture-only-marker")  # primary
    other.raise_for_status()
    return response.json()  # body

def body_after_transport_failure_guard():
    try:
        response = http.get("https://service.example.test/items")  # try primary
    except http.exceptions.ConnectionError:
        return None
    return response.content  # try body

def delegates():
    response = http.get("https://service.example.test/items")
    return response

def checked():
    response = http.get("https://service.example.test/items")
    response.raise_for_status()
    return response.json()

def checked_alias():
    response = http.get("https://service.example.test/items")
    status_source = response
    status_source.raise_for_status()
    return response.json()

def hook_checked():
    response = http.get("https://service.example.test/items", hooks={"response": handle_status})
    return response.content

def unknown_settings(**options):
    response = http.get("https://service.example.test/items", **options)
    return response.text

def consumed_after_check():
    response = fetch("https://service.example.test/items")
    data = response.json()
    if not response.ok:
        return None
    return data

def replaced():
    response = http.get("https://service.example.test/items")
    response = other_client.get("/items")
    return response.content
"#;
        let directory = tempfile::tempdir().unwrap();
        let path = "client.py";
        std::fs::write(directory.path().join(path), source).unwrap();
        let findings: Vec<_> = run_framework_checks(directory.path(), &[path.into()])
            .into_iter()
            .filter(|item| item.source.rule_id.as_deref() == Some(RESPONSE_STATUS.id))
            .collect();
        let line = |marker| {
            source
                .lines()
                .position(|line| line.ends_with(marker))
                .unwrap() as u32
                + 1
        };
        let expected = [
            (line("# primary"), line("# body")),
            (line("# try primary"), line("# try body")),
        ];
        assert_eq!(findings.len(), expected.len());
        for (finding, (primary, body)) in findings.iter().zip(expected) {
            assert_eq!(finding.location.range.start_line, primary);
            let related = finding.related_locations.as_deref().unwrap();
            assert!(related
                .iter()
                .any(|location| location.range.start_line == body));
            assert!(!finding.location.snippet.contains("fixture-only-marker"));
            assert!(related
                .iter()
                .all(|location| !location.snippet.contains("fixture-only-marker")));
        }
    }
}
