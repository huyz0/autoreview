mod status;

use tree_sitter::Node;

pub(super) use status::unchecked_status;
pub(in crate::analyzers::framework_checks::python) use status::RESPONSE_STATUS;

use super::{
    argument_at, children, factory_origin, imported, location, member, request_url_slot,
    requests_method, session_factory, static_value, unparenthesized, AgentFinding, Argument,
    PythonBindings, Rule,
};

pub(in crate::analyzers::framework_checks::python) const REQUEST_TIMEOUT: Rule = Rule {
    id: "python-requests-missing-timeout",
    category: "correctness",
    subcategories: &["network.timeout"],
    title: "Requests call has no timeout",
    message: "Set a timeout appropriate to the service. A Requests timeout limits connection or read inactivity, and is not a total request deadline.",
    reference: "https://requests.readthedocs.io/en/latest/user/quickstart/#timeouts",
};

pub(in crate::analyzers::framework_checks::python) const RESPONSE_JSON: Rule = Rule {
    id: "python-requests-response-json-shortcut",
    category: "maintainability",
    subcategories: &["network.response"],
    title: "Requests response text is decoded through json.loads",
    message: "Consider calling Response.json() directly. Check encoding and exception handling before changing the decoder.",
    reference: "https://requests.readthedocs.io/en/latest/api/#requests.Response.json",
};

pub(super) fn timeout<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
    position: usize,
    related: impl IntoIterator<Item = Node<'tree>>,
) -> Option<AgentFinding> {
    if let Argument::Value(value) = argument_at(call, position, "timeout", file.source)? {
        if static_value(&file.bindings, value).0.kind() != "none" {
            return None;
        }
    }
    Some(request_finding(
        file,
        call,
        &REQUEST_TIMEOUT,
        related,
        "Requests call without timeout",
    ))
}

pub(super) fn basic_auth<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
) -> Option<Node<'tree>> {
    let Argument::Value(option) = argument_at(call, usize::MAX, "auth", file.source)? else {
        return None;
    };
    let (value, _) = static_value(&file.bindings, option);
    match value.kind() {
        "tuple" => {
            let mut entries = children(value).filter(|entry| !entry.is_extra());
            let username = entries.next()?;
            let password = entries.next()?;
            (entries.next().is_none()
                && username.kind() != "list_splat"
                && password.kind() != "list_splat")
                .then_some(option)
        }
        "call" => imported(file, value.child_by_field_name("function")?, |_| false)
            .filter(|target| target.name == "requests.auth.HTTPBasicAuth")
            .map(|_| option),
        _ => None,
    }
}

pub(super) fn response_json<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
    json_import: Option<Node<'tree>>,
) -> Option<AgentFinding> {
    let args = call.child_by_field_name("arguments")?;
    if children(args).filter(|arg| !arg.is_extra()).count() != 1 {
        return None;
    }
    let Argument::Value(argument) = argument_at(call, 0, "s", file.source)? else {
        return None;
    };
    let argument = unparenthesized(argument);
    if argument.kind() != "attribute" || member(file, argument)? != "text" {
        return None;
    }
    let response = argument.child_by_field_name("object")?;
    let (producer, aliases) = file.bindings.call_origin(response)?;
    let callee = unparenthesized(producer.child_by_field_name("function")?);
    let mut related = aliases;
    if let Some(target) = imported(file, callee, |_| false) {
        let method = requests_method(&target.name)?;
        if request_url_slot(method).is_none() && !matches!(method, "Response" | "models.Response") {
            return None;
        }
        related.extend(target.import);
    } else {
        let receiver = callee.child_by_field_name("object")?;
        let method = member(file, callee)?;
        if request_url_slot(method).is_none() && method != "send" {
            return None;
        }
        let (factory, _, evidence) = factory_origin(file, receiver)?;
        if !session_factory(&factory.name) {
            return None;
        }
        related.extend(evidence);
    }
    related.push(producer);
    related.extend(json_import);
    Some(request_finding(
        file,
        call,
        &RESPONSE_JSON,
        related,
        "json.loads on Requests response text",
    ))
}

fn request_finding<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
    rule: &Rule,
    related: impl IntoIterator<Item = Node<'tree>>,
    snippet: &str,
) -> AgentFinding {
    let mut anchor = location(file.path, call, file.source);
    anchor.snippet = snippet.into();
    let related_locations = related
        .into_iter()
        .map(|node| {
            let mut evidence = location(file.path, node, file.source);
            evidence.snippet = "Requests binding evidence [redacted]".into();
            evidence
        })
        .filter(|evidence| evidence.range != anchor.range)
        .collect();
    rule.finding(anchor, related_locations)
}
