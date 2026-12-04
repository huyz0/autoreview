use autoreview_schema::{AgentFinding, Location};
use tree_sitter::Node;

use super::super::arguments::{Argument, argument_at};
use super::super::requirements::{Requirements, Version};
use super::super::{PythonBindings, Rule, children, descendants, location, unparenthesized};
use super::{app_origin, compatibility::catches, imported, member, static_bool};

pub(in super::super) const STRICT_JSON_WRONG_MEDIA: Rule = Rule {
    id: "python-flask-strict-json-on-proven-non-json-request",
    category: "correctness",
    subcategories: &["correctness.runtime"],
    title: "Flask parses JSON in a branch for non-JSON requests",
    message: "Handle the non-JSON request before calling the strict JSON parser.",
    reference: "https://flask.palletsprojects.com/en/stable/api/#flask.Request.get_json",
};

pub(super) fn inspect<'tree>(
    file: &PythonBindings<'_, 'tree>,
    root: Node<'tree>,
    flask: Version,
    flask_pin: &Location,
    requirements: &Requirements,
    findings: &mut Vec<AgentFinding>,
) {
    let Some((werkzeug, werkzeug_pin)) = requirements.exact("Werkzeug") else {
        return;
    };
    let (status, error) = match (flask, werkzeug) {
        (Version(2, 0 | 1, _), Version(2, 1, _)) => ("400", "BadRequest"),
        (flask, werkzeug) if flask >= Version(2, 3, 0) && werkzeug >= Version(2, 3, 0) => {
            ("415", "UnsupportedMediaType")
        }
        _ => return,
    };
    for node in descendants(root) {
        if !strict_request_json(file, node)
            || !wrong_media_branch(file, node)
            || catches(file, node, |target| handles_default_error(target, error))
        {
            continue;
        }
        let mut finding = STRICT_JSON_WRONG_MEDIA.finding(
            location(file.path, node, file.source),
            vec![flask_pin.clone(), werkzeug_pin.clone()],
        );
        finding.message = format!(
            "The default request parser raises HTTP {status} for non-JSON media with declared Flask {flask} and Werkzeug {werkzeug}. {}",
            STRICT_JSON_WRONG_MEDIA.message,
        );
        findings.push(finding);
    }
}

fn strict_request_json<'tree>(file: &PythonBindings<'_, 'tree>, node: Node<'tree>) -> bool {
    let target = if node.kind() == "call" {
        let Some(callee) = node.child_by_field_name("function").map(unparenthesized) else {
            return false;
        };
        callee
    } else {
        node
    };
    let Some((method, _)) = member(file, target) else {
        return false;
    };
    match (node.kind(), method) {
        ("attribute", "json") => is_request_member(file, target, "json"),
        ("call", "get_json") => {
            is_request_member(file, target, "get_json")
                && [(0, "force"), (1, "silent")]
                    .into_iter()
                    .all(
                        |(index, keyword)| match argument_at(node, index, keyword, file.source) {
                            Some(Argument::Omitted) => true,
                            Some(Argument::Value(value)) => {
                                static_bool(file, value).is_some_and(|(enabled, _)| !enabled)
                            }
                            None => false,
                        },
                    )
        }
        _ => false,
    }
}

fn is_request_member<'tree>(
    file: &PythonBindings<'_, 'tree>,
    node: Node<'tree>,
    member: &str,
) -> bool {
    imported(file, node).is_some_and(|target| {
        target
            .name
            .strip_prefix("flask.request.")
            .or_else(|| target.name.strip_prefix("flask.globals.request."))
            == Some(member)
    })
}

fn wrong_media_branch<'tree>(file: &PythonBindings<'_, 'tree>, node: Node<'tree>) -> bool {
    let mut child = node;
    let mut verified_media = false;
    while let Some(parent) = child.parent() {
        match parent.kind() {
            "if_statement" | "elif_clause"
                if parent.child_by_field_name("consequence") == Some(child) =>
            {
                verified_media |= parent
                    .child_by_field_name("condition")
                    .map(unparenthesized)
                    .filter(|condition| condition.kind() == "not_operator")
                    .and_then(|condition| condition.child_by_field_name("argument"))
                    .map(unparenthesized)
                    .is_some_and(|condition| is_request_member(file, condition, "is_json"));
            }
            "function_definition" => return verified_media && default_app_route(file, parent),
            "lambda" | "class_definition" => return false,
            _ => {}
        }
        child = parent;
    }
    false
}

fn default_app_route<'tree>(file: &PythonBindings<'_, 'tree>, function: Node<'tree>) -> bool {
    let Some(definition) = function
        .parent()
        .filter(|node| node.kind() == "decorated_definition")
    else {
        return false;
    };
    let mut decorators = children(definition).filter(|node| node.kind() == "decorator");
    let Some(decorator) = decorators.next() else {
        return false;
    };
    if decorators.next().is_some() {
        return false;
    }
    let Some(call) = children(decorator).find(|node| !node.is_extra()) else {
        return false;
    };
    let Some((method, app)) = call
        .child_by_field_name("function")
        .map(unparenthesized)
        .and_then(|callee| member(file, callee))
    else {
        return false;
    };
    matches!(
        method,
        "route" | "get" | "post" | "put" | "patch" | "delete"
    ) && file.flask_view_registration(function).is_some()
        && app_origin(file, app).is_some()
}

fn handles_default_error(target: &str, error: &str) -> bool {
    matches!(
        target,
        "Exception"
            | "builtins.Exception"
            | "BaseException"
            | "builtins.BaseException"
            | "werkzeug.exceptions.HTTPException"
    ) || target.strip_prefix("werkzeug.exceptions.") == Some(error)
}
