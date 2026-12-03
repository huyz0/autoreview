use autoreview_schema::artifact_config::DjangoMinimumVersion;
use tree_sitter::Node;

use super::arguments::{argument_at, integer_literal, Argument};
use super::compatibility::imported;
use super::{calls, children, conditions, descendants, location, text, unparenthesized};
use super::{AgentFinding, PythonBindings, Rule};

pub(super) const MINIMUM: DjangoMinimumVersion = DjangoMinimumVersion(2, 0);

pub(super) const RULE: Rule = Rule {
    id: "python-django-removed-2-0-api",
    category: "correctness",
    subcategories: &["correctness.compatibility"],
    title: "Django API was removed before the repository's minimum version",
    message: "Use an API available on the configured Django version.",
    reference: "https://docs.djangoproject.com/en/2.0/releases/2.0/#features-removed-in-2-0",
};

const EXTRAS: &str = "django.forms.extras";

pub(super) fn inspect<'tree>(
    file: &PythonBindings<'_, 'tree>,
    root: Node<'tree>,
    findings: &mut Vec<AgentFinding>,
) {
    if !file.source.contains("django") {
        return;
    }
    for node in descendants(root) {
        let replacement = match node.kind() {
            "call" => removed_call(file, node),
            "import_statement" | "import_from_statement" if imports_extras(file, node) => {
                Some("Import SelectDateWidget from django.forms or django.forms.widgets.")
            }
            _ => None,
        };
        if let Some(replacement) = replacement.filter(|_| !legacy_guard(file, node)) {
            let mut finding = RULE.finding(location(file.path, node, file.source), Vec::new());
            finding.message = replacement.into();
            findings.push(finding);
        }
    }
}

fn imports_extras(file: &PythonBindings<'_, '_>, node: Node<'_>) -> bool {
    let prefix = node
        .child_by_field_name("module_name")
        .map(|module| text(module, file.source).replace(char::is_whitespace, ""));
    if prefix.as_ref().is_some_and(|prefix| is_extras(prefix)) {
        return !calls::local_module(file.project, file.path, EXTRAS);
    }
    let mut cursor = node.walk();
    node.children_by_field_name("name", &mut cursor)
        .any(|item| {
            let name = if item.kind() == "aliased_import" {
                item.child_by_field_name("name").unwrap_or(item)
            } else {
                item
            };
            let name = text(name, file.source).replace(char::is_whitespace, "");
            let known = match prefix.as_deref() {
                Some("django.forms") => name == "extras",
                None => is_extras(&name),
                _ => false,
            };
            known && !calls::local_module(file.project, file.path, EXTRAS)
        })
}

fn is_extras(name: &str) -> bool {
    name == EXTRAS
        || name
            .strip_prefix(EXTRAS)
            .is_some_and(|tail| tail.starts_with('.'))
}

fn removed_call<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
) -> Option<&'static str> {
    let callee = unparenthesized(call.child_by_field_name("function")?);
    if callee.kind() != "attribute" {
        return None;
    }
    let object = callee.child_by_field_name("object")?;
    let method = text(callee.child_by_field_name("attribute")?, file.source);
    let keyword = |key| {
        matches!(
            argument_at(call, usize::MAX, key, file.source),
            Some(Argument::Value(_))
        )
    };
    match method {
        "assertRedirects" if keyword("host") && case_receiver(file, object, call) => {
            return Some("Use assertRedirects without host and compare the expected absolute or relative URL explicitly.");
        }
        "assignment_tag" | "disconnect" | "check_aggregate_support" => {}
        _ => return None,
    };
    let receiver = imported(file, object).or_else(|| {
        let (origin, _) = file.bindings.call_origin(object)?;
        imported(file, origin.child_by_field_name("function")?)
    })?;
    match (method, receiver.as_str()) {
        ("assignment_tag", "django.template.Library" | "django.template.library.Library") => {
            Some("Register the template helper with Library.simple_tag.")
        }
        ("disconnect", "django.dispatch.Signal" | "django.dispatch.dispatcher.Signal")
            if keyword("weak") =>
        {
            Some("Drop weak from Signal.disconnect. Only Signal.connect accepts it.")
        }
        (
            "check_aggregate_support",
            "django.db.backends.base.operations.BaseDatabaseOperations"
            | "django.db.connection.ops",
        ) => Some("Call check_expression_support for the aggregate expression."),
        _ => None,
    }
}

fn case_receiver<'tree>(
    file: &PythonBindings<'_, 'tree>,
    receiver: Node<'tree>,
    call: Node<'tree>,
) -> bool {
    if receiver.kind() != "identifier" {
        return false;
    }
    let mut ancestor = call.parent();
    while let Some(parent) = ancestor {
        if parent.kind() == "function_definition" {
            let first = parent
                .child_by_field_name("parameters")
                .and_then(|parameters| children(parameters).find(|part| !part.is_extra()));
            if !first.is_some_and(|first| {
                first.kind() == "identifier"
                    && text(first, file.source) == text(receiver, file.source)
            }) {
                return false;
            }
            let method = parent
                .parent()
                .filter(|parent| parent.kind() == "decorated_definition")
                .unwrap_or(parent);
            let Some(class) = method
                .parent()
                .and_then(|block| block.parent())
                .filter(|class| class.kind() == "class_definition")
            else {
                return false;
            };
            let Some(body) = class.child_by_field_name("body") else {
                return false;
            };
            if children(body).any(|item| overrides_redirect(item, file.source)) {
                return false;
            }
            return class
                .child_by_field_name("superclasses")
                .is_some_and(|bases| {
                    children(bases).any(|base| {
                        matches!(
                            imported(file, base).as_deref(),
                            Some(
                                "django.test.SimpleTestCase"
                                    | "django.test.TestCase"
                                    | "django.test.TransactionTestCase"
                                    | "django.test.testcases.SimpleTestCase"
                                    | "django.test.testcases.TestCase"
                                    | "django.test.testcases.TransactionTestCase"
                            )
                        )
                    })
                });
        }
        if matches!(parent.kind(), "lambda" | "class_definition") {
            return false;
        }
        ancestor = parent.parent();
    }
    false
}

fn overrides_redirect(node: Node<'_>, source: &str) -> bool {
    let node = if node.kind() == "decorated_definition" {
        node.child_by_field_name("definition").unwrap_or(node)
    } else {
        node
    };
    node.kind() == "function_definition"
        && node
            .child_by_field_name("name")
            .is_some_and(|name| text(name, source) == "assertRedirects")
}

fn legacy_guard<'tree>(file: &PythonBindings<'_, 'tree>, node: Node<'tree>) -> bool {
    let mut child = node;
    while let Some(parent) = child.parent() {
        if matches!(
            parent.kind(),
            "function_definition" | "lambda" | "class_definition"
        ) {
            return false;
        }
        if matches!(parent.kind(), "if_statement" | "elif_clause")
            && parent.child_by_field_name("consequence") == Some(child)
            && parent
                .child_by_field_name("condition")
                .is_some_and(|condition| {
                    conditions::binary(unparenthesized(condition)).is_some_and(
                        |(left, operator, right)| {
                            let (version, limit, inclusive) = match operator {
                                "<" => (left, right, false),
                                "<=" => (left, right, true),
                                ">" => (right, left, false),
                                ">=" => (right, left, true),
                                _ => return false,
                            };
                            if imported(file, version).as_deref() != Some("django.VERSION")
                                || limit.kind() != "tuple"
                            {
                                return false;
                            }
                            let mut parts = children(limit).filter(|part| !part.is_extra());
                            let bound = (
                                parts.next().and_then(|n| integer_literal(n, file.source)),
                                parts.next().and_then(|n| integer_literal(n, file.source)),
                            );
                            if parts.next().is_some() {
                                return false;
                            }
                            match bound {
                                (Some(major), Some(minor)) => {
                                    (major, minor) < (2, 0)
                                        || (!inclusive && (major, minor) == (2, 0))
                                }
                                _ => false,
                            }
                        },
                    )
                })
        {
            return true;
        }
        child = parent;
    }
    false
}
