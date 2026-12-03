use std::path::Path;

use tree_sitter::Node;

use super::arguments::{argument_at, Argument};
use super::bindings::{Bindings, Target};
use super::calls::local_module;
use super::{children, location, text, unparenthesized, AgentFinding, PythonBindings, Rule};

pub(super) const AUTOESCAPE_DISABLED: Rule = Rule {
    id: "python-jinja-autoescape-disabled",
    category: "security",
    subcategories: &["output.html"],
    title: "Jinja initializes with HTML autoescaping disabled",
    message: "For HTML or XML output, configure autoescape=True or use select_autoescape with the template extensions you render.",
    reference: "https://jinja.palletsprojects.com/en/stable/api/#autoescaping",
};

pub(super) fn member_call<'tree>(
    file: &PythonBindings<'_, 'tree>,
    callee: Node<'tree>,
) -> Option<String> {
    let callee = unparenthesized(callee);
    let method = text(callee.child_by_field_name("attribute")?, file.source);
    if method != "from_string" {
        return None;
    }
    let env = origin(&file.bindings, callee.child_by_field_name("object")?);
    if env.kind() == "call" {
        let target = file
            .bindings
            .resolve(env.child_by_field_name("function")?)?;
        return is_environment(&target.name).then(|| "jinja2.environment.from_string".into());
    }
    if text(env.child_by_field_name("attribute")?, file.source) != "jinja_env" {
        return None;
    }
    let app = origin(&file.bindings, env.child_by_field_name("object")?);
    let is_app = if app.kind() == "call" {
        let target = file
            .bindings
            .resolve(app.child_by_field_name("function")?)?;
        matches!(target.name.as_str(), "flask.Flask" | "flask.app.Flask")
    } else {
        file.bindings
            .resolve(app)
            .is_some_and(|target| target.name == "flask.current_app")
    };
    is_app.then(|| "flask.app.jinja_env.from_string".into())
}

fn origin<'tree>(bindings: &Bindings<'_, 'tree>, node: Node<'tree>) -> Node<'tree> {
    let mut value = unparenthesized(node);
    while let Some((initializer, _)) = bindings.value_with_module_scope(value) {
        value = initializer;
    }
    value
}

fn is_environment(name: &str) -> bool {
    matches!(
        name,
        "jinja2.Environment"
            | "jinja2.environment.Environment"
            | "jinja2.sandbox.SandboxedEnvironment"
            | "jinja2.sandbox.ImmutableSandboxedEnvironment"
    )
}

pub(super) fn inspect<'tree>(
    project: &Path,
    path: &str,
    source: &str,
    call: Node<'tree>,
    bindings: &Bindings<'_, 'tree>,
    target: Target<'tree>,
) -> Option<AgentFinding> {
    let position = match target.name.as_str() {
        "jinja2.Template" | "jinja2.environment.Template"
            if matches!(
                argument_at(call, 0, "source", source),
                Some(Argument::Value(_))
            ) =>
        {
            17
        }
        other if is_environment(other) => 16,
        _ => return None,
    };
    if local_module(project, path, &target.name) {
        return None;
    }

    let mut related: Vec<_> = target
        .import
        .map(|import| location(path, import, source))
        .into_iter()
        .collect();
    let primary = match argument_at(call, position, "autoescape", source)? {
        Argument::Omitted => call,
        Argument::Value(value) => {
            let mut origin = unparenthesized(value);
            while let Some((initializer, declaration)) = bindings.value(origin) {
                related.push(location(path, declaration, source));
                origin = unparenthesized(initializer);
            }
            if !is_disabled(origin) {
                return None;
            }
            value
        }
    };
    Some(AUTOESCAPE_DISABLED.finding(location(path, primary, source), related))
}

fn is_disabled(value: Node<'_>) -> bool {
    match value.kind() {
        "false" | "none" => true,
        "string" => {
            children(value).all(|part| matches!(part.kind(), "string_start" | "string_end"))
        }
        "concatenated_string" => children(value)
            .filter(|part| !part.is_extra())
            .all(is_disabled),
        _ => false,
    }
}
