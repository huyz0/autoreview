use std::{collections::BTreeSet, path::Path};

use autoreview_langsupport::Language;
use autoreview_schema::artifact_config::{PyramidCsrfCheck as Check, PyramidCsrfScope};
use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::super::super::super::artifact_policy::Rule;
use super::super::super::web::scoped_policy::{self, Scope};
use super::super::arguments::{argument_at, static_value, Argument};
use super::super::compatibility::imported;
use super::super::{
    children, descendants, location, parameter_name, text, unparenthesized, PythonBindings,
};

pub(in crate::analyzers) const CSRF_POLICY: Rule = Rule {
    id: "python-pyramid-csrf-policy",
    category: "security",
    subcategory: "authentication.session",
    tool: "autoreview-pyramid-csrf",
    title: "Pyramid configuration disables a required CSRF check",
    reference: "https://docs.pylonsproject.org/projects/pyramid/en/latest/narr/security.html#checking-csrf-tokens-automatically",
    enabled_by: "artifactChecks.pyramidCsrf",
};

pub fn run_pyramid_csrf_policy(
    root: &Path,
    changed: &[String],
    configs: &[PyramidCsrfScope],
) -> anyhow::Result<Vec<AgentFinding>> {
    scoped_policy::run_for(
        root,
        changed,
        configs.iter().map(|scope| Scope::new(&scope.paths, scope)),
        |language| language == Language::Python,
        |path, source, tree, policies| {
            if path.ends_with(".pyi") || !source.contains("pyramid") {
                return Vec::new();
            }
            let checks: BTreeSet<_> = policies
                .iter()
                .filter(|policy| policy.matches(path))
                .flat_map(|policy| policy.config.checks.iter().copied())
                .collect();
            inspect(root, path, source, tree, &checks)
        },
    )
}

fn inspect(
    root: &Path,
    path: &str,
    source: &str,
    tree: Node<'_>,
    checks: &BTreeSet<Check>,
) -> Vec<AgentFinding> {
    let file = PythonBindings::new(tree, source, root, path);
    descendants(tree)
        .filter(|node| node.kind() == "call")
        .filter_map(|call| Some((call, relevant_checks(&file, call)?)))
        .flat_map(|(call, relevant)| relevant.iter().map(move |&check| (call, check)))
        .filter(|(_, check)| checks.contains(check))
        .filter_map(|(call, check)| inspect_flag(&file, call, check))
        .collect()
}

fn relevant_checks<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
) -> Option<&'static [Check]> {
    let callee = unparenthesized(call.child_by_field_name("function")?);
    if call
        .parent()
        .is_some_and(|parent| parent.kind() == "decorator")
        && imported(file, callee).as_deref() == Some("pyramid.view.view_config")
    {
        return Some(&[Check::ViewRequireCsrf]);
    }
    let (receiver, method) = member(callee, file.source)?;
    match method {
        "add_view" if is_configurator(file, receiver) => Some(&[Check::ViewRequireCsrf]),
        "set_default_csrf_options"
            if is_configurator(file, receiver)
                || storage_policy_context(file, call, receiver).is_some() =>
        {
            Some(&[Check::DefaultRequireCsrf, Check::DefaultCheckOrigin])
        }
        _ => None,
    }
}

fn inspect_flag<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
    check: Check,
) -> Option<AgentFinding> {
    let (name, scope, position) = match check {
        Check::ViewRequireCsrf => ("require_csrf", "Pyramid view", usize::MAX),
        Check::DefaultRequireCsrf => ("require_csrf", "Pyramid CSRF defaults", 0),
        Check::DefaultCheckOrigin => ("check_origin", "Pyramid CSRF defaults", usize::MAX),
    };
    let Argument::Value(value) = argument_at(call, position, name, file.source)? else {
        return None;
    };
    (static_value(&file.bindings, value).0.kind() == "false").then(|| {
        CSRF_POLICY.finding(
            file.path,
            location(file.path, value, file.source).range,
            &format!("{scope}: {name}=False"),
            format!("Set {name}=True for this {scope} to meet the repository policy."),
        )
    })
}

fn member<'source, 'tree>(
    expression: Node<'tree>,
    source: &'source str,
) -> Option<(Node<'tree>, &'source str)> {
    if expression.kind() != "attribute" {
        return None;
    }
    Some((
        unparenthesized(expression.child_by_field_name("object")?),
        text(expression.child_by_field_name("attribute")?, source),
    ))
}

fn is_configurator<'tree>(file: &PythonBindings<'_, 'tree>, receiver: Node<'tree>) -> bool {
    if file.bindings.has_alias_member_write(receiver) {
        return false;
    }
    if let Some((origin, _)) = file.bindings.call_origin(receiver) {
        return origin
            .child_by_field_name("function")
            .and_then(|constructor| imported(file, constructor))
            .as_deref()
            == Some("pyramid.config.Configurator");
    }
    let Some((function, name)) = parameter(file, receiver) else {
        return false;
    };
    function
        .child_by_field_name("parameters")
        .into_iter()
        .flat_map(children)
        .filter(|node| parameter_name(*node).is_some_and(|node| text(node, file.source) == name))
        .filter_map(|node| node.child_by_field_name("type"))
        .filter_map(|annotation| children(annotation).find(|node| !node.is_extra()))
        .any(|annotation| {
            imported(file, annotation).as_deref() == Some("pyramid.config.Configurator")
        })
}

fn parameter<'source, 'tree>(
    file: &PythonBindings<'source, 'tree>,
    receiver: Node<'tree>,
) -> Option<(Node<'tree>, &'source str)> {
    let function = std::iter::successors(receiver.parent(), Node::parent)
        .find(|node| node.kind() == "function_definition")?;
    Some((function, file.unchanged_parameter(receiver, function)?))
}

fn storage_policy_context<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
    receiver: Node<'tree>,
) -> Option<()> {
    let (_, config_name) = parameter(file, receiver)?;
    let statement = call
        .parent()
        .filter(|parent| parent.kind() == "expression_statement")?;
    // An immediately preceding Pyramid storage-policy registration establishes
    // context for an otherwise untyped Configurator callback parameter.
    let registration =
        std::iter::successors(statement.prev_named_sibling(), Node::prev_named_sibling)
            .find(|node| !node.is_extra())
            .filter(|node| node.kind() == "expression_statement")
            .and_then(|node| children(node).find(|child| child.kind() == "call"))?;
    let callee = unparenthesized(registration.child_by_field_name("function")?);
    let (owner, "set_csrf_storage_policy") = member(callee, file.source)? else {
        return None;
    };
    let (_, owner_name) = parameter(file, owner)?;
    let Argument::Value(policy) = argument_at(registration, 0, "storage_policy", file.source)?
    else {
        return None;
    };
    let (origin, _) = file.bindings.call_origin(policy)?;
    let target = imported(file, origin.child_by_field_name("function")?)?;
    (owner_name == config_name
        && matches!(
            target.as_str(),
            "pyramid.csrf.CookieCSRFStoragePolicy"
                | "pyramid.csrf.SessionCSRFStoragePolicy"
                | "pyramid.csrf.LegacySessionCSRFStoragePolicy"
        ))
    .then_some(())
}
