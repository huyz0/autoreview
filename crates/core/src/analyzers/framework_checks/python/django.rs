use std::collections::BTreeSet;
use std::path::Path;

use tree_sitter::Node;

use super::arguments::{argument_at, plain_string, Argument};
use super::{children, parameter_name, text, unparenthesized, PythonBindings};

pub(in crate::analyzers) struct ViewRegistration<'tree> {
    pub target: String,
    pub external: bool,
    pub location: Node<'tree>,
}

pub(super) fn views<'tree>(
    file: &PythonBindings<'_, 'tree>,
    module: Node<'tree>,
) -> Vec<ViewRegistration<'tree>> {
    url_pattern_list(file, module)
        .into_iter()
        .flat_map(children)
        .filter_map(|call| {
            let call = unparenthesized(call);
            pattern_kind(file, call)?;
            let (target, external) = view_target(file, call)?;
            Some(ViewRegistration {
                target,
                external,
                location: call,
            })
        })
        .collect()
}

pub(super) fn url_pattern_list<'tree>(
    file: &PythonBindings<'_, 'tree>,
    module: Node<'tree>,
) -> Option<Node<'tree>> {
    children(module)
        .filter(|statement| statement.kind() == "expression_statement")
        .filter_map(|statement| children(statement).find(|node| !node.is_extra()))
        .filter(|assignment| assignment.kind() == "assignment")
        .find_map(|assignment| {
            let name = assignment.child_by_field_name("left")?;
            let value = unparenthesized(assignment.child_by_field_name("right")?);
            (name.kind() == "identifier"
                && text(name, file.source) == "urlpatterns"
                && matches!(value.kind(), "list" | "tuple")
                && file.bindings.owns_value(name, value))
            .then_some(value)
        })
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum PatternKind {
    Path,
    Regex,
}

pub(super) fn pattern_kind<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
) -> Option<PatternKind> {
    if call.kind() != "call" {
        return None;
    }
    let callee = call.child_by_field_name("function")?;
    match file.resolve(assigned_value(file, callee)).as_deref()? {
        "django.urls.path" | "django.urls.conf.path" => Some(PatternKind::Path),
        "django.urls.re_path" | "django.urls.conf.re_path" => Some(PatternKind::Regex),
        _ => None,
    }
}

pub(super) fn assigned_value<'tree>(
    file: &PythonBindings<'_, 'tree>,
    expression: Node<'tree>,
) -> Node<'tree> {
    let mut expression = unparenthesized(expression);
    while let Some((initializer, _)) = file.bindings.value_with_module_scope(expression) {
        expression = initializer;
    }
    expression
}

pub(super) fn view_target<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
) -> Option<(String, bool)> {
    let Argument::Value(view) = argument_at(call, 1, "view", file.source)? else {
        return None;
    };
    let view = assigned_value(file, view);
    if file.bindings.proves_module_function(view) {
        return Some((text(view, file.source).into(), false));
    }
    let target = file.bindings.imported_target(view)?.name;
    Some((target, true))
}

pub(super) fn annotated_requests<'file, 'tree>(
    file: &PythonBindings<'file, 'tree>,
    function: Node<'tree>,
) -> Vec<(&'file str, Node<'tree>, bool)> {
    function
        .child_by_field_name("parameters")
        .into_iter()
        .flat_map(children)
        .filter_map(|parameter| {
            let name = parameter_name(parameter)?;
            let annotation = parameter.child_by_field_name("type")?;
            let mut parts = children(annotation).filter(|child| !child.is_extra());
            let typ = parts.next()?;
            if parts.next().is_some() {
                return None;
            }
            let resolved = file.resolve(typ)?;
            matches!(
                resolved.as_str(),
                "django.http.HttpRequest"
                    | "django.http.request.HttpRequest"
                    | "rest_framework.request.Request"
            )
            .then(|| {
                (
                    text(name, file.source),
                    annotation,
                    resolved == "rest_framework.request.Request",
                )
            })
        })
        .collect()
}

pub(super) fn request_input<'tree>(
    file: &PythonBindings<'_, 'tree>,
    expression: Node<'tree>,
    function: Node<'tree>,
    request_names: &[&str],
) -> Option<String> {
    let the_receiver = match expression.kind() {
        "attribute"
            if matches!(
                text(expression.child_by_field_name("attribute")?, file.source),
                "GET"
                    | "POST"
                    | "COOKIES"
                    | "FILES"
                    | "headers"
                    | "body"
                    | "path"
                    | "path_info"
                    | "query_params"
                    | "data"
            ) =>
        {
            expression.child_by_field_name("object")?
        }
        "subscript" => {
            let mut cursor = expression.walk();
            let mut indexes = expression.children_by_field_name("subscript", &mut cursor);
            let key = indexes.next()?;
            if indexes.next().is_some() {
                return None;
            }
            meta_header(file, expression.child_by_field_name("value")?, key)?
        }
        "call" => {
            let method = unparenthesized(expression.child_by_field_name("function")?);
            let name = text(method.child_by_field_name("attribute")?, file.source);
            let object = method.child_by_field_name("object")?;
            match name {
                "get_full_path" | "get_full_path_info" | "get_host" | "get_port" => object,
                "get" => {
                    let Argument::Value(key) = argument_at(expression, 0, "key", file.source)?
                    else {
                        return None;
                    };
                    meta_header(file, object, key)?
                }
                _ => return None,
            }
        }
        _ => return None,
    };
    let name = file.unchanged_parameter(the_receiver, function)?;
    if !request_names.contains(&name) {
        return None;
    }
    let rest_only = expression.kind() == "attribute"
        && expression
            .child_by_field_name("attribute")
            .is_some_and(|attribute| {
                matches!(text(attribute, file.source), "data" | "query_params")
            });
    if rest_only
        && !annotated_requests(file, function)
            .iter()
            .any(|(parameter, _, rest)| *parameter == name && *rest)
    {
        return None;
    }
    Some(parameter_marker(name))
}

fn meta_header<'tree>(
    file: &PythonBindings<'_, 'tree>,
    mapping: Node<'tree>,
    key: Node<'tree>,
) -> Option<Node<'tree>> {
    let mut mapping = unparenthesized(mapping);
    while let Some((initializer, _)) = file.bindings.value(mapping) {
        mapping = initializer;
    }
    let key = plain_string(key, file.source)?;
    if !(key.starts_with("HTTP_")
        || matches!(key, "QUERY_STRING" | "CONTENT_TYPE" | "CONTENT_LENGTH"))
        || text(mapping.child_by_field_name("attribute")?, file.source) != "META"
    {
        return None;
    }
    mapping.child_by_field_name("object")
}

pub(in crate::analyzers) fn parameter_marker(name: &str) -> String {
    format!("#python:django-request:{name}")
}

pub(in crate::analyzers) fn imported_view(
    root: &Path,
    urlconf: &Path,
    target: &str,
) -> Option<(String, String)> {
    let relative = target.bytes().take_while(|byte| *byte == b'.').count();
    let target = &target[relative..];
    let (module, function) = target.rsplit_once('.').unwrap_or(("", target));
    if !identifier(function) || (!module.is_empty() && !module.split('.').all(identifier)) {
        return None;
    }
    let bases = if relative > 0 {
        let mut package = urlconf.parent()?;
        for _ in 1..relative {
            package = package.parent()?;
        }
        vec![root.join(package)]
    } else {
        if module.is_empty() {
            return None;
        }
        vec![root.to_owned(), root.join("src")]
    };
    let mut paths = BTreeSet::new();
    for base in bases {
        let stem = if module.is_empty() {
            base
        } else {
            module.split('.').fold(base, |path, name| path.join(name))
        };
        for candidate in [stem.with_extension("py"), stem.join("__init__.py")] {
            if module.is_empty()
                && candidate
                    .file_name()
                    .is_none_or(|name| name != "__init__.py")
            {
                continue;
            }
            let Ok(resolved) = candidate.canonicalize() else {
                continue;
            };
            if resolved.is_file()
                && candidate
                    .symlink_metadata()
                    .is_ok_and(|meta| meta.is_file())
            {
                if let Ok(path) = resolved.strip_prefix(root) {
                    paths.insert(path.to_string_lossy().replace('\\', "/"));
                }
            }
        }
    }
    if paths.len() != 1 {
        return None;
    }
    Some((paths.into_iter().next()?, function.into()))
}

fn identifier(name: &str) -> bool {
    name.bytes()
        .next()
        .is_some_and(|byte| byte == b'_' || byte.is_ascii_alphabetic())
        && name
            .bytes()
            .all(|byte| byte == b'_' || byte.is_ascii_alphanumeric())
}
