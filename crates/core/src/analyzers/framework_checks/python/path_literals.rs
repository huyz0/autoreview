use tree_sitter::Node;

use super::arguments::{call_arguments, plain_string};
use super::bindings::Target;
use super::calls::local_module;
use super::{unparenthesized, PythonBindings};

pub(super) fn stock_target<'tree>(
    file: &PythonBindings<'_, 'tree>,
    callee: Node<'tree>,
) -> Option<Target<'tree>> {
    let target = file.bindings.resolve(callee)?;
    (!local_module(file.project, file.path, &target.name)
        && !file.bindings.writes_through_object_alias(callee, |_| true))
    .then_some(target)
}

pub(super) fn string_value<'file, 'tree>(
    file: &PythonBindings<'file, 'tree>,
    mut value: Node<'tree>,
    evidence: &mut Vec<Node<'tree>>,
) -> Option<&'file str> {
    for _ in 0..8 {
        value = unparenthesized(value);
        evidence.push(value);
        if let Some(literal) = plain_string(value, file.source) {
            return Some(literal);
        }
        let (initializer, declaration) = file.bindings.value_with_module_scope(value)?;
        evidence.push(declaration);
        value = initializer;
    }
    None
}

pub(super) fn path_value<'tree>(
    file: &PythonBindings<'_, 'tree>,
    value: Node<'tree>,
    allow_string: bool,
    evidence: &mut Vec<Node<'tree>>,
    depth: usize,
) -> Option<String> {
    let depth = depth.checked_sub(1)?;
    let value = unparenthesized(value);
    match value.kind() {
        "string" if allow_string => {
            evidence.push(value);
            plain_string(value, file.source).map(str::to_owned)
        }
        "identifier" => {
            if file.bindings.writes_through_object_alias(value, |_| true) {
                return None;
            }
            let (initializer, declaration) = file.bindings.value_with_module_scope(value)?;
            evidence.extend([value, declaration]);
            path_value(file, initializer, allow_string, evidence, depth)
        }
        "call" => {
            let target = stock_target(file, value.child_by_field_name("function")?)?;
            if !matches!(target.name.as_str(), "pathlib.Path" | "pathlib.PosixPath") {
                return None;
            }
            let (parts, kwargs) = call_arguments(file.source, value)?;
            let [part] = parts.as_slice() else {
                return None;
            };
            if !kwargs.is_empty() {
                return None;
            }
            evidence.extend(target.import);
            path_value(file, *part, true, evidence, depth)
        }
        "binary_operator" if value.child_by_field_name("operator")?.kind() == "/" => {
            let root = path_value(
                file,
                value.child_by_field_name("left")?,
                false,
                evidence,
                depth,
            )?;
            let name = string_value(file, value.child_by_field_name("right")?, evidence)?;
            (matches!(root.as_str(), "/tmp" | "/tmp/") && file_component(name))
                .then(|| format!("/tmp/{name}"))
        }
        _ => None,
    }
}

pub(super) fn file_component(value: &str) -> bool {
    !matches!(value, "" | "." | "..")
        && !value.contains('/')
        && !value.chars().any(char::is_control)
}
