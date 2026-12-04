use autoreview_schema::Location;
use tree_sitter::Node;

use super::arguments::{call_arguments, integer_literal, plain_string};
use super::bindings::Target;
use super::calls::local_module;
use super::{PythonBindings, location, text, unparenthesized};

pub(super) struct ChmodFacts {
    pub(super) site: Location,
    pub(super) destination: String,
    pub(super) mode: u32,
    pub(super) related: Vec<Location>,
}

pub(super) fn chmod<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
) -> Option<ChmodFacts> {
    if call.has_error() {
        return None;
    }
    let callee = unparenthesized(call.child_by_field_name("function")?);
    let method = callee.child_by_field_name("attribute").unwrap_or(callee);
    let name = text(method, file.source);
    if name != "chmod" && callee.kind() != "identifier" {
        return None;
    }

    let mut evidence = Vec::new();
    let (path, mode, allow_string) = if let Some(target) = stock_target(file, callee) {
        if target.name != "os.chmod" {
            return None;
        }
        let [path, mode] = required_arguments(file, call, ["path", "mode"])?;
        evidence.extend(target.import);
        (path, mode, true)
    } else {
        if name != "chmod" || callee.kind() != "attribute" {
            return None;
        }
        let [mode] = required_arguments(file, call, ["mode"])?;
        (callee.child_by_field_name("object")?, mode, false)
    };

    let path = path_literal(file, path, allow_string, &mut evidence)?;
    let destination = absolute_path(path)?;
    let value = stable_local_value(file, mode, &mut evidence)?;
    let mode = integer_literal(value, file.source)?;
    if non_posix_branch(file, call) {
        return None;
    }

    evidence.sort_unstable_by_key(|node| node.start_byte());
    evidence.dedup_by_key(|node| node.start_position().row);
    let related = evidence
        .into_iter()
        .filter(|node| node.start_position().row != method.start_position().row)
        .map(|node| location(file.path, node, file.source))
        .collect();
    Some(ChmodFacts {
        site: location(file.path, method, file.source),
        destination,
        mode,
        related,
    })
}

// Only accept the documented mandatory parameters. Descriptor keywords and
// explicit symlink modes have additional filesystem semantics.
fn required_arguments<'tree, const N: usize>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
    names: [&str; N],
) -> Option<[Node<'tree>; N]> {
    let (positionals, mut keywords) = call_arguments(file.source, call)?;
    if positionals.len() + keywords.len() != N {
        return None;
    }
    let mut args = Vec::with_capacity(N);
    for (index, name) in names.into_iter().enumerate() {
        args.push(match positionals.get(index) {
            Some(positional) => *positional,
            None => keywords.remove(name)?,
        });
    }
    keywords.is_empty().then_some(())?;
    args.try_into().ok()
}

fn stock_target<'tree>(
    file: &PythonBindings<'_, 'tree>,
    callee: Node<'tree>,
) -> Option<Target<'tree>> {
    let target = file.bindings.imported_target(callee)?;
    (!local_module(file.project, file.path, &target.name)
        && !file.bindings.writes_through_object_alias(callee, |_| true))
    .then_some(target)
}

fn stable_local_value<'tree>(
    file: &PythonBindings<'_, 'tree>,
    mut value: Node<'tree>,
    evidence: &mut Vec<Node<'tree>>,
) -> Option<Node<'tree>> {
    for _ in 0..8 {
        value = unparenthesized(value);
        evidence.push(value);
        if value.kind() != "identifier" {
            return Some(value);
        }
        if file.bindings.writes_through_object_alias(value, |_| true) {
            return None;
        }
        let (initializer, declaration) = file.bindings.value_with_module_scope(value)?;
        evidence.push(declaration);
        value = initializer;
    }
    None
}

fn path_literal<'file, 'tree>(
    file: &PythonBindings<'file, 'tree>,
    path: Node<'tree>,
    allow_string: bool,
    evidence: &mut Vec<Node<'tree>>,
) -> Option<&'file str> {
    let value = stable_local_value(file, path, evidence)?;
    if allow_string && value.kind() == "string" {
        return plain_string(value, file.source);
    }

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
    plain_string(stable_local_value(file, *part, evidence)?, file.source)
}

fn absolute_path(path: &str) -> Option<String> {
    let components = path.strip_prefix('/')?;
    if components.starts_with('/')
        || components.ends_with('/')
        || components.ends_with("/.")
        || components == "."
        || path.chars().any(char::is_control)
    {
        return None;
    }

    let mut normalized = String::new();
    for part in components
        .split('/')
        .filter(|part| !matches!(*part, "" | "."))
    {
        // Resolving parent traversal could change the target through a symlink.
        if part == ".." {
            return None;
        }
        normalized.push('/');
        normalized.push_str(part);
    }
    if normalized.is_empty() {
        normalized.push('/');
    }
    Some(normalized)
}

fn non_posix_branch<'tree>(file: &PythonBindings<'_, 'tree>, call: Node<'tree>) -> bool {
    std::iter::successors(Some(call), |node| node.parent()).any(|branch| {
        let Some(guard) = branch.parent() else {
            return false;
        };
        if !matches!(guard.kind(), "if_statement" | "elif_clause") {
            return false;
        }
        let Some((left, operator, right)) = guard
            .child_by_field_name("condition")
            .map(unparenthesized)
            .and_then(super::conditions::binary)
        else {
            return false;
        };
        let is_os_name = |node| {
            stock_target(file, unparenthesized(node)).is_some_and(|target| target.name == "os.name")
        };
        let platform = if is_os_name(left) {
            plain_string(right, file.source)
        } else if is_os_name(right) {
            plain_string(left, file.source)
        } else {
            None
        };
        match (platform, operator) {
            (Some("nt"), "==") | (Some("posix"), "!=") => {
                guard.child_by_field_name("consequence") == Some(branch)
            }
            (Some("nt"), "!=") | (Some("posix"), "==") if branch.kind() == "else_clause" => {
                guard.child_by_field_name("alternative") == Some(branch)
            }
            _ => false,
        }
    })
}
