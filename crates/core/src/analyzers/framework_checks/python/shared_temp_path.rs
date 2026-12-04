use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::arguments::{call_arguments, plain_string};
use super::bindings::Target;
use super::calls::local_module;
use super::{PythonBindings, Rule, location, text, unparenthesized};

pub(super) const RULE: Rule = Rule {
    id: "python-predictable-shared-temp-file",
    category: "security",
    subcategories: &["filesystem.permissions"],
    title: "Python may create a predictable file directly in a shared temporary directory",
    message: "Use tempfile to create a unique file atomically, or create it inside an application-owned directory.",
    reference: "https://docs.python.org/3/library/tempfile.html#tempfile.mkstemp",
};

pub(super) fn inspect<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
) -> Option<AgentFinding> {
    if call.has_error() {
        return None;
    }
    let callee = unparenthesized(call.child_by_field_name("function")?);
    let mut evidence = Vec::new();
    let pathname = if let Some(target) = stock_target(file, callee) {
        if !matches!(
            target.name.as_str(),
            "open" | "builtins.open" | "io.open" | "_io.open"
        ) {
            return None;
        }
        let [path, mode, _, _, _, _, closefd, opener] = arguments(
            file,
            call,
            [
                "file",
                "mode",
                "buffering",
                "encoding",
                "errors",
                "newline",
                "closefd",
                "opener",
            ],
        )?;
        if opener.is_some_and(|value| unparenthesized(value).kind() != "none")
            || closefd.is_some_and(|value| unparenthesized(value).kind() != "true")
        {
            return None;
        }
        creating_mode(file, mode?, &mut evidence)?;
        evidence.extend(target.import);
        path_value(file, path?, true, &mut evidence, 8)?
    } else {
        if callee.kind() != "attribute" {
            return None;
        }
        let receiver = callee.child_by_field_name("object")?;
        match text(callee.child_by_field_name("attribute")?, file.source) {
            "open" => {
                let [mode, _, _, _, _] = arguments(
                    file,
                    call,
                    ["mode", "buffering", "encoding", "errors", "newline"],
                )?;
                creating_mode(file, mode?, &mut evidence)?;
            }
            "write_bytes" => {
                let [data] = arguments(file, call, ["data"])?;
                data?;
            }
            "write_text" => {
                let [data, _, _, _] =
                    arguments(file, call, ["data", "encoding", "errors", "newline"])?;
                data?;
            }
            _ => return None,
        }
        path_value(file, receiver, false, &mut evidence, 8)?
    };
    // A nested absolute directory can already be application-owned.
    if !pathname.strip_prefix("/tmp/").is_some_and(file_component) {
        return None;
    }

    evidence.sort_unstable_by_key(|node| node.start_byte());
    evidence.dedup_by_key(|node| node.start_position().row);
    let related = evidence
        .into_iter()
        .filter(|node| node.start_position().row != callee.start_position().row)
        .map(|node| location(file.path, node, file.source))
        .collect();
    Some(RULE.finding(location(file.path, callee, file.source), related))
}

fn arguments<'tree, const N: usize>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
    names: [&str; N],
) -> Option<[Option<Node<'tree>>; N]> {
    let (positionals, keywords) = call_arguments(file.source, call)?;
    if positionals.len() > N {
        return None;
    }
    let mut args = [None; N];
    for (slot, value) in args.iter_mut().zip(positionals) {
        *slot = Some(value);
    }
    for (key, value) in keywords {
        let index = names.iter().position(|name| *name == key)?;
        if args[index].replace(value).is_some() {
            return None;
        }
    }
    Some(args)
}

fn stock_target<'tree>(
    file: &PythonBindings<'_, 'tree>,
    callee: Node<'tree>,
) -> Option<Target<'tree>> {
    let target = file.bindings.resolve(callee)?;
    (!local_module(file.project, file.path, &target.name)
        && !file.bindings.writes_through_object_alias(callee, |_| true))
    .then_some(target)
}

fn creating_mode<'tree>(
    file: &PythonBindings<'_, 'tree>,
    mode: Node<'tree>,
    evidence: &mut Vec<Node<'tree>>,
) -> Option<()> {
    let value = string_value(file, mode, evidence)?;
    (value
        .bytes()
        .all(|part| matches!(part, b'w' | b'a' | b'b' | b't' | b'+'))
        && value.matches(['w', 'a']).count() == 1
        && value.matches(['b', 't']).count() <= 1
        && value.matches('+').count() <= 1)
        .then_some(())
}

fn string_value<'file, 'tree>(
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

fn path_value<'tree>(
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

fn file_component(value: &str) -> bool {
    !matches!(value, "" | "." | "..")
        && !value.contains('/')
        && !value.chars().any(char::is_control)
}
