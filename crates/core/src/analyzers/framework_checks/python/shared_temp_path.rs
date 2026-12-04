use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::arguments::call_arguments;
use super::path_literals::{file_component, path_value, stock_target, string_value};
use super::{location, text, unparenthesized, PythonBindings, Rule};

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
