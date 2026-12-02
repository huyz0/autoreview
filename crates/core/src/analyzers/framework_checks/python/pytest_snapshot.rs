use tree_sitter::Node;

use super::arguments::{argument_at, plain_string, static_value, Argument};
use super::bindings::{scopes, Scope};
use super::calls::local_module;
use super::{
    children, location, single_statement_expression, text, unparenthesized, AgentFinding,
    PythonBindings, Rule,
};

pub(super) const PATCHED_PATH: Rule = Rule {
    id: "pytest-snapshot-filesystem-patched",
    category: "correctness",
    subcategories: &["correctness.test-assertions"],
    title: "pytest-snapshot assertion runs with a shared Path method patched",
    message: "The same pathlib.Path method is used by pytest-snapshot. Keep the patch limited to the code under test or restore it before comparing the snapshot.",
    reference: "https://github.com/joseph-roitman/pytest-snapshot/blob/master/pytest_snapshot/plugin.py",
};

pub(super) fn inspect<'tree>(
    file: &PythonBindings<'_, 'tree>,
    assertion: Node<'tree>,
) -> Option<AgentFinding> {
    let callee = unparenthesized(assertion.child_by_field_name("function")?);
    let (snapshot, "assert_match") = method(callee, file.source)? else {
        return None;
    };
    let (constructor, _) = file.bindings.call_origin(snapshot)?;
    if api(file, constructor)?.as_str() != "pytest_snapshot.plugin.Snapshot"
        || file.bindings.has_alias_member_write(snapshot)
    {
        return None;
    }
    let (function_body, Scope::Function(_)) = scopes(assertion).next()? else {
        return None;
    };
    let patch = std::iter::successors(assertion.parent(), Node::parent)
        .take_while(|node| *node != function_body)
        .filter(|node| node.kind() == "block")
        .find_map(|body| patch_in_context(file, body, assertion))?;
    Some(PATCHED_PATH.finding(
        location(file.path, assertion, file.source),
        vec![
            location(file.path, patch, file.source),
            location(file.path, constructor, file.source),
        ],
    ))
}

fn method<'source, 'tree>(
    attribute: Node<'tree>,
    source: &'source str,
) -> Option<(Node<'tree>, &'source str)> {
    if attribute.kind() != "attribute" {
        return None;
    }
    Some((
        attribute.child_by_field_name("object")?,
        text(attribute.child_by_field_name("attribute")?, source),
    ))
}

fn patch_in_context<'tree>(
    file: &PythonBindings<'_, 'tree>,
    body: Node<'tree>,
    assertion: Node<'tree>,
) -> Option<Node<'tree>> {
    let with = body.parent()?;
    if with.kind() != "with_statement" || with.child_by_field_name("body") != Some(body) {
        return None;
    }
    let clause = children(with).find(|node| node.kind() == "with_clause")?;
    let item = single_statement_expression(clause)?.child_by_field_name("value")?;
    let context = if item.kind() == "as_pattern" {
        children(item).find(|node| !node.is_extra() && node.kind() != "as_pattern_target")?
    } else {
        item
    };
    let context = unparenthesized(context);
    match api(file, context)?.as_str() {
        "unittest.mock.patch.object" => patches_path(file, context, "attribute").then_some(context),
        "pytest.MonkeyPatch.context" if item.kind() == "as_pattern" => {
            adjacent_monkeypatch(file, assertion, body, context)
        }
        _ => None,
    }
}

fn adjacent_monkeypatch<'tree>(
    file: &PythonBindings<'_, 'tree>,
    assertion: Node<'tree>,
    body: Node<'tree>,
    context: Node<'tree>,
) -> Option<Node<'tree>> {
    let statement = assertion.parent()?;
    if statement.kind() != "expression_statement"
        || statement.parent() != Some(body)
        || single_statement_expression(statement) != Some(assertion)
    {
        return None;
    }
    let previous = std::iter::successors(statement.prev_named_sibling(), Node::prev_named_sibling)
        .find(|node| !node.is_extra())?;
    if previous.kind() != "expression_statement" {
        return None;
    }
    let patch = single_statement_expression(previous)?;
    let (receiver, "setattr") = method(patch.child_by_field_name("function")?, file.source)? else {
        return None;
    };
    let (origin, _) = file.bindings.value(receiver)?;
    (origin == context && patches_path(file, patch, "name")).then_some(patch)
}

fn api<'tree>(file: &PythonBindings<'_, 'tree>, call: Node<'tree>) -> Option<String> {
    if call.kind() != "call" {
        return None;
    }
    imported_api_name(file, call.child_by_field_name("function")?)
}

fn imported_api_name<'tree>(
    file: &PythonBindings<'_, 'tree>,
    expression: Node<'tree>,
) -> Option<String> {
    if file.bindings.has_alias_member_write(expression) {
        return None;
    }
    let target = file.bindings.resolve_aliases(expression)?;
    target.import?;
    (!local_module(file.project, file.path, &target.name)).then_some(target.name)
}

fn patches_path<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
    method_keyword: &str,
) -> bool {
    let Some(Argument::Value(target)) = argument_at(call, 0, "target", file.source) else {
        return false;
    };
    let Some(Argument::Value(name)) = argument_at(call, 1, method_keyword, file.source) else {
        return false;
    };
    imported_api_name(file, target).as_deref() == Some("pathlib.Path")
        && matches!(
            plain_string(static_value(&file.bindings, name).0, file.source),
            Some("open" | "read_bytes" | "exists" | "is_file")
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzers::framework_checks::run_framework_checks;

    #[test]
    fn requires_a_bound_snapshot_and_an_active_path_patch() {
        let source = r#"from pathlib import Path, PurePath
from unittest.mock import patch as mock
from pytest import MonkeyPatch
from pytest_snapshot.plugin import Snapshot as Comparison

def test_active():
    comparison = Comparison(False, False, Path("snapshots"))
    with mock.object(Path, "open", create=True):
        comparison.assert_match("value", "saved.txt") # expected
    with MonkeyPatch.context() as scoped:
        scoped.setattr(Path, "is_file", lambda self: False)
        comparison.assert_match("value", "saved.txt") # expected
    comparison.assert_match("value", "saved.txt")

def test_other_targets():
    comparison = Comparison(False, False, Path("snapshots"))
    with mock("pathlib.Path", None):
        comparison.assert_match("value", "saved.txt")
    with mock.object(Path, "read_text"):
        comparison.assert_match("value", "saved.txt")
    with mock.object(PurePath, "open", create=True):
        comparison.assert_match("value", "saved.txt")
    mock.object(Path, "open")
    comparison.assert_match("value", "saved.txt")

def test_undo():
    comparison = Comparison(False, False, Path("snapshots"))
    with MonkeyPatch.context() as scoped:
        scoped.setattr(Path, "read_bytes", lambda self: b"other")
        scoped.undo()
        comparison.assert_match("value", "saved.txt")

def test_fixture(snapshot):
    with mock.object(Path, "open"):
        snapshot.assert_match("value", "saved.txt")

def test_shadowed(Path, Comparison):
    comparison = Comparison(False, False, Path("snapshots"))
    with mock.object(Path, "open"):
        comparison.assert_match("value", "saved.txt")

def test_deferred():
    comparison = Comparison(False, False, Path("snapshots"))
    with mock.object(Path, "open"):
        def later():
            comparison.assert_match("value", "saved.txt")
    later()
"#;
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(directory.path().join("test_snapshot.py"), source).unwrap();
        let mut lines = run_framework_checks(directory.path(), &["test_snapshot.py".to_owned()])
            .into_iter()
            .filter(|finding| finding.source.rule_id.as_deref() == Some(PATCHED_PATH.id))
            .map(|finding| {
                assert_eq!(finding.related_locations.as_ref().unwrap().len(), 2);
                finding.location.range.start_line
            })
            .collect::<Vec<_>>();
        lines.sort_unstable();
        let expected: Vec<_> = source
            .lines()
            .enumerate()
            .filter(|(_, line)| line.ends_with("# expected"))
            .map(|(index, _)| index as u32 + 1)
            .collect();
        assert_eq!(lines, expected);
    }

    #[test]
    fn leaves_repository_local_lookalike_modules_quiet() {
        let source = r#"from pathlib import Path
from unittest.mock import patch
from pytest import MonkeyPatch
from pytest_snapshot.plugin import Snapshot

def test_matches():
    comparison = Snapshot(False, False, Path("snapshots"))
    with patch.object(Path, "open"):
        comparison.assert_match("value", "saved.txt")
    with MonkeyPatch.context() as scoped:
        scoped.setattr(Path, "is_file", lambda self: False)
        comparison.assert_match("value", "saved.txt")
"#;
        for (shadow, remaining) in [
            ("pytest_snapshot/__init__.py", 0),
            ("unittest/__init__.py", 1),
            ("pytest.py", 1),
            ("pathlib.py", 0),
        ] {
            let directory = tempfile::tempdir().unwrap();
            let module = directory.path().join(shadow);
            std::fs::create_dir_all(module.parent().unwrap()).unwrap();
            std::fs::write(module, "# Repository-local module").unwrap();
            std::fs::write(directory.path().join("test_snapshot.py"), source).unwrap();
            let actual = run_framework_checks(directory.path(), &["test_snapshot.py".to_owned()])
                .into_iter()
                .filter(|finding| finding.source.rule_id.as_deref() == Some(PATCHED_PATH.id))
                .count();
            assert_eq!(actual, remaining, "{shadow}");
        }
    }
}
