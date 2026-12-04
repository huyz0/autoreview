use std::path::Path;

use autoreview_schema::AgentFinding;
use tree_sitter::{Node, Parser};

use super::text;
use crate::analyzers::artifact_policy::read_snapshot_file;

#[derive(Clone, Copy)]
pub(super) enum Syntax {
    Strict,
    WithComments,
}

pub(super) fn inspect_files(
    root: &Path,
    paths: &[String],
    accepts: fn(&str) -> bool,
    syntax: Syntax,
    mut inspect: impl FnMut(&str, &str, Node<'_>, &mut Vec<AgentFinding>),
) -> Vec<AgentFinding> {
    let mut files = paths.iter().filter(|name| accepts(name)).peekable();
    if files.peek().is_none() {
        return Vec::new();
    }
    let Ok(root) = root.canonicalize() else {
        return Vec::new();
    };
    let mut parser = Parser::new();
    if parser
        .set_language(&tree_sitter_json::LANGUAGE.into())
        .is_err()
    {
        return Vec::new();
    }
    let mut findings = Vec::new();
    for path in files {
        let Some(source) = read_snapshot_file(&root, Path::new(path)) else {
            continue;
        };
        if matches!(syntax, Syntax::Strict)
            && serde_json::from_str::<serde::de::IgnoredAny>(&source).is_err()
        {
            continue;
        }
        let Some(tree) = parser.parse(&source, None) else {
            continue;
        };
        let document = tree.root_node();
        if document.has_error() {
            continue;
        }
        let mut cursor = document.walk();
        let mut values = document
            .named_children(&mut cursor)
            .filter(|child| child.kind() != "comment");
        if let (Some(object), None) = (values.next(), values.next()) {
            if object.kind() == "object" {
                inspect(path, &source, object, &mut findings);
            }
        }
    }
    findings
}

pub(super) fn members(object: Node<'_>) -> impl Iterator<Item = (Node<'_>, Node<'_>)> {
    (0..object.named_child_count())
        .filter(move |_| object.kind() == "object")
        .filter_map(move |index| {
            let pair = object.named_child(index as u32)?;
            Some((
                pair.child_by_field_name("key")?,
                pair.child_by_field_name("value")?,
            ))
        })
}

/// Read the effective property in this object. JSON consumers apply the last
/// value when a key appears more than once.
pub(super) fn member<'tree>(
    object: Node<'tree>,
    source: &str,
    name: &str,
) -> Option<(Node<'tree>, Node<'tree>)> {
    members(object)
        .filter(|(key, _)| string(*key, source).as_deref() == Some(name))
        .last()
}

pub(super) fn string(node: Node<'_>, source: &str) -> Option<String> {
    (node.kind() == "string")
        .then(|| serde_json::from_str(text(node, source)).ok())
        .flatten()
}
