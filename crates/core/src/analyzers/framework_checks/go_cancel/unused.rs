use autoreview_schema::{AgentFinding, AnalysisCoverageIssue};
use tree_sitter::Node;

use super::super::unused_declarations::{References, GO};
use super::super::{children, text};
use super::package::{package_alias, File};

pub(super) fn findings(
    files: &[&File],
    paths: &[String],
    incomplete: bool,
    coverage: &mut Vec<AnalysisCoverageIssue>,
) -> Vec<AgentFinding> {
    let changed: Vec<_> = files
        .iter()
        .copied()
        .filter(|file| paths.contains(&file.path))
        .collect();
    if changed.is_empty() {
        return Vec::new();
    }
    let opaque = incomplete
        || files.iter().any(|file| {
            file.source.contains("//go:linkname")
                || file.source.contains("//go:generate")
                || package_alias(file, "C", "C").is_some()
        });
    if opaque {
        for file in changed {
            coverage.push(AnalysisCoverageIssue {
                analyzer: "autoreview-frameworks".into(),
                scope: "rule".into(),
                rule: Some(GO.id.into()),
                reason: "package_references_incomplete".into(),
                path: Some(file.path.clone()),
                line: None,
                detail: format!("{} has unreadable package sources, generated callers, or opaque native bindings", file.path),
            });
        }
        return Vec::new();
    }
    let mut references = References::default();
    for file in files {
        references.add(&file.path, &file.source, file.root());
    }
    changed
        .into_iter()
        .flat_map(|file| {
            declarations(file)
                .filter_map(|node| references.finding(&GO, &file.path, &file.source, node))
                .collect::<Vec<_>>()
        })
        .collect()
}

fn declarations(file: &File) -> impl Iterator<Item = Node<'_>> {
    children(file.root())
        .flat_map(|node| match node.kind() {
            "function_declaration" if node.child_by_field_name("body").is_some() => vec![node],
            "type_declaration" => children(node)
                .filter(|node| matches!(node.kind(), "type_spec" | "type_alias"))
                .collect(),
            _ => Vec::new(),
        })
        .filter(|node| {
            node.child_by_field_name("name").is_some_and(|name| {
                let name = text(name, &file.source);
                !matches!(name, "init" | "main" | "_")
                    && !name.chars().next().is_some_and(char::is_uppercase)
            })
        })
}
