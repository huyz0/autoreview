use std::collections::BTreeSet;
use std::path::Path;

use anyhow::{Context, Result};
use autoreview_langsupport::parser_for;
use tree_sitter::Node;

use super::super::resolve::{local_source, source_language};
use super::FILE_BUDGET;

pub(super) fn application_sources(root: &Path, app: &Path) -> Result<BTreeSet<String>> {
    let mut pending = vec![root.join(app)];
    let mut files = BTreeSet::new();
    while let Some(directory) = pending.pop() {
        for entry in std::fs::read_dir(directory)? {
            let entry = entry?;
            let kind = entry.file_type()?;
            let path = entry.path();
            if kind.is_dir() && source_directory(&path) {
                pending.push(path);
            } else if kind.is_file() {
                let Some(path) = local_source(root, &path) else {
                    continue;
                };
                files.insert(path);
                anyhow::ensure!(
                    files.len() <= FILE_BUDGET,
                    "React application source budget exceeded ({FILE_BUDGET} files)"
                );
            }
        }
    }
    Ok(files)
}

fn source_directory(path: &Path) -> bool {
    !matches!(
        path.file_name().and_then(|name| name.to_str()),
        Some(".git" | ".next" | "node_modules" | "vendor")
    ) && !path.join("package.json").exists()
}

pub(super) fn parse(path: &str, source: &str) -> Result<tree_sitter::Tree> {
    source_language(Path::new(path))
        .and_then(parser_for)
        .and_then(|mut parser| parser.parse(source, None))
        .with_context(|| format!("could not parse {path}"))
}

pub(super) fn directive(root: Node<'_>, source: &str, name: &str) -> Option<u32> {
    let mut cursor = root.walk();
    for statement in root.named_children(&mut cursor) {
        if matches!(statement.kind(), "comment" | "hash_bang_line") {
            continue;
        }
        let value = statement.named_child(0)?;
        if statement.kind() != "expression_statement" || value.kind() != "string" {
            break;
        }
        let literal = value.utf8_text(source.as_bytes()).ok()?;
        // Exact source literals also match the directive convention used by Next.js.
        if literal.get(1..literal.len().saturating_sub(1)) == Some(name) {
            return Some(statement.start_position().row as u32 + 1);
        }
    }
    None
}
