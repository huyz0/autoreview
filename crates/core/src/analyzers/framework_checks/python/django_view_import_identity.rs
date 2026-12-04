use std::collections::BTreeSet;
use std::path::Path;

use autoreview_langsupport::{Language, parser_for};

use crate::analyzers::artifact_policy::read_snapshot_file;

use super::bindings::{Bindings, Scope, scopes};
use super::django::imported_view;
use super::{children, descendants, files, text};

pub(super) enum Identity {
    Local(String, String),
    Unresolved,
}

/// The initial file and symbol must come from the existing rooted import resolver.
pub(super) fn resolve(root: &Path, initial: (String, String)) -> Identity {
    match canonical_function(root, initial) {
        Some((path, symbol)) => Identity::Local(path, symbol),
        None => Identity::Unresolved,
    }
}

fn canonical_function(root: &Path, mut current: (String, String)) -> Option<(String, String)> {
    let mut parser = parser_for(Language::Python)?;
    let mut visited = BTreeSet::new();
    for _ in 0..6 {
        if !visited.insert(current.clone()) {
            return None;
        }
        let (path, symbol) = &current;
        let file = Path::new(path);
        let source = read_snapshot_file(root, file)?;
        let tree = parser.parse(&source, None)?;
        let module = tree.root_node();
        if module.has_error() {
            return None;
        }
        let bindings = Bindings::new(module, &source);
        if opaque_namespace(module, &bindings) {
            return None;
        }
        if children(module).any(|declaration| {
            let function = if declaration.kind() == "decorated_definition" {
                let Some(function) = declaration.child_by_field_name("definition") else {
                    return false;
                };
                function
            } else {
                declaration
            };
            function.kind() == "function_definition"
                && function.child_by_field_name("name").is_some_and(|name| {
                    text(name, &source) == symbol.as_str()
                        && bindings.lexical_function(name) == Ok(Some(function))
                })
        }) {
            return Some(current);
        }
        let target = bindings.exported_import(module, symbol)?;
        current = imported_view(root, file, &target)?;
    }
    None
}

fn opaque_namespace<'tree>(
    module: tree_sitter::Node<'tree>,
    bindings: &Bindings<'_, 'tree>,
) -> bool {
    descendants(module).any(|node| {
        node.kind() == "call"
            && scopes(node)
                .next()
                .is_some_and(|(_, scope)| scope == Scope::Module)
            && (files::call_may_access_locals(node, bindings)
                || node
                    .child_by_field_name("function")
                    .and_then(|callee| bindings.resolve_aliases(callee))
                    .is_some_and(|target| {
                        matches!(target.name.as_str(), "globals" | "builtins.globals")
                    }))
    })
}
