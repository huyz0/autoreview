use std::{collections::BTreeSet, path::Path};

use tree_sitter::Node;

use super::{descendants, parts, text};

pub(super) struct Bindings<'source> {
    pub(super) opens_module: bool,
    pub(super) modules: BTreeSet<&'source str>,
    pub(super) values: BTreeSet<&'source str>,
    pub(super) operators: BTreeSet<&'source str>,
}

impl<'source> Bindings<'source> {
    pub(super) fn new(source: &'source str, tree: Node<'_>) -> Self {
        let mut result = Self {
            opens_module: false,
            modules: BTreeSet::new(),
            values: BTreeSet::new(),
            operators: BTreeSet::new(),
        };
        for node in descendants(tree) {
            match node.kind() {
                "open_module" | "include_module" | "local_open_expression" => {
                    result.opens_module = true
                }
                "parenthesized_operator" => {
                    result
                        .operators
                        .extend(parts(node).map(|part| text(part, source)));
                }
                "module_name"
                    if node
                        .parent()
                        .is_some_and(|parent| parent.kind() != "module_path") =>
                {
                    result.modules.insert(text(node, source));
                }
                "value_name" | "value_pattern"
                    if node
                        .parent()
                        .is_some_and(|parent| parent.kind() != "value_path") =>
                {
                    result.values.insert(text(node, source));
                }
                "field_name"
                    if node
                        .parent()
                        .and_then(|path| path.parent())
                        .is_some_and(|parent| {
                            parent.kind() == "field_pattern"
                                && parent.child_by_field_name("pattern").is_none()
                        }) =>
                {
                    result.values.insert(text(node, source));
                }
                _ => {}
            }
        }
        result
    }
}

pub(super) fn sibling_module(directory: &Path, names: [&str; 2]) -> bool {
    names.into_iter().any(|name| {
        ["ml", "mli"]
            .into_iter()
            .any(|extension| directory.join(format!("{name}.{extension}")).is_file())
    })
}
