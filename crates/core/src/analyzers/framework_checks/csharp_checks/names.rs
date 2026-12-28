use std::{collections::HashSet, path::Path};

use tree_sitter::Node;

use super::{
    at_file_level, children, compact, descendants, file_items, parser_for, read_snapshot_file,
    skipped_code, text, Language,
};

pub(super) struct Names {
    namespace: &'static str,
    root_namespace: &'static str,
    types: HashSet<String>,
    values: HashSet<String>,
    namespace_types: HashSet<String>,
    global_root_type: bool,
    extension_methods: HashSet<String>,
    imported: bool,
    unknown_static_import: bool,
}

impl Names {
    pub(super) fn in_directory(
        namespace: &'static str,
        workspace: &Path,
        path: &Path,
        tree: Node<'_>,
        source: &str,
    ) -> Self {
        Self::in_directory_observing(namespace, workspace, path, tree, source, |_| {})
    }

    pub(super) fn in_directory_observing(
        namespace: &'static str,
        workspace: &Path,
        path: &Path,
        tree: Node<'_>,
        source: &str,
        observe_source: impl FnMut(&str),
    ) -> Self {
        let root_namespace = namespace
            .split_once('.')
            .map_or(namespace, |(root, _)| root);
        let mut names = Self {
            namespace,
            root_namespace,
            types: HashSet::new(),
            values: HashSet::new(),
            namespace_types: HashSet::new(),
            global_root_type: false,
            extension_methods: HashSet::new(),
            imported: false,
            unknown_static_import: false,
        };
        names.observe(tree, source, true);
        observe_siblings(workspace, path, &mut names, observe_source);
        names
    }

    fn observe(&mut self, tree: Node<'_>, source: &str, current: bool) {
        self.observe_tree(tree, source, current, current);
        if let Some(skipped) = skipped_code(tree, source) {
            let parsed = parser_for(Language::CSharp).and_then(|mut parser| parser.parse(&skipped, None));
            if let Some(parsed) = parsed {
                self.observe_tree(parsed.root_node(), &skipped, current, false);
            }
        }
    }

    /// `imports` tells whether the directives of this code are in effect in the current file.
    fn observe_tree(&mut self, tree: Node<'_>, source: &str, current: bool, imports: bool) {
        for node in descendants(tree) {
            if node.kind() == "using_directive" {
                let directive = compact(node, source);
                if directive.starts_with("globalusing") || (imports && at_file_level(node, tree))
                {
                    let using = directive.strip_prefix("global").unwrap_or(&directive);
                    let namespace = using
                        .strip_prefix("using")
                        .and_then(|item| item.strip_suffix(';'));
                    self.imported |= namespace
                        .map(|item| item.strip_prefix("global::").unwrap_or(item))
                        == Some(self.namespace);
                    self.unknown_static_import |= directive.starts_with("usingstatic")
                        || directive.starts_with("globalusingstatic");
                }
                if current || directive.starts_with("globalusing") {
                    if let Some(name) = node.child_by_field_name("name") {
                        self.types.insert(identifier(name, source).into());
                    }
                }
                continue;
            }
            let Some(name_node) = node.child_by_field_name("name") else {
                continue;
            };
            let name = identifier(name_node, source);
            match node.kind() {
                "class_declaration"
                | "struct_declaration"
                | "interface_declaration"
                | "record_declaration"
                | "delegate_declaration"
                | "enum_declaration" => {
                    self.types.insert(name.into());
                    let namespace = declared_namespace(node, tree, source);
                    if node.parent() == Some(tree)
                        && name == self.root_namespace
                        && namespace.is_empty()
                    {
                        self.global_root_type = true;
                    }
                    if namespace == self.namespace {
                        self.namespace_types.insert(name.into());
                    }
                }
                "type_parameter" if current => {
                    self.types.insert(name.into());
                }
                "method_declaration" if has_extension_receiver(node, source) => {
                    self.extension_methods.insert(name.into());
                }
                "namespace_declaration" | "file_scoped_namespace_declaration" => {
                    let namespace = compact(name_node, source);
                    let mut segments = namespace
                        .split('.')
                        .map(|part| part.trim_start_matches('@'));
                    let first = segments.next();
                    if (node.parent() != Some(tree) && first == Some(self.root_namespace))
                        || segments.any(|segment| segment == self.root_namespace)
                    {
                        self.types.insert(self.root_namespace.into());
                    }
                }
                "parameter"
                | "variable_declarator"
                | "property_declaration"
                | "catch_declaration"
                | "declaration_pattern"
                    if current =>
                {
                    self.values.insert(name.into());
                }
                _ => {}
            }
        }
    }

    pub(super) fn resolves(
        &self,
        node: Node<'_>,
        source: &str,
        allowed: &[&str],
        expression: bool,
    ) -> bool {
        self.resolves_spelling(&compact(node, source), allowed, expression)
    }

    pub(super) fn has_extension_method(&self, name: &str) -> bool {
        self.extension_methods.contains(name)
    }

    pub(super) fn binding_import<'tree>(
        &self,
        reference: Node<'tree>,
        root: Node<'tree>,
        source: &str,
    ) -> Option<Node<'tree>> {
        if reference.kind() != "identifier" {
            return None;
        }
        file_items(root).find(|node| {
            if node.kind() != "using_directive" {
                return false;
            }
            let qualified = compact(*node, source);
            let using = qualified.strip_prefix("global").unwrap_or(&qualified);
            using
                .strip_prefix("using")
                .and_then(|directive| directive.strip_suffix(';'))
                .is_some_and(|directive| {
                    directive.strip_prefix("global::").unwrap_or(directive) == self.namespace
                })
        })
    }

    pub(super) fn resolves_spelling(
        &self,
        spelling: &str,
        allowed: &[&str],
        expression: bool,
    ) -> bool {
        let fully_qualified = spelling.strip_prefix("global::");
        let qualified = fully_qualified.unwrap_or(spelling);
        if let Some(name) = qualified
            .strip_prefix(self.namespace)
            .and_then(|name| name.strip_prefix('.'))
        {
            return allowed.contains(&name)
                && !self.global_root_type
                && !self.namespace_types.contains(name)
                && (fully_qualified.is_some()
                    || (!self.types.contains(self.root_namespace)
                        && !(expression && self.values.contains(self.root_namespace))));
        }
        self.imported
            && !self.unknown_static_import
            && !self.types.contains(self.root_namespace)
            && allowed.contains(&spelling)
            && !self.types.contains(spelling)
            && !(expression && self.values.contains(spelling))
    }

    pub(super) fn new_type<'tree>(
        &self,
        node: Node<'tree>,
        source: &str,
        allowed: &[&str],
    ) -> Option<Node<'tree>> {
        if node.kind() != "object_creation_expression" {
            return None;
        }
        let ty = node.child_by_field_name("type")?;
        self.resolves(ty, source, allowed, false).then_some(ty)
    }
}

fn has_extension_receiver(method: Node<'_>, source: &str) -> bool {
    method
        .child_by_field_name("parameters")
        .and_then(|params| children(params).find(|node| node.kind() == "parameter"))
        .is_some_and(|first| {
            children(first).any(|node| node.kind() == "modifier" && text(node, source) == "this")
        })
}

pub(super) fn identifier<'source>(node: Node<'_>, source: &'source str) -> &'source str {
    text(node, source).trim_start_matches('@')
}

fn declared_namespace(node: Node<'_>, tree: Node<'_>, source: &str) -> String {
    let mut namespaces: Vec<_> = std::iter::successors(node.parent(), Node::parent)
        .filter(|parent| parent.kind() == "namespace_declaration")
        .filter_map(|parent| parent.child_by_field_name("name"))
        .collect();
    namespaces.extend(
        children(tree)
            .find(|node| node.kind() == "file_scoped_namespace_declaration")
            .and_then(|node| node.child_by_field_name("name")),
    );
    namespaces
        .into_iter()
        .rev()
        .map(|name| compact(name, source))
        .collect::<Vec<_>>()
        .join(".")
}

fn observe_siblings(
    root: &Path,
    path: &Path,
    names: &mut Names,
    mut observe_source: impl FnMut(&str),
) {
    let (Some(directory), Ok(root), Some(mut parser)) = (
        path.parent(),
        root.canonicalize(),
        parser_for(Language::CSharp),
    ) else {
        return;
    };
    let Ok(entries) = root.join(directory).read_dir() else {
        return;
    };
    for entry in entries.flatten() {
        let sibling = directory.join(entry.file_name());
        if sibling == path || sibling.extension().is_none_or(|ext| ext != "cs") {
            continue;
        }
        let Some(source) = read_snapshot_file(&root, &sibling) else {
            continue;
        };
        observe_source(&source);
        if let Some(syntax) = parser.parse(&source, None) {
            names.observe(syntax.root_node(), &source, false);
        }
    }
}
