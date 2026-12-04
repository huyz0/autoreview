use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::path::Path;

use anyhow::Result;
use tree_sitter::Node;

use super::super::{config::Project, syntax::runtime_imports, Edge};
use super::source::{directive, parse};
use super::FILE_BUDGET;

const WALK_BUDGET: usize = 32_768;

#[derive(Default)]
struct Module {
    client: Option<u32>,
    server_boundary: bool,
    marker: Option<(u32, u32)>,
    edges: Vec<Edge>,
}

pub(super) type Paths = HashMap<String, (String, (u32, u32))>;

#[derive(Default)]
pub(super) struct ClientEntries {
    pub(super) directives: BTreeMap<String, u32>,
    pub(super) paths: Paths,
}

#[derive(Default)]
pub(super) struct Reachable {
    pub(super) markers: BTreeMap<String, (u32, u32)>,
    pub(super) paths: Paths,
}

pub(super) struct Graph<'a> {
    root: &'a Path,
    project: Project<'a>,
    modules: HashMap<String, Module>,
    walks: usize,
}

impl<'a> Graph<'a> {
    pub(super) fn new(root: &'a Path) -> Self {
        Self {
            root,
            project: Project::for_next(root),
            modules: HashMap::new(),
            walks: 0,
        }
    }

    pub(super) fn client_entries(&mut self, sources: BTreeSet<String>) -> Result<ClientEntries> {
        let mut result = ClientEntries::default();
        let mut pending = VecDeque::from_iter(sources.iter().cloned());
        let mut seen = sources;
        while let Some(path) = pending.pop_front() {
            let module = self.visit(&path)?;
            if let Some(line) = module.client {
                result.directives.insert(path.clone(), line);
            }
            follow_edges(
                &path,
                &module.edges,
                &mut seen,
                &mut pending,
                &mut result.paths,
            );
        }
        Ok(result)
    }

    pub(super) fn reachable(&mut self, entry: &str) -> Result<Reachable> {
        let mut result = Reachable::default();
        let mut seen = BTreeSet::from([entry.to_owned()]);
        let mut pending = VecDeque::from([entry.to_owned()]);
        while let Some(path) = pending.pop_front() {
            let module = self.visit(&path)?;
            if module.server_boundary {
                continue;
            }
            if let Some(marker) = module.marker {
                result.markers.insert(path.clone(), marker);
            }
            follow_edges(
                &path,
                &module.edges,
                &mut seen,
                &mut pending,
                &mut result.paths,
            );
        }
        Ok(result)
    }

    fn visit(&mut self, path: &str) -> Result<&Module> {
        self.walks += 1;
        anyhow::ensure!(
            self.walks <= WALK_BUDGET,
            "React application traversal budget exceeded ({WALK_BUDGET} visits)"
        );
        if !self.modules.contains_key(path) {
            anyhow::ensure!(
                self.modules.len() < FILE_BUDGET,
                "React import graph budget exceeded ({FILE_BUDGET} files)"
            );
            let module = self.load(path)?;
            self.modules.insert(path.to_owned(), module);
        }
        Ok(&self.modules[path])
    }

    fn load(&mut self, path: &str) -> Result<Module> {
        let source = std::fs::read_to_string(self.root.join(path))?;
        let tree = parse(path, &source)?;
        let root = tree.root_node();
        let mut module = Module {
            client: directive(root, &source, "use client"),
            server_boundary: directive(root, &source, "use server").is_some(),
            ..Module::default()
        };
        let mut cursor = root.walk();
        module.marker = root.named_children(&mut cursor).find_map(|node| {
            let value = node.child_by_field_name("source")?;
            let literal = value.utf8_text(source.as_bytes()).ok()?;
            (node.kind() == "import_statement"
                && !node.has_error()
                && !has_import_clause(node)
                && matches!(literal, "'server-only'" | "\"server-only\""))
            .then(|| {
                (
                    node.start_position().row as u32 + 1,
                    value.end_position().row as u32 + 1,
                )
            })
        });
        let common_js = path.ends_with(".cjs") || path.ends_with(".cts");
        module.edges = runtime_imports(root, &source, common_js)
            .into_iter()
            .filter_map(|item| {
                let target = self.project.resolve(Path::new(path), &item.specifier)?;
                Some(Edge {
                    target,
                    lines: item.lines,
                    specifier: item.specifier,
                })
            })
            .collect();
        Ok(module)
    }
}

fn follow_edges(
    path: &str,
    edges: &[Edge],
    seen: &mut BTreeSet<String>,
    pending: &mut VecDeque<String>,
    paths: &mut Paths,
) {
    for edge in edges {
        if seen.insert(edge.target.clone()) {
            paths.insert(
                edge.target.clone(),
                (path.to_owned(), (*edge.lines.start(), *edge.lines.end())),
            );
            pending.push_back(edge.target.clone());
        }
    }
}

fn has_import_clause(node: Node<'_>) -> bool {
    let mut cursor = node.walk();
    let found = node
        .named_children(&mut cursor)
        .any(|child| child.kind() == "import_clause");
    found
}
