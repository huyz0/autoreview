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
    marker: Option<(u32, u32)>,
    edges: Vec<Edge>,
}

#[derive(Default)]
pub(super) struct Reachable {
    pub(super) markers: BTreeMap<String, (u32, u32)>,
    pub(super) paths: HashMap<String, (String, (u32, u32))>,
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

    pub(super) fn reachable(&mut self, entry: &str) -> Result<Reachable> {
        let mut result = Reachable::default();
        let mut seen = BTreeSet::from([entry.to_owned()]);
        let mut pending = VecDeque::from([entry.to_owned()]);
        while let Some(path) = pending.pop_front() {
            self.walks += 1;
            anyhow::ensure!(
                self.walks <= WALK_BUDGET,
                "React application traversal budget exceeded ({WALK_BUDGET} visits)"
            );
            if !self.modules.contains_key(&path) {
                anyhow::ensure!(
                    self.modules.len() < FILE_BUDGET,
                    "React import graph budget exceeded ({FILE_BUDGET} files)"
                );
                let module = self.load(&path)?;
                self.modules.insert(path.clone(), module);
            }
            let module = &self.modules[&path];
            if let Some(marker) = module.marker {
                result.markers.insert(path.clone(), marker);
            }
            for edge in &module.edges {
                if seen.insert(edge.target.clone()) {
                    result.paths.insert(
                        edge.target.clone(),
                        (path.clone(), (*edge.lines.start(), *edge.lines.end())),
                    );
                    pending.push_back(edge.target.clone());
                }
            }
        }
        Ok(result)
    }

    fn load(&mut self, path: &str) -> Result<Module> {
        let source = std::fs::read_to_string(self.root.join(path))?;
        let tree = parse(path, &source)?;
        let root = tree.root_node();
        let mut module = Module::default();
        if directive(root, &source, "use server").is_some() {
            return Ok(module);
        }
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

fn has_import_clause(node: Node<'_>) -> bool {
    let mut cursor = node.walk();
    let found = node
        .named_children(&mut cursor)
        .any(|child| child.kind() == "import_clause");
    found
}
