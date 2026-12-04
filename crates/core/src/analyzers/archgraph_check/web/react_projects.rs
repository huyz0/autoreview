use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result};
use autoreview_langsupport::parser_for;
use autoreview_schema::{AgentFinding, Location, LocationRange, Side};
use serde_json::Value;
use tree_sitter::Node;

use super::config::Project;
use super::resolve::{local_source, source_language};
use super::syntax::runtime_imports;
use super::Edge;
use crate::analyzers::artifact_policy::{read_snapshot_file, Rule};

pub const RULE_ID: &str = "react-next-client-imports-server-only";
pub const TOOL: &str = "autoreview-react-projects";
const FILE_BUDGET: usize = 4096;
const WALK_BUDGET: usize = 32_768;

pub(in crate::analyzers) const RULE: Rule = Rule {
    id: RULE_ID,
    category: "correctness",
    subcategory: "frontend.client-server-boundaries",
    tool: TOOL,
    title: "Next.js client module imports server-only code",
    reference: "https://nextjs.org/docs/app/getting-started/server-and-client-components",
    enabled_by: "artifactChecks.reactNextApplications",
};

pub fn relevant_change(path: &str) -> bool {
    let path = Path::new(path);
    source_language(path).is_some()
        || matches!(
            path.file_name().and_then(|name| name.to_str()),
            Some("package.json" | "tsconfig.json" | "pnpm-workspace.yaml")
        )
}

pub fn compare(
    base: &Path,
    head: &Path,
    applications: &[String],
    changed_paths: &[String],
) -> Result<Vec<AgentFinding>> {
    let base = base.canonicalize()?;
    let head = head.canonicalize()?;
    let mut findings = BTreeMap::new();
    for app in applications.iter().collect::<BTreeSet<_>>() {
        let directory = app_path(app)?;
        let current = scan(&head, directory).with_context(|| format!("head application {app}"))?;
        if current.is_empty() {
            continue;
        }
        let previous = scan(&base, directory).with_context(|| format!("base application {app}"))?;
        for (identity, mut finding) in current {
            if !previous.contains_key(&identity) {
                add_config_evidence(&mut finding, changed_paths, &base, &head);
                findings.insert(identity, finding);
            }
        }
    }
    Ok(findings.into_values().collect())
}

fn app_path(configured: &str) -> Result<&Path> {
    let path = Path::new(configured);
    anyhow::ensure!(
        configured == "."
            || (!configured.is_empty()
                && !configured.contains(['\\', ':'])
                && path
                    .components()
                    .all(|part| matches!(part, Component::Normal(_)))),
        "React application must be a repository-relative directory or '.'"
    );
    Ok(if configured == "." {
        Path::new("")
    } else {
        path
    })
}

type Identity = (String, String);
type Findings = BTreeMap<Identity, AgentFinding>;

fn scan(root: &Path, app: &Path) -> Result<Findings> {
    let location = root.join(app);
    if location.canonicalize().ok().as_ref() != Some(&location) {
        return Ok(Findings::new());
    }
    let manifest = app.join("package.json");
    let Some(source) = read_snapshot_file(root, &manifest) else {
        return Ok(Findings::new());
    };
    let package: Value =
        serde_json::from_str(&source).with_context(|| format!("invalid {}", manifest.display()))?;
    let uses_next = ["dependencies", "devDependencies", "optionalDependencies"]
        .iter()
        .filter_map(|section| package[*section]["next"].as_str())
        .any(|spec| !spec.is_empty() && !spec.starts_with("npm:"));
    if !uses_next {
        return Ok(Findings::new());
    }

    let mut graph = Graph {
        root,
        project: Project::new(root),
        modules: HashMap::new(),
        walks: 0,
    };
    let entries = client_entries(root, app)?;
    let mut findings = Findings::new();
    for (entry, directive) in entries {
        let reachable = graph.reachable(&entry)?;
        for (target, marker) in reachable.markers {
            let mut evidence = vec![at(&target, marker, "import 'server-only'")];
            let mut cursor = target.as_str();
            while let Some((from, import)) = reachable.paths.get(cursor) {
                evidence.push(at(from, *import, "Resolved runtime import or re-export"));
                cursor = from;
            }
            evidence.reverse();

            let mut finding = RULE.finding(
                &entry,
                LocationRange { start_line: directive, ..LocationRange::default() },
                "use client",
                format!("This client boundary reaches {target}, which imports the Next.js server-only marker. Keep the server-only dependency behind a server boundary."),
            );
            finding.related_locations = Some(evidence);
            findings.insert((entry.clone(), target), finding);
        }
    }
    Ok(findings)
}

fn at(path: &str, (start, end): (u32, u32), label: &str) -> Location {
    Location {
        path: path.into(),
        range: LocationRange {
            start_line: start,
            end_line: Some(end),
            start_col: None,
            end_col: None,
        },
        snippet: label.into(),
        side: Side::New,
    }
}

fn client_entries(root: &Path, app: &Path) -> Result<BTreeMap<String, u32>> {
    let mut pending = vec![root.join(app)];
    let mut entries = BTreeMap::new();
    let mut inspected = 0;
    while let Some(directory) = pending.pop() {
        if directory != root.join(app) && directory.join("package.json").exists() {
            continue;
        }
        for entry in std::fs::read_dir(directory)? {
            let entry = entry?;
            let kind = entry.file_type()?;
            if kind.is_dir() {
                let name = entry.file_name();
                if !matches!(
                    name.to_str(),
                    Some(".git" | ".next" | "node_modules" | "vendor")
                ) {
                    pending.push(entry.path());
                }
                continue;
            }
            if !kind.is_file() || source_language(&entry.path()).is_none() {
                continue;
            }
            inspected += 1;
            anyhow::ensure!(
                inspected <= FILE_BUDGET,
                "React application source budget exceeded ({FILE_BUDGET} files)"
            );
            let Some(path) = local_source(root, &entry.path()) else {
                continue;
            };
            let source = std::fs::read_to_string(entry.path())?;
            if source.contains("use client") {
                let tree = parse(&path, &source)?;
                if let Some(line) = directive(tree.root_node(), &source, "use client") {
                    entries.insert(path, line);
                }
            }
        }
    }
    Ok(entries)
}

fn parse(path: &str, source: &str) -> Result<tree_sitter::Tree> {
    source_language(Path::new(path))
        .and_then(parser_for)
        .and_then(|mut parser| parser.parse(source, None))
        .with_context(|| format!("could not parse {path}"))
}

fn directive(root: Node<'_>, source: &str, name: &str) -> Option<u32> {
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

#[derive(Default)]
struct Module {
    marker: Option<(u32, u32)>,
    edges: Vec<Edge>,
}

#[derive(Default)]
struct Reachable {
    markers: BTreeMap<String, (u32, u32)>,
    paths: HashMap<String, (String, (u32, u32))>,
}

struct Graph<'a> {
    root: &'a Path,
    project: Project<'a>,
    modules: HashMap<String, Module>,
    walks: usize,
}

impl Graph<'_> {
    fn reachable(&mut self, entry: &str) -> Result<Reachable> {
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

fn add_config_evidence(finding: &mut AgentFinding, changed: &[String], base: &Path, head: &Path) {
    // A manifest or tsconfig alongside a module or in an ancestor can alter
    // runtime resolution. Mark these as candidates, since the shared resolver
    // does not expose field-level provenance.
    let related = finding.related_locations.get_or_insert_with(Vec::new);
    let mut directories = BTreeSet::<PathBuf>::new();
    for path in std::iter::once(&finding.location.path).chain(related.iter().map(|l| &l.path)) {
        if let Some(directory) = Path::new(path).parent() {
            directories.extend(directory.ancestors().map(Path::to_owned));
        }
    }
    for path in changed.iter().collect::<BTreeSet<_>>() {
        let file = Path::new(path);
        if !matches!(
            file.file_name().and_then(|n| n.to_str()),
            Some("tsconfig.json" | "package.json" | "pnpm-workspace.yaml")
        ) || file
            .parent()
            .is_none_or(|directory| !directories.contains(directory))
        {
            continue;
        }
        let location = read_snapshot_file(head, file)
            .map(|source| (source, Side::New))
            .or_else(|| read_snapshot_file(base, file).map(|source| (source, Side::Old)));
        if let Some((source, side)) = location {
            let mut evidence = at(
                path,
                (1, source.lines().count().max(1) as u32),
                "Changed resolution input",
            );
            evidence.side = side;
            related.push(evidence);
        }
    }
}
