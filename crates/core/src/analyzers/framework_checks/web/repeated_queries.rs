use std::collections::HashMap;
use std::path::{Path, PathBuf};

use autoreview_langsupport::{language_for_path, parser_for, Language};
use autoreview_schema::{AgentFinding, AnalysisCoverageIssue, Location};
use tree_sitter::Node;

use super::super::repeated_query::{enclosing_loop, finding, incomplete, TYPESCRIPT};
use super::super::{children, descendants, location, parse_source, text};
use super::{field_text, is_function, named_imports, BindingScopes};

type QuerySites = HashMap<String, Location>;

pub(in crate::analyzers::framework_checks) struct Queries {
    root: Option<PathBuf>,
    modules: HashMap<PathBuf, Result<QuerySites, ()>>,
}

impl Queries {
    pub(in crate::analyzers::framework_checks) fn new(root: &Path) -> Self {
        Self {
            root: root.canonicalize().ok(),
            modules: HashMap::new(),
        }
    }

    pub(in crate::analyzers::framework_checks) fn inspect(
        &mut self,
        path: &str,
        source: &str,
        file: Node<'_>,
        coverage: &mut Vec<AnalysisCoverageIssue>,
    ) -> Vec<AgentFinding> {
        if typescript(Path::new(path)).is_none() {
            return Vec::new();
        }
        let calls: Vec<_> = descendants(file)
            .filter_map(|node| loop_call(node, source))
            .collect();
        if calls.is_empty() {
            return Vec::new();
        }
        let scopes = BindingScopes::new(file, source);
        let imports = relative_imports(file, source);
        let local = queries(path, source, file, &scopes, false);
        let mut findings = Vec::new();
        for (call, loop_node, name) in calls {
            let query = if let Some(binding) = scopes.unique_visible_binding(name, call) {
                local.get(name).filter(|_| {
                    binding.parent().is_some_and(|node| {
                        node.kind() == "function_declaration" && node.parent() == Some(file)
                    })
                })
            } else if scopes.visible_binding(name, call).is_none() {
                let Some(&(module, exported)) = imports.get(name) else {
                    continue;
                };
                match self.imported_query(path, module, exported) {
                    Ok(query) => query,
                    Err(detail) => {
                        coverage.push(incomplete(&TYPESCRIPT, path, call, detail));
                        continue;
                    }
                }
            } else {
                None
            };
            if let Some(query) = query {
                findings.push(finding(
                    &TYPESCRIPT,
                    location(path, call, source),
                    location(path, loop_node, source),
                    query.clone(),
                ));
            }
        }
        findings
    }

    fn imported_query(
        &mut self,
        path: &str,
        module: &str,
        name: &str,
    ) -> Result<Option<&Location>, &'static str> {
        let Some(root) = self.root.as_ref() else {
            return Err("TypeScript source root could not be resolved");
        };
        let path = module_source(root, path, module)?;
        let sites = self
            .modules
            .entry(path.clone())
            .or_insert_with(|| module_queries(root, &path));
        match sites {
            Ok(sites) => Ok(sites.get(name)),
            Err(()) => Err("Imported TypeScript helper source could not be parsed"),
        }
    }
}

fn loop_call<'t, 's>(node: Node<'t>, source: &'s str) -> Option<(Node<'t>, Node<'t>, &'s str)> {
    if node.kind() != "call_expression" {
        return None;
    }
    let callee = node
        .child_by_field_name("function")
        .filter(|part| part.kind() == "identifier")?;
    let loop_node = enclosing_loop(
        node,
        &[
            "for_statement",
            "for_in_statement",
            "while_statement",
            "do_statement",
        ],
        is_function,
    )?;
    Some((node, loop_node, text(callee, source)))
}

fn relative_imports<'s>(root: Node<'_>, source: &'s str) -> HashMap<&'s str, (&'s str, &'s str)> {
    children(root)
        .filter(|node| node.kind() == "import_statement")
        .filter_map(|node| {
            let module = field_text(node, "source", source)?.trim_matches(['\'', '"']);
            let name = module.strip_prefix("./")?;
            (!name.contains('/')
                && !name.is_empty()
                && !text(node, source).starts_with("import type "))
            .then_some(module)
        })
        .flat_map(|module| {
            named_imports(root, source, module)
                .map(move |(original, local)| (local, (module, original)))
        })
        .collect()
}

fn module_source(root: &Path, path: &str, module: &str) -> Result<PathBuf, &'static str> {
    let base = root
        .join(path)
        .with_file_name(module.trim_start_matches("./"));
    let candidates = if base.extension().is_none() {
        let mut candidates: Vec<_> = ["ts", "tsx", "mts", "cts", "js", "jsx", "mjs", "cjs"]
            .into_iter()
            .map(|ext| base.with_extension(ext))
            .filter(|file| file.exists())
            .collect();
        if base.exists() {
            candidates.push(base);
        }
        candidates
    } else {
        vec![base]
    };
    let [candidate] = candidates.as_slice() else {
        return Err("Relative TypeScript helper module has missing or competing source files");
    };
    candidate
        .canonicalize()
        .ok()
        .filter(|path| {
            path.starts_with(root)
                && typescript(path).is_some()
                && candidate
                    .symlink_metadata()
                    .is_ok_and(|meta| meta.is_file())
        })
        .ok_or("Relative helper source is outside the supported TypeScript module scope")
}

fn typescript(path: &Path) -> Option<Language> {
    language_for_path(path)
        .filter(|language| matches!(language, Language::TypeScript | Language::Tsx))
}

fn module_queries(root: &Path, path: &Path) -> Result<QuerySites, ()> {
    let mut parser = parser_for(typescript(path).ok_or(())?).ok_or(())?;
    let (source, tree) = parse_source(&mut parser, path).ok_or(())?;
    let path = path
        .strip_prefix(root)
        .map_err(|_| ())?
        .to_string_lossy()
        .replace('\\', "/");
    let file = tree.root_node();
    Ok(queries(
        &path,
        &source,
        file,
        &BindingScopes::new(file, &source),
        true,
    ))
}

fn queries(
    path: &str,
    source: &str,
    file: Node<'_>,
    scopes: &BindingScopes<'_, '_>,
    exported: bool,
) -> QuerySites {
    let clients: Vec<_> = named_imports(file, source, "pg")
        .filter_map(|(name, alias)| {
            ["Client", "Pool", "PoolClient"]
                .contains(&name)
                .then_some(alias)
        })
        .collect();
    if clients.is_empty() {
        return HashMap::new();
    }
    children(file)
        .filter_map(|item| {
            let decl = if exported {
                if item.kind() != "export_statement"
                    || item
                        .children(&mut item.walk())
                        .any(|part| part.kind() == "default")
                {
                    return None;
                }
                item.child_by_field_name("declaration")?
            } else {
                item
            };
            if decl.kind() != "function_declaration" {
                return None;
            }
            let name = field_text(decl, "name", source)?;
            let query = direct_query(decl, source, scopes, &clients)?;
            Some((name.to_owned(), location(path, query, source)))
        })
        .collect()
}

fn direct_query<'t>(
    function: Node<'t>,
    source: &str,
    scopes: &BindingScopes<'_, '_>,
    clients: &[&str],
) -> Option<Node<'t>> {
    let mut statements =
        children(function.child_by_field_name("body")?).filter(|node| !node.is_extra());
    let ret = statements
        .next()
        .filter(|node| node.kind() == "return_statement")?;
    if statements.next().is_some() {
        return None;
    }
    let mut call = children(ret).find(|node| !node.is_extra())?;
    if call.kind() == "await_expression" {
        call = children(call).find(|node| !node.is_extra())?;
    }
    let access = call
        .child_by_field_name("function")
        .filter(|node| node.kind() == "member_expression")?;
    if field_text(access, "property", source) != Some("query") {
        return None;
    }
    let receiver = access
        .child_by_field_name("object")
        .filter(|node| node.kind() == "identifier")?;
    let binding = scopes.unique_visible_binding(text(receiver, source), receiver)?;
    let parameter = binding
        .parent()
        .filter(|node| node.kind() == "required_parameter")?;
    if parameter.parent() != function.child_by_field_name("parameters") {
        return None;
    }
    let typ = parameter
        .child_by_field_name("type")
        .and_then(|node| children(node).find(|node| !node.is_extra()))?;
    clients.contains(&text(typ, source)).then_some(call)
}
