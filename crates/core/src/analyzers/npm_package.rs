use std::collections::{BTreeSet, HashSet};
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use anyhow::{anyhow, ensure, Context};
use autoreview_langsupport::{parser_for, Language};
use autoreview_schema::{AgentFinding, AnalysisCoverageIssue, Location, LocationRange, Side};
use globset::{Glob, GlobSetBuilder};
use serde::Deserialize;
use serde_json::{value::RawValue, Value};

use super::archgraph_check::web::syntax::runtime_imports;
use super::artifact_policy::{read_snapshot_file, source_lines, Rule};
use super::framework_checks::web::BindingScopes;

pub(super) const RULE: Rule = Rule {
    id: "npm-package-missing-entry-dependency",
    category: "correctness",
    subcategory: "web.package-publishing",
    tool: "autoreview-npm-package",
    title: "Published npm entry point loads an omitted file",
    reference: "https://docs.npmjs.com/cli/commands/npm-pack/",
    enabled_by: "artifactChecks.npmPackageCompleteness",
};

#[derive(Default)]
pub struct NpmPackageReview {
    pub findings: Vec<AgentFinding>,
    pub coverage: Vec<AnalysisCoverageIssue>,
}

pub enum NpmPackageCheck {
    Complete(Vec<AgentFinding>),
    Skipped(&'static str),
}

#[derive(Deserialize)]
struct Manifest<'a> {
    name: Option<String>,
    version: Option<String>,
    #[serde(default)]
    private: bool,
    main: Option<String>,
    #[serde(default)]
    exports: Value,
    #[serde(rename = "type")]
    module_type: Option<String>,
    #[serde(default)]
    scripts: std::collections::HashMap<String, String>,
    #[serde(borrow)]
    files: Option<&'a RawValue>,
}

pub fn run_npm_package_completeness(
    root: &Path,
    changed: &[String],
    patterns: &[String],
) -> anyhow::Result<NpmPackageReview> {
    let mut review = NpmPackageReview::default();
    if patterns.is_empty() {
        return Ok(review);
    }
    let mut builder = GlobSetBuilder::new();
    for pattern in patterns {
        builder.add(Glob::new(pattern)?);
    }
    let patterns = builder.build()?;
    let root = root.canonicalize()?;
    let manifests: BTreeSet<_> = changed
        .iter()
        .filter_map(|path| nearest_manifest(&root, Path::new(path)))
        .filter(|path| patterns.is_match(path))
        .collect();
    for manifest in manifests {
        match review_package(&root, &manifest) {
            Ok(NpmPackageCheck::Complete(findings)) => review.findings.extend(findings),
            Ok(NpmPackageCheck::Skipped(_)) => {}
            Err(error) => review.coverage.push(AnalysisCoverageIssue {
                analyzer: RULE.tool.into(),
                reason: "package_unavailable".into(),
                scope: "file".into(),
                path: Some(git_path(&manifest)),
                line: None,
                rule: Some(RULE.id.into()),
                detail: format!(
                    "npm package completeness unavailable for {}: {error:#}",
                    manifest.display()
                ),
            }),
        }
    }
    Ok(review)
}

fn nearest_manifest(root: &Path, changed: &Path) -> Option<PathBuf> {
    if !changed
        .components()
        .all(|part| matches!(part, Component::Normal(_)))
    {
        return None;
    }
    changed
        .parent()?
        .ancestors()
        .map(|dir| dir.join("package.json"))
        .find(|path| root.join(path).symlink_metadata().is_ok())
}

/// Run the package rule on one explicitly selected manifest and preserve its
/// execution status for callers that need evidence of a completed check.
pub fn check_npm_package_manifest(root: &Path, path: &Path) -> anyhow::Result<NpmPackageCheck> {
    ensure!(
        path.file_name().is_some_and(|name| name == "package.json")
            && path
                .components()
                .all(|part| matches!(part, Component::Normal(_))),
        "expected a repository-relative package.json path",
    );
    review_package(&root.canonicalize()?, path)
}

fn review_package(root: &Path, path: &Path) -> anyhow::Result<NpmPackageCheck> {
    let source = read_snapshot_file(root, path).context("cannot read package.json")?;
    let manifest: Manifest<'_> = serde_json::from_str(source.trim_start_matches('\u{feff}'))
        .context("invalid package.json")?;
    let package = root.join(path.parent().context("package.json has no parent")?);
    if manifest.private || manifest.name.is_none() || manifest.version.is_none() {
        return Ok(NpmPackageCheck::Skipped(
            "package is private or has no name or version",
        ));
    }
    // A source-only dry run cannot determine the output of publish-time build steps.
    if ["prepare", "prepack", "prepublishOnly"]
        .iter()
        .any(|script| {
            manifest
                .scripts
                .get(*script)
                .is_some_and(|command| !command.trim().is_empty())
        })
    {
        return Ok(NpmPackageCheck::Skipped(
            "package has a publish-time build script",
        ));
    }
    let entries = manifest.entry_points(&package);
    if entries.is_empty() {
        return Ok(NpmPackageCheck::Skipped(
            "no supported JavaScript entry points",
        ));
    }
    let packed = packed_files(&package)?;
    let mut shipped_entries = entries
        .iter()
        .filter(|entry| packed.contains(*entry))
        .peekable();
    if shipped_entries.peek().is_none() {
        return Ok(NpmPackageCheck::Skipped(
            "no supported entry point shipped in the package",
        ));
    }
    let files_location = manifest.files.map(|files| {
        let raw = files.get();
        let start = raw.as_ptr() as usize - source.as_ptr() as usize;
        Location {
            path: git_path(path),
            range: source_lines(&source, &(start..start + raw.len())),
            snippet: raw.lines().next().unwrap_or_default().into(),
            side: Side::New,
        }
    });
    let mut findings = Vec::new();
    for entry in shipped_entries {
        let entry_path = path.with_file_name(entry);
        let script = read_snapshot_file(root, &entry_path)
            .with_context(|| format!("cannot read {}", entry.display()))?;
        let tree = parser_for(Language::JavaScript)
            .and_then(|mut parser| parser.parse(&script, None))
            .filter(|tree| !tree.root_node().has_error())
            .with_context(|| format!("cannot parse {}", entry.display()))?;
        let syntax = tree.root_node();
        let common_js = match entry.extension().and_then(|ext| ext.to_str()) {
            Some("cjs") => true,
            Some("js") => {
                let mut cursor = syntax.walk();
                manifest.module_type.as_deref() != Some("module")
                    && !syntax
                        .named_children(&mut cursor)
                        .any(|node| matches!(node.kind(), "import_statement" | "export_statement"))
            }
            _ => false,
        };
        let common_js = common_js
            && BindingScopes::new(syntax, &script)
                .visible("require", syntax)
                .is_none();
        for import in runtime_imports(syntax, &script, common_js) {
            let Some(base) = relative_dependency(entry, &import.specifier) else {
                continue;
            };
            let candidates = module_candidates(&package, &base, import.common_js);
            if candidates.iter().any(|file| packed.contains(file)) {
                continue;
            }
            let Some(target) = candidates
                .iter()
                .find(|file| regular_in_package(&package, file))
            else {
                continue;
            };
            let start_line = *import.lines.start();
            let range = LocationRange {
                start_line,
                end_line: Some(*import.lines.end()),
                ..Default::default()
            };
            let snippet = script
                .lines()
                .nth(start_line as usize - 1)
                .unwrap_or_default();
            let mut finding = RULE.finding(&git_path(&entry_path), range, snippet, format!(
                "This published entry point loads `{}`, which resolves to `{}` in the source tree. npm’s pack list omits that file. Include it in the published package and verify the tarball contents.",
                import.specifier, git_path(target),
            ));
            finding.related_locations = files_location.clone().map(|location| vec![location]);
            findings.push(finding);
        }
    }
    Ok(NpmPackageCheck::Complete(findings))
}

impl Manifest<'_> {
    fn entry_points(&self, root: &Path) -> BTreeSet<PathBuf> {
        let mut entries = BTreeSet::new();
        if let Some(main) = self
            .main
            .as_deref()
            .or(self.exports.is_null().then_some("index.js"))
            .and_then(|main| normalize(Path::new(main)))
        {
            entries.extend(
                module_candidates(root, &main, true)
                    .into_iter()
                    .find(|path| regular_in_package(root, path))
                    .filter(|path| javascript(path)),
            );
        }
        export_entries(&self.exports, &mut entries);
        entries
    }
}

fn export_entries(exports: &Value, entries: &mut BTreeSet<PathBuf>) {
    match exports {
        Value::Object(object) => object
            .iter()
            .filter(|(key, _)| *key != "types" && !key.contains('*'))
            .for_each(|(_, child)| export_entries(child, entries)),
        Value::Array(children) => children
            .iter()
            .for_each(|child| export_entries(child, entries)),
        Value::String(value)
            if value.starts_with("./") && !value.contains(['*', '?', '#', '%', '\\', ':']) =>
        {
            entries.extend(normalize(Path::new(value)).filter(|path| javascript(path)));
        }
        _ => {}
    }
}

fn javascript(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| matches!(ext, "js" | "cjs" | "mjs"))
}

fn relative_dependency(entry: &Path, specifier: &str) -> Option<PathBuf> {
    if !(specifier.starts_with("./") || specifier.starts_with("../"))
        || specifier.contains(['\\', '?', '#', '%', ':'])
        || specifier.ends_with('/')
    {
        return None;
    }
    normalize(&entry.parent()?.join(specifier))
}

fn normalize(path: &Path) -> Option<PathBuf> {
    let mut result = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Normal(name) if name != "node_modules" && name != ".git" => {
                result.push(name)
            }
            Component::CurDir => {}
            Component::ParentDir if result.pop() => {}
            _ => return None,
        }
    }
    (!result.as_os_str().is_empty()).then_some(result)
}

fn module_candidates(root: &Path, base: &Path, common_js: bool) -> Vec<PathBuf> {
    let mut paths = vec![base.to_owned()];
    if common_js {
        paths.extend([".js", ".json", ".node"].map(|extension| {
            let mut path = base.as_os_str().to_os_string();
            path.push(extension);
            PathBuf::from(path)
        }));
        if !root.join(base).join("package.json").is_file() {
            paths.extend(["index.js", "index.json", "index.node"].map(|entry| base.join(entry)));
        }
    }
    paths
}

fn regular_in_package(root: &Path, path: &Path) -> bool {
    let file = root.join(path);
    file.symlink_metadata()
        .is_ok_and(|metadata| metadata.is_file())
        && file.canonicalize().is_ok_and(|resolved| resolved == file)
}

fn packed_files(package: &Path) -> anyhow::Result<HashSet<PathBuf>> {
    let launcher = if cfg!(windows) { "npm.cmd" } else { "npm" };
    let npm = std::env::var_os("PATH")
        .into_iter()
        .flat_map(|paths| std::env::split_paths(&paths).collect::<Vec<_>>())
        .filter(|path| path.is_absolute())
        .map(|path| path.join(launcher))
        .find(|path| path.is_file())
        .context("npm is unavailable on PATH")?;
    let cache = tempfile::tempdir().context("cannot create temporary npm cache")?;
    // Use the local directory spec in global mode so npm ignores project .npmrc
    // and packs just this workspace. No repository data is passed as a command argument.
    let output = Command::new(npm)
        .current_dir(package)
        .args([
            "pack",
            ".",
            "--global",
            "--dry-run",
            "--ignore-scripts",
            "--offline",
            "--json",
            "--workspaces=false",
            "--no-update-notifier",
            "--logs-max=0",
        ])
        .env_remove("NODE_OPTIONS")
        .env("npm_config_cache", cache.path())
        .output()
        .context("cannot run npm pack")?;
    ensure!(
        output.status.success(),
        "npm pack failed ({})",
        output.status
    );
    #[derive(Deserialize)]
    struct Pack {
        files: Vec<PackFile>,
    }
    #[derive(Deserialize)]
    struct PackFile {
        path: PathBuf,
    }
    let [pack]: [Pack; 1] =
        serde_json::from_slice(&output.stdout).context("invalid npm pack output")?;
    let files: HashSet<_> = pack.files.into_iter().map(|file| file.path).collect();
    if !files.contains(Path::new("package.json")) {
        return Err(anyhow!("npm pack output omits package.json"));
    }
    Ok(files)
}

fn git_path(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}
