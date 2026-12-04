//! Track 1 Tier 1 of the rule-pack expansion plan: declarative import/layer
//! rules from `.autoreview/architecture.yaml`, inspired by Python's
//! `import-linter` and JS's `dependency-cruiser` — both prove layer rules
//! don't strictly need a full dependency graph, just import-statement
//! inspection per file. Catches *direct* layer violations (file A imports
//! something in a forbidden layer) via a plain per-file line scan.
//!
//! Rule engine roadmap item 4 (`RULE_ENGINE_RESEARCH.md`) closed this
//! module's own long-documented gap: transitive violations (A -> B -> C
//! where only A -> C is forbidden) are now also detected for Go and
//! Java/Kotlin, via `autoreview_archgraph`'s whole-repo `ImportGraph` and
//! `shortest_path_to` — built once per language per `run_architecture_check`
//! call, lazily (only if a changed file of that language actually has a
//! forbidden target to check against). TypeScript/JavaScript still has no
//! archgraph-backed graph, so it stays direct-only for now. The transitive
//! check only reports genuinely-transitive (2+ hop) violations — a direct
//! 1-hop case is already reported precisely, with a line number, by the
//! existing line-scan below, so it's never duplicated. It also only ever
//! reports the single *shortest* violating chain per file, not every
//! distinct one that might exist — a real, accepted scope limit (see
//! `check_transitive_violation`'s own doc comment), not an oversight.
//!
//! Opt-in: no `architecture.yaml` means no layers are defined, so nothing
//! is ever flagged — there's no sane generic default for what a repo's
//! layers are.

use std::path::Path;

mod budgets;

use globset::Glob;

use autoreview_schema::{
    AgentFinding, ArchitectureConfig, ArchitectureLayer, FindingSource, FindingSourceKind,
    Location, LocationRange, Severity, Side,
};

/// Reads and parses `.autoreview/architecture.yaml`. Returns `None` (not an
/// error) when the file doesn't exist — this feature is opt-in.
pub fn load_architecture_config(path: &Path) -> anyhow::Result<Option<ArchitectureConfig>> {
    match std::fs::read_to_string(path) {
        Ok(contents) => {
            let file: autoreview_schema::ArchitectureFile = serde_yaml::from_str(&contents)?;
            Ok(Some(file.architecture))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err.into()),
    }
}

/// Resolves which declared layer a path belongs to (file path or,
/// normalized, an import target) — first matching layer in declaration
/// order wins. Returns `None` if no layer's globs match.
pub(super) fn layer_for_path<'a>(
    path: &str,
    layers: &'a [autoreview_schema::ArchitectureLayer],
) -> Option<&'a str> {
    layers.iter().find_map(|layer| {
        layer
            .match_globs
            .iter()
            .any(|pattern| {
                Glob::new(pattern)
                    .map(|g| g.compile_matcher().is_match(path))
                    .unwrap_or(false)
            })
            .then_some(layer.name.as_str())
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ImportLanguage {
    Go,
    JavaOrKotlin,
    JavaScriptOrTypeScript,
}

fn language_for_file(path: &str) -> Option<ImportLanguage> {
    match Path::new(path).extension().and_then(|e| e.to_str()) {
        Some("go") => Some(ImportLanguage::Go),
        Some("java") | Some("kt") | Some("kts") => Some(ImportLanguage::JavaOrKotlin),
        Some("ts") | Some("tsx") | Some("mts") | Some("cts") | Some("js") | Some("jsx")
        | Some("mjs") | Some("cjs") => Some(ImportLanguage::JavaScriptOrTypeScript),
        _ => None,
    }
}

/// Extracts `(line_number, import_path)` pairs from source text — a plain
/// line scan, not a real parse, which is enough for import statements
/// specifically (no rule here needs to understand the rest of the file).
fn extract_imports(content: &str, language: ImportLanguage) -> Vec<(u32, String)> {
    let mut imports = Vec::new();
    let mut in_go_import_block = false;

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = (idx + 1) as u32;
        let line = raw_line.trim();

        match language {
            ImportLanguage::Go => {
                if let Some(rest) = line.strip_prefix("import ") {
                    let rest = rest.trim();
                    if rest == "(" {
                        in_go_import_block = true;
                        continue;
                    }
                    if let Some(path) = extract_quoted(rest) {
                        imports.push((line_no, path));
                    }
                    continue;
                }
                if in_go_import_block {
                    if line == ")" {
                        in_go_import_block = false;
                        continue;
                    }
                    if let Some(path) = extract_quoted(line) {
                        imports.push((line_no, path));
                    }
                }
            }
            ImportLanguage::JavaOrKotlin => {
                let rest = line
                    .strip_prefix("import ")
                    .map(|r| r.strip_prefix("static ").unwrap_or(r));
                if let Some(rest) = rest {
                    let path = rest.trim_end_matches(';').trim();
                    if !path.is_empty() {
                        imports.push((line_no, path.to_string()));
                    }
                }
            }
            // Covers both ES module imports (`import x from "path"`,
            // `import { a, b } from "path"`, and the side-effect-only
            // `import "path";`) and CommonJS's `require("path")` —
            // deliberately not distinguishing dynamic `import("path")`
            // from `require`, since both name the same kind of module
            // dependency this check cares about.
            ImportLanguage::JavaScriptOrTypeScript => {
                if line.starts_with("import ") || line.starts_with("import(") {
                    if let Some(path) = extract_quoted(line) {
                        imports.push((line_no, path));
                    }
                } else if let Some(require_start) = line.find("require(") {
                    if let Some(path) = extract_quoted(&line[require_start..]) {
                        imports.push((line_no, path));
                    }
                }
            }
        }
    }

    imports
}

fn extract_quoted(s: &str) -> Option<String> {
    let s = s.trim();
    let start = s.find('"')?;
    let end = s[start + 1..].find('"')? + start + 1;
    Some(s[start + 1..end].to_string())
}

/// Normalizes an import path to the same slash-separated form file paths
/// use, so both can be matched against the same layer globs: Go imports are
/// already slash-separated; Java/Kotlin dotted package paths (`com.example.
/// repository.UserRepo`) become `com/example/repository/UserRepo`. This is
/// an approximation (package names don't always mirror directory layout in
/// unusual build setups) but holds for the overwhelming common case.
///
/// A trailing synthetic segment is always appended: layer globs are written
/// against file paths (`**/repository/**`, expecting something *after* the
/// directory name), but an import path names a package/class with nothing
/// trailing it (`myapp/internal/repository` has no file component) — without
/// this, a bare package-directory import would never match a glob that
/// requires a trailing segment, silently missing every violation. Verified
/// empirically: `**/repository/**` does not match the literal string
/// `myapp/internal/repository`.
fn normalize_import(import_path: &str, language: ImportLanguage) -> String {
    let slashed = match language {
        // JS/TS import specifiers are already slash-separated paths
        // (relative like `../repository/UserRepo` or bare like
        // `@scope/pkg`), same shape as Go's — no dot-to-slash rewrite
        // needed, unlike Java/Kotlin's dotted package names.
        ImportLanguage::Go | ImportLanguage::JavaScriptOrTypeScript => import_path.to_string(),
        ImportLanguage::JavaOrKotlin => import_path.replace('.', "/"),
    };
    format!("{slashed}/_")
}

/// The single shortest transitive (2+ hop) chain from `own_package` to any
/// package resolving into one of `forbidden_targets` — `None` if there
/// isn't one, or if the only violating path is a direct 1-hop edge
/// (already reported precisely, with a line number, by the caller's own
/// line-scan check; this exists specifically to find what that scan
/// structurally cannot see). Reports at most one chain per file even if
/// several distinct forbidden layers are transitively reachable via
/// different paths — `shortest_path_to` finds *a* shortest violation, not
/// every one; a real, accepted scope limit (matching this project's
/// precision-over-recall stance: one confirmed, concrete chain beats
/// attempting exhaustive multi-path enumeration with more surface for
/// bugs), not an oversight.
fn check_transitive_violation(
    graph: &autoreview_archgraph::ImportGraph,
    own_package: &str,
    language: ImportLanguage,
    layers: &[ArchitectureLayer],
    forbidden_targets: &[&str],
) -> Option<(Vec<String>, String)> {
    let path = autoreview_archgraph::shortest_path_to(graph, own_package, |pkg| {
        layer_for_path(&normalize_import(pkg, language), layers)
            .is_some_and(|l| forbidden_targets.contains(&l))
    })?;
    if path.len() <= 2 {
        return None;
    }
    let target_layer = layer_for_path(
        &normalize_import(
            path.last()
                .expect("shortest_path_to never returns an empty path"),
            language,
        ),
        layers,
    )?
    .to_string();
    Some((path, target_layer))
}

/// Checks each changed file against `architecture.yaml`'s layer rules:
/// resolves the file's own layer, and flags any import whose normalized
/// path resolves to a layer that layer is forbidden from depending on
/// (direct check, all four supported languages), plus — for Go and
/// Java/Kotlin, where `autoreview_archgraph` can build a whole-repo import
/// graph — any transitive chain through an intermediate package that
/// reaches a forbidden layer with no single import along the way looking
/// forbidden on its own (see this module's own doc comment and
/// `check_transitive_violation`'s).
pub fn run_architecture_check(
    repo_root: &Path,
    changed_files: &[String],
    config: &ArchitectureConfig,
) -> Vec<AgentFinding> {
    // Built lazily, at most once each, only if some changed file of that
    // language has a package budget or a forbidden target.
    let mut go_graph: Option<(String, autoreview_archgraph::ImportGraph)> = None;
    let mut java_kotlin_graph: Option<autoreview_archgraph::ImportGraph> = None;
    let mut findings = budgets::check(
        repo_root,
        changed_files,
        &config.internal_dependency_budgets,
        &mut go_graph,
        &mut java_kotlin_graph,
    );
    let checks_layers = !config.layers.is_empty() && !config.rules.is_empty();
    if !checks_layers && config.internal_dependency_budgets.is_empty() {
        return findings;
    }

    let budget_files;
    let web_files = if checks_layers {
        changed_files
    } else {
        budget_files = changed_files.iter()
            .filter(|path| config.internal_dependency_budgets.contains_key(path.as_str()))
            .cloned().collect::<Vec<_>>();
        &budget_files
    };
    let web_imports = super::archgraph_check::web::resolved_imports(repo_root, web_files);
    findings.extend(budgets::check_web(web_files, &config.internal_dependency_budgets, &web_imports));
    if !checks_layers {
        return findings;
    }
    for file in changed_files {
        let Some(language) = language_for_file(file) else {
            continue;
        };
        let Some(layer) = layer_for_path(file, &config.layers) else {
            continue;
        };
        let targets: Vec<_> = config
            .rules
            .iter()
            .filter(|rule| rule.forbid.from == layer)
            .flat_map(|rule| rule.forbid.to.iter().map(String::as_str))
            .collect();
        if targets.is_empty() {
            continue;
        }
        let Ok(content) = std::fs::read_to_string(repo_root.join(file)) else {
            continue;
        };
        let policy = LayerPolicy {
            name: layer,
            layers: &config.layers,
            targets: &targets,
        };
        let resolved = policy.resolved_findings(file, web_imports.get(file).into_iter().flatten());
        let imports = extract_imports(&content, language)
            .into_iter()
            .filter(|(line, specifier)| {
                !resolved.iter().any(|finding| {
                    finding.location.range.start_line == *line
                        && finding.location.snippet == *specifier
                })
            })
            .collect();
        findings.extend(policy.direct_findings(file, language, imports));
        findings.extend(resolved);
        let package = graph_package(
            repo_root,
            file,
            language,
            &mut go_graph,
            &mut java_kotlin_graph,
        );
        findings.extend(package.and_then(|(name, graph)| {
            let (path, target) =
                check_transitive_violation(graph, &name, language, policy.layers, policy.targets)?;
            Some(transitive_layer_finding(file, policy.name, &target, &path))
        }));
    }

    findings
}

fn graph_package<'a>(
    root: &Path,
    file: &str,
    language: ImportLanguage,
    go: &'a mut Option<(String, autoreview_archgraph::ImportGraph)>,
    jvm: &'a mut Option<autoreview_archgraph::ImportGraph>,
) -> Option<(String, &'a autoreview_archgraph::ImportGraph)> {
    match language {
        ImportLanguage::Go => {
            if go.is_none() {
                let module = autoreview_archgraph::discover_go_module_path(root)?;
                let graph = autoreview_archgraph::build_go_import_graph(root, &module);
                *go = Some((module, graph));
            }
            let (module, graph) = go.as_ref()?;
            Some((
                autoreview_archgraph::go_package_for_file(file, module)?,
                graph,
            ))
        }
        ImportLanguage::JavaOrKotlin => {
            let graph = jvm
                .get_or_insert_with(|| autoreview_archgraph::build_java_kotlin_import_graph(root));
            let name = autoreview_archgraph::java_kotlin_package_for_file(root, file)?;
            Some((name, graph))
        }
        ImportLanguage::JavaScriptOrTypeScript => None,
    }
}

struct LayerPolicy<'a> {
    name: &'a str,
    layers: &'a [ArchitectureLayer],
    targets: &'a [&'a str],
}

impl<'a> LayerPolicy<'a> {
    fn resolved_findings(
        &self,
        file: &str,
        edges: impl Iterator<Item = &'a super::archgraph_check::web::Edge>,
    ) -> Vec<AgentFinding> {
        edges.filter_map(|edge| {
            let target = layer_for_path(&edge.target, self.layers)?;
            let layer = self.name;
            self.targets.contains(&target).then(|| {
                architecture_finding(
                    "layer-violation",
                    Severity::High,
                    format!("Layer violation: {layer} -> {target}"),
                    format!("{layer} imports `{}`, which resolves to `{}` in the {target} layer. Architecture policy forbids this dependency.", edge.specifier, edge.target),
                    import_location(file, edge.lines.clone(), edge.specifier.clone()),
                )
            })
        }).collect()
    }

    fn direct_findings(
        &'a self,
        file: &'a str,
        language: ImportLanguage,
        imports: Vec<(u32, String)>,
    ) -> impl Iterator<Item = AgentFinding> + 'a {
        imports.into_iter().filter_map(move |(line, import)| {
            let normalized = normalize_import(&import, language);
            let target = layer_for_path(&normalized, self.layers)?;
            let layer = self.name;
            self.targets.contains(&target).then(|| {
                let message = format!(
                    "{layer} imports `{import}`, which resolves to the {target} layer. Architecture policy forbids this dependency."
                );
                architecture_finding(
                    "layer-violation",
                    Severity::High,
                    format!("Layer violation: {layer} -> {target}"),
                    message,
                    import_location(file, line..=line, import),
                )
            })
        })
    }
}

fn transitive_layer_finding(
    file: &str,
    layer: &str,
    target: &str,
    path: &[String],
) -> AgentFinding {
    let chain = path.join(" -> ");
    architecture_finding(
        "transitive-layer-violation",
        Severity::High,
        format!("Transitive layer violation: {layer} -> {target}"),
        format!("{layer} transitively depends on the {target} layer through {chain}. Architecture policy forbids this dependency."),
        import_location(file, 1..=1, chain),
    )
}

fn architecture_finding(
    id: &str,
    severity: Severity,
    title: String,
    message: String,
    location: Location,
) -> AgentFinding {
    AgentFinding {
        source: FindingSource {
            kind: FindingSourceKind::Analyzer,
            tool: "autoreview-architecture".into(),
            rule_id: Some(id.into()),
            aspect: None,
            backend: None,
        },
        category: "architecture".into(),
        severity,
        confidence: 1.0,
        title,
        message,
        location,
        related_locations: None,
        suggestion: None,
        tags: None,
        meta: None,
        suggested_patch: None,
    }
}

fn import_location(file: &str, lines: std::ops::RangeInclusive<u32>, snippet: String) -> Location {
    Location {
        path: file.into(),
        range: LocationRange {
            start_line: *lines.start(),
            end_line: (lines.start() != lines.end()).then_some(*lines.end()),
            ..Default::default()
        },
        snippet,
        side: Side::New,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use autoreview_schema::{ArchitectureForbidRule, ArchitectureLayer, ArchitectureRuleEntry};

    fn make_config() -> ArchitectureConfig {
        ArchitectureConfig {
            layers: vec![
                ArchitectureLayer {
                    name: "handler".to_string(),
                    match_globs: vec!["**/handler/**".to_string()],
                },
                ArchitectureLayer {
                    name: "repository".to_string(),
                    match_globs: vec!["**/repository/**".to_string()],
                },
                ArchitectureLayer {
                    name: "service".to_string(),
                    match_globs: vec!["**/service/**".to_string()],
                },
            ],
            rules: vec![
                ArchitectureRuleEntry {
                    forbid: ArchitectureForbidRule {
                        from: "repository".to_string(),
                        to: vec!["handler".to_string(), "service".to_string()],
                    },
                },
                ArchitectureRuleEntry {
                    forbid: ArchitectureForbidRule {
                        from: "handler".to_string(),
                        to: vec!["repository".to_string()],
                    },
                },
            ],
            ..ArchitectureConfig::default()
        }
    }

    #[test]
    fn reports_one_layer_violation_at_a_resolved_typescript_alias() {
        let repo = tempfile::tempdir().unwrap();
        for (path, source) in [
            (
                "tsconfig.json",
                r#"{"compilerOptions":{"paths":{"@data/*":["./web/repository/*"]}}}"#,
            ),
            (
                "web/handler/main.ts",
                "import { read } from '@data/reader';\nread();",
            ),
            ("web/repository/reader.ts", "export function read() {}"),
        ] {
            let path = repo.path().join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, source).unwrap();
        }
        let findings =
            run_architecture_check(repo.path(), &["web/handler/main.ts".into()], &make_config());
        assert_eq!(findings.len(), 1, "{findings:#?}");
        assert_eq!(
            findings[0].source.rule_id.as_deref(),
            Some("layer-violation")
        );
        assert_eq!(findings[0].location.range.start_line, 1);
        assert!(findings[0].message.contains("web/repository/reader.ts"));
    }

    #[test]
    fn layer_for_path_matches_declared_globs() {
        let config = make_config();
        assert_eq!(
            layer_for_path("internal/handler/login.go", &config.layers),
            Some("handler")
        );
        assert_eq!(
            layer_for_path("internal/repository/user_repo.go", &config.layers),
            Some("repository")
        );
        assert_eq!(
            layer_for_path("internal/util/strings.go", &config.layers),
            None
        );
    }

    #[test]
    fn extract_imports_finds_single_line_go_imports() {
        let content = "package main\n\nimport \"myapp/internal/repository\"\n\nfunc main() {}\n";
        let imports = extract_imports(content, ImportLanguage::Go);
        assert_eq!(imports, vec![(3, "myapp/internal/repository".to_string())]);
    }

    #[test]
    fn extract_imports_finds_go_import_blocks() {
        let content = "package main\n\nimport (\n\t\"fmt\"\n\t\"myapp/internal/repository\"\n)\n\nfunc main() {}\n";
        let imports = extract_imports(content, ImportLanguage::Go);
        assert_eq!(
            imports,
            vec![
                (4, "fmt".to_string()),
                (5, "myapp/internal/repository".to_string())
            ]
        );
    }

    #[test]
    fn extract_imports_finds_java_imports_including_static() {
        let content = "package com.example;\n\nimport com.example.repository.UserRepository;\nimport static java.util.Objects.requireNonNull;\n\npublic class S {}\n";
        let imports = extract_imports(content, ImportLanguage::JavaOrKotlin);
        assert_eq!(
            imports,
            vec![
                (3, "com.example.repository.UserRepository".to_string()),
                (4, "java.util.Objects.requireNonNull".to_string())
            ]
        );
    }

    #[test]
    fn extract_imports_finds_typescript_es_module_and_commonjs_imports() {
        let content = "import { UserRepository } from \"../repository/UserRepository\";\nimport \"./side-effect\";\nconst legacy = require(\"../handler/LoginHandler\");\n\nexport function f(): void {}\n";
        let imports = extract_imports(content, ImportLanguage::JavaScriptOrTypeScript);
        assert_eq!(
            imports,
            vec![
                (1, "../repository/UserRepository".to_string()),
                (2, "./side-effect".to_string()),
                (3, "../handler/LoginHandler".to_string())
            ]
        );
    }

    #[test]
    fn normalize_import_converts_dots_to_slashes_for_java_and_kotlin() {
        assert_eq!(
            normalize_import(
                "com.example.repository.UserRepo",
                ImportLanguage::JavaOrKotlin
            ),
            "com/example/repository/UserRepo/_"
        );
        assert_eq!(
            normalize_import("myapp/internal/repository", ImportLanguage::Go),
            "myapp/internal/repository/_"
        );
    }

    #[test]
    fn normalize_import_does_not_touch_slashes_for_typescript() {
        assert_eq!(
            normalize_import(
                "../repository/UserRepo",
                ImportLanguage::JavaScriptOrTypeScript
            ),
            "../repository/UserRepo/_"
        );
    }

    #[test]
    fn normalize_import_appends_a_trailing_segment_so_bare_directory_imports_match_file_style_globs(
    ) {
        // Regression test: a real bug found via the Go layer-violation test
        // failing — `**/repository/**` does not match the literal string
        // `myapp/internal/repository` (no trailing segment), only
        // `myapp/internal/repository/<anything>`.
        let glob = globset::Glob::new("**/repository/**")
            .unwrap()
            .compile_matcher();
        assert!(
            !glob.is_match("myapp/internal/repository"),
            "sanity check: bare directory path should NOT match on its own"
        );
        assert!(glob.is_match(normalize_import(
            "myapp/internal/repository",
            ImportLanguage::Go
        )));
    }

    #[test]
    fn detects_a_direct_layer_violation_in_go() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("internal/handler")).unwrap();
        std::fs::write(
            dir.path().join("internal/handler/login.go"),
            "package handler\n\nimport \"myapp/internal/repository\"\n\nfunc Login() {}\n",
        )
        .unwrap();

        let config = make_config();
        let findings = run_architecture_check(
            dir.path(),
            &["internal/handler/login.go".to_string()],
            &config,
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].category, "architecture");
        assert_eq!(findings[0].location.range.start_line, 3);
        assert!(findings[0].message.contains("handler"));
        assert!(findings[0].message.contains("repository"));
    }

    #[test]
    fn does_not_flag_an_allowed_dependency() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("internal/handler")).unwrap();
        std::fs::write(
            dir.path().join("internal/handler/login.go"),
            "package handler\n\nimport \"myapp/internal/service\"\n\nfunc Login() {}\n",
        )
        .unwrap();

        let config = make_config();
        let findings = run_architecture_check(
            dir.path(),
            &["internal/handler/login.go".to_string()],
            &config,
        );
        assert!(
            findings.is_empty(),
            "handler -> service is not forbidden in this config"
        );
    }

    #[test]
    fn detects_a_transitive_layer_violation_in_go() {
        // Rule engine roadmap item 4: handler doesn't import repository
        // directly (that's already covered by the direct-violation test
        // above) — it imports util, which imports repository. No single
        // import in handler/login.go is itself forbidden, but the chain
        // reaches the forbidden layer anyway.
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("go.mod"), "module myapp\n\ngo 1.22\n").unwrap();
        std::fs::create_dir_all(dir.path().join("internal/handler")).unwrap();
        std::fs::write(
            dir.path().join("internal/handler/login.go"),
            "package handler\n\nimport \"myapp/internal/util\"\n\nfunc Login() { util.Do() }\n",
        )
        .unwrap();
        std::fs::create_dir_all(dir.path().join("internal/util")).unwrap();
        std::fs::write(dir.path().join("internal/util/helper.go"), "package util\n\nimport \"myapp/internal/repository\"\n\nfunc Do() { repository.Get() }\n").unwrap();
        std::fs::create_dir_all(dir.path().join("internal/repository")).unwrap();
        std::fs::write(
            dir.path().join("internal/repository/user_repo.go"),
            "package repository\n\nfunc Get() {}\n",
        )
        .unwrap();

        let config = make_config();
        let findings = run_architecture_check(
            dir.path(),
            &["internal/handler/login.go".to_string()],
            &config,
        );
        assert_eq!(findings.len(), 1, "got: {findings:#?}");
        assert_eq!(
            findings[0].source.rule_id.as_deref(),
            Some("transitive-layer-violation")
        );
        assert!(
            findings[0].message.contains("handler"),
            "got: {}",
            findings[0].message
        );
        assert!(
            findings[0].message.contains("repository"),
            "got: {}",
            findings[0].message
        );
        assert!(
            findings[0].message.contains("util"),
            "the chain itself should be visible in the message, got: {}",
            findings[0].message
        );
    }

    #[test]
    fn does_not_double_report_a_direct_violation_as_also_transitive() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("go.mod"), "module myapp\n\ngo 1.22\n").unwrap();
        std::fs::create_dir_all(dir.path().join("internal/handler")).unwrap();
        std::fs::write(dir.path().join("internal/handler/login.go"), "package handler\n\nimport \"myapp/internal/repository\"\n\nfunc Login() { repository.Get() }\n").unwrap();
        std::fs::create_dir_all(dir.path().join("internal/repository")).unwrap();
        std::fs::write(
            dir.path().join("internal/repository/user_repo.go"),
            "package repository\n\nfunc Get() {}\n",
        )
        .unwrap();

        let config = make_config();
        let findings = run_architecture_check(
            dir.path(),
            &["internal/handler/login.go".to_string()],
            &config,
        );
        assert_eq!(findings.len(), 1, "a direct 1-hop violation must be reported once (by the direct check), not also duplicated by the transitive check — got: {findings:#?}");
        assert_eq!(
            findings[0].source.rule_id.as_deref(),
            Some("layer-violation")
        );
    }

    #[test]
    fn does_not_flag_a_transitive_chain_that_never_reaches_a_forbidden_layer() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("go.mod"), "module myapp\n\ngo 1.22\n").unwrap();
        std::fs::create_dir_all(dir.path().join("internal/handler")).unwrap();
        std::fs::write(
            dir.path().join("internal/handler/login.go"),
            "package handler\n\nimport \"myapp/internal/util\"\n\nfunc Login() { util.Do() }\n",
        )
        .unwrap();
        std::fs::create_dir_all(dir.path().join("internal/util")).unwrap();
        std::fs::write(
            dir.path().join("internal/util/helper.go"),
            "package util\n\nfunc Do() {}\n",
        )
        .unwrap();

        let config = make_config();
        let findings = run_architecture_check(
            dir.path(),
            &["internal/handler/login.go".to_string()],
            &config,
        );
        assert!(
            findings.is_empty(),
            "util never reaches repository, got: {findings:#?}"
        );
    }

    #[test]
    fn detects_a_transitive_layer_violation_in_java() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("handler")).unwrap();
        std::fs::write(dir.path().join("handler/LoginHandler.java"), "package com.example.handler;\n\nimport com.example.util.Helper;\n\npublic class LoginHandler {}\n").unwrap();
        std::fs::create_dir_all(dir.path().join("util")).unwrap();
        std::fs::write(dir.path().join("util/Helper.java"), "package com.example.util;\n\nimport com.example.repository.UserRepository;\n\npublic class Helper {}\n").unwrap();
        std::fs::create_dir_all(dir.path().join("repository")).unwrap();
        std::fs::write(
            dir.path().join("repository/UserRepository.java"),
            "package com.example.repository;\n\npublic class UserRepository {}\n",
        )
        .unwrap();

        let config = make_config();
        let findings = run_architecture_check(
            dir.path(),
            &["handler/LoginHandler.java".to_string()],
            &config,
        );
        assert_eq!(findings.len(), 1, "got: {findings:#?}");
        assert_eq!(
            findings[0].source.rule_id.as_deref(),
            Some("transitive-layer-violation")
        );
        assert!(
            findings[0].message.contains("handler"),
            "got: {}",
            findings[0].message
        );
        assert!(
            findings[0].message.contains("repository"),
            "got: {}",
            findings[0].message
        );
    }

    #[test]
    fn detects_a_direct_layer_violation_in_java() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("repository")).unwrap();
        std::fs::write(dir.path().join("repository/UserRepository.java"), "package com.example.repository;\n\nimport com.example.handler.LoginHandler;\n\npublic class UserRepository {}\n").unwrap();

        let config = make_config();
        let findings = run_architecture_check(
            dir.path(),
            &["repository/UserRepository.java".to_string()],
            &config,
        );
        assert_eq!(findings.len(), 1);
        assert!(findings[0].message.contains("repository"));
        assert!(findings[0].message.contains("handler"));
    }

    #[test]
    fn detects_a_direct_layer_violation_in_kotlin() {
        // Kotlin's import syntax has no trailing semicolon, unlike Java's —
        // verifies `ImportLanguage::JavaOrKotlin`'s shared extraction
        // actually handles both, not just the Java shape its own name
        // suggests it was written against.
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("repository")).unwrap();
        std::fs::write(dir.path().join("repository/UserRepository.kt"), "package com.example.repository\n\nimport com.example.handler.LoginHandler\n\nclass UserRepository\n").unwrap();

        let config = make_config();
        let findings = run_architecture_check(
            dir.path(),
            &["repository/UserRepository.kt".to_string()],
            &config,
        );
        assert_eq!(findings.len(), 1, "got: {findings:#?}");
        assert!(findings[0].message.contains("repository"));
        assert!(findings[0].message.contains("handler"));
    }

    #[test]
    fn detects_a_direct_layer_violation_in_typescript() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("repository")).unwrap();
        std::fs::write(dir.path().join("repository/UserRepository.ts"), "import { LoginHandler } from \"../handler/LoginHandler\";\n\nexport class UserRepository {}\n").unwrap();

        let config = make_config();
        let findings = run_architecture_check(
            dir.path(),
            &["repository/UserRepository.ts".to_string()],
            &config,
        );
        assert_eq!(findings.len(), 1, "got: {findings:#?}");
        assert!(findings[0].message.contains("repository"));
        assert!(findings[0].message.contains("handler"));
    }

    #[test]
    fn returns_empty_when_no_layers_are_configured() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("internal/handler")).unwrap();
        std::fs::write(
            dir.path().join("internal/handler/login.go"),
            "package handler\n\nimport \"myapp/internal/repository\"\n",
        )
        .unwrap();

        let findings = run_architecture_check(
            dir.path(),
            &["internal/handler/login.go".to_string()],
            &ArchitectureConfig::default(),
        );
        assert!(findings.is_empty());
    }

    #[test]
    fn load_architecture_config_returns_none_when_file_is_absent() {
        let dir = tempfile::tempdir().unwrap();
        let result = load_architecture_config(&dir.path().join("architecture.yaml")).unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn load_architecture_config_parses_the_documented_yaml_shape() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("architecture.yaml");
        std::fs::write(
            &path,
            r#"
architecture:
  layers:
    - name: handler
      match: ["**/handler/**", "**/controller/**"]
    - name: repository
      match: ["**/repository/**"]
  rules:
    - forbid: { from: repository, to: [handler] }
"#,
        )
        .unwrap();
        let config = load_architecture_config(&path).unwrap().unwrap();
        assert_eq!(config.layers.len(), 2);
        assert_eq!(config.layers[0].name, "handler");
        assert_eq!(
            config.layers[0].match_globs,
            vec!["**/handler/**", "**/controller/**"]
        );
        assert_eq!(config.rules[0].forbid.from, "repository");
        assert_eq!(config.rules[0].forbid.to, vec!["handler"]);
    }
}
