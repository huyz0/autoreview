//! Turns `autoreview-archgraph`'s import-cycle detection into reportable
//! findings — the crate itself has no knowledge of the schema's `Finding`
//! type, per its own module docs, so that mapping lives here.
//!
//! Deliberately diff-relevant, not a whole-repo audit dump: archgraph
//! builds the graph over the *entire* repo (a cycle can't be seen from one
//! file), then locates the imports that form the cycle in touched files. Go and
//! Java/Kotlin are checked independently (two separate graphs, two
//! separate package-resolution strategies — see `autoreview_archgraph`'s
//! own module doc for why) and their findings are simply concatenated.

pub(super) mod web;

pub use web::react_projects;

use std::collections::HashSet;
use std::path::Path;

use autoreview_archgraph::{
    build_go_import_graph, build_java_kotlin_import_graph, detect_cycles, discover_go_module_path,
    go_imports_with_lines, go_package_for_file, java_kotlin_imports_with_lines,
    java_kotlin_package_for_file, ImportGraph,
};
use autoreview_schema::{
    AgentFinding, FindingSource, FindingSourceKind, Location, LocationRange, Severity, Side,
};

/// Renders a cycle with the specific import(s) crossing each edge —
/// rule engine roadmap item 3 (`RULE_ENGINE_RESEARCH.md`): `ImportGraph`
/// used to only know a boolean "A imports B," so this message could only
/// ever say "A -> B," never *what* about A actually depends on B. Now
/// backed by `ImportGraph::symbols_crossing`, so a reviewer sees exactly
/// which class (Java/Kotlin) or import path (Go — package-level only,
/// see that type's own doc comment on why Go can't go further without a
/// second selector-usage scan) to look at on each hop, not just which
/// packages are involved.
fn describe_cycle_with_symbols(cycle: &[String], graph: &ImportGraph) -> String {
    let mut out = String::new();
    for (i, pkg) in cycle.iter().enumerate() {
        if i > 0 {
            let from = &cycle[i - 1];
            match graph.symbols_crossing(from, pkg) {
                Some(symbols) if !symbols.is_empty() => {
                    let mut symbols: Vec<&String> = symbols.iter().collect();
                    symbols.sort();
                    let symbols_text = symbols
                        .iter()
                        .map(|s| s.as_str())
                        .collect::<Vec<_>>()
                        .join(", ");
                    out.push_str(&format!(" --[{symbols_text}]--> "));
                }
                _ => out.push_str(" -> "),
            }
        }
        out.push_str(pkg);
    }
    out
}

/// Runs cycle detection over `graph` and reports any cycle that includes
/// a package one of `changed_files` belongs to (via `package_for_file`),
/// anchoring each finding at one of those changed files. Shared between
/// the Go and Java/Kotlin call sites below — only the graph and the
/// package-resolution strategy differ between them.
fn report_cycles_touching_changed_files(
    repo_root: &Path,
    graph: &ImportGraph,
    changed_files: &[&String],
    package_for_file: impl Fn(&str) -> Option<String>,
    imports_with_lines: fn(&str) -> Vec<(String, u32)>,
) -> Vec<AgentFinding> {
    let cycles = detect_cycles(graph);
    if cycles.is_empty() {
        return Vec::new();
    }

    let changed_imports: Vec<_> = changed_files
        .iter()
        .filter_map(|path| {
            let package = package_for_file(path)?;
            let source = std::fs::read_to_string(repo_root.join(path)).ok()?;
            Some((path, package, imports_with_lines(&source)))
        })
        .collect();

    let mut findings = Vec::new();
    let mut reported: HashSet<Vec<String>> = HashSet::new();

    for cycle in &cycles {
        let mut locations = Vec::new();
        for (file, package, imports) in &changed_imports {
            for edge in cycle.windows(2).filter(|edge| edge[0] == *package) {
                let Some(symbols) = graph.symbols_crossing(&edge[0], &edge[1]) else {
                    continue;
                };
                locations.extend(
                    imports
                        .iter()
                        .filter(|(target, _)| symbols.contains(target))
                        .map(|(target, line)| Location {
                            path: (**file).to_string(),
                            range: LocationRange {
                                start_line: *line,
                                ..Default::default()
                            },
                            snippet: target.clone(),
                            side: Side::New,
                        }),
                );
            }
        }
        let Some((location, related)) = locations.split_first() else {
            continue;
        };
        // Cycles are reported starting from whichever node the DFS visited
        // first, which can differ run to run if edge iteration order
        // changes — normalize by rotating to start at the lexicographically
        // smallest package before dedup-checking, so the same real cycle
        // doesn't get reported twice under two different rotations.
        let mut canonical = cycle[..cycle.len() - 1].to_vec();
        let min_idx = canonical
            .iter()
            .enumerate()
            .min_by_key(|(_, s)| s.as_str())
            .map(|(i, _)| i)
            .unwrap_or(0);
        canonical.rotate_left(min_idx);
        canonical.push(canonical[0].clone());
        let cycle_description = describe_cycle_with_symbols(&canonical, graph);
        if !reported.insert(canonical) {
            continue;
        }
        findings.push(AgentFinding {
            source: FindingSource { kind: FindingSourceKind::Analyzer, tool: "autoreview-archgraph".to_string(), rule_id: Some("import-cycle".to_string()), aspect: None, backend: None },
            category: "architecture".to_string(),
            severity: Severity::High,
            confidence: 1.0,
            title: "Import cycle between packages".to_string(),
            message: format!(
                "This diff touches a package involved in a circular import: {cycle_description}. Cyclic package dependencies make it impossible to reason about either package in isolation and often signal a missing shared abstraction — extract the shared pieces into a new package both can depend on."
            ),
            location: location.clone(),
            related_locations: (!related.is_empty()).then(|| related.to_vec()),
            suggestion: None,
            tags: None,
            meta: None,
            suggested_patch: None,
        });
    }

    findings
}

/// Runs archgraph's cycle detection over the whole repo (Go, then
/// Java/Kotlin) and reports any cycle that includes a package the current
/// diff touched. A repo with neither a `go.mod` nor any `.java`/`.kt`
/// files contributes no findings from either half.
pub fn run_archgraph_check(repo_root: &Path, changed_files: &[String]) -> Vec<AgentFinding> {
    let mut findings = Vec::new();

    if let Some(module_path) = discover_go_module_path(repo_root) {
        let changed_go_files: Vec<&String> = changed_files
            .iter()
            .filter(|f| f.ends_with(".go"))
            .collect();
        if !changed_go_files.is_empty() {
            let graph = build_go_import_graph(repo_root, &module_path);
            findings.extend(report_cycles_touching_changed_files(
                repo_root,
                &graph,
                &changed_go_files,
                |f| go_package_for_file(f, &module_path),
                go_imports_with_lines,
            ));
        }
    }

    let changed_java_kotlin_files: Vec<&String> = changed_files
        .iter()
        .filter(|f| f.ends_with(".java") || f.ends_with(".kt"))
        .collect();
    if !changed_java_kotlin_files.is_empty() {
        let graph = build_java_kotlin_import_graph(repo_root);
        findings.extend(report_cycles_touching_changed_files(
            repo_root,
            &graph,
            &changed_java_kotlin_files,
            |f| java_kotlin_package_for_file(repo_root, f),
            java_kotlin_imports_with_lines,
        ));
    }

    findings.extend(web::run(repo_root, changed_files));
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_go_file(dir: &Path, rel_path: &str, content: &str) {
        let path = dir.join(rel_path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }

    #[test]
    fn returns_empty_when_repo_is_not_a_go_module() {
        let dir = tempfile::tempdir().unwrap();
        write_go_file(dir.path(), "main.go", "package main\n");
        let findings = run_archgraph_check(dir.path(), &["main.go".to_string()]);
        assert!(findings.is_empty());
    }

    #[test]
    fn returns_empty_when_no_go_files_changed() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("go.mod"),
            "module github.com/example/myapp\n",
        )
        .unwrap();
        let findings = run_archgraph_check(dir.path(), &["README.md".to_string()]);
        assert!(findings.is_empty());
    }

    #[test]
    fn reports_a_cycle_that_touches_a_changed_package() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("go.mod"),
            "module github.com/example/myapp\n",
        )
        .unwrap();
        write_go_file(
            dir.path(),
            "internal/a/a.go",
            "package a\n\nimport \"github.com/example/myapp/internal/b\"\n\nfunc F() { b.G() }\n",
        );
        write_go_file(
            dir.path(),
            "internal/b/b.go",
            "package b\n\nimport \"github.com/example/myapp/internal/a\"\n\nfunc G() { a.F() }\n",
        );

        let findings = run_archgraph_check(dir.path(), &["internal/a/a.go".to_string()]);
        assert_eq!(findings.len(), 1, "got: {findings:#?}");
        assert_eq!(findings[0].category, "architecture");
        assert_eq!(findings[0].location.range.start_line, 3);
        assert!(findings[0].message.contains("internal/a"));
        assert!(findings[0].message.contains("internal/b"));
    }

    #[test]
    fn reports_the_specific_import_path_crossing_each_edge_in_the_cycle() {
        // Rule engine roadmap item 3: the cycle description must name the
        // actual import that established each edge, not just the two
        // package names.
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("go.mod"),
            "module github.com/example/myapp\n",
        )
        .unwrap();
        write_go_file(
            dir.path(),
            "internal/a/a.go",
            "package a\n\nimport \"github.com/example/myapp/internal/b\"\n\nfunc F() { b.G() }\n",
        );
        write_go_file(
            dir.path(),
            "internal/b/b.go",
            "package b\n\nimport \"github.com/example/myapp/internal/a\"\n\nfunc G() { a.F() }\n",
        );

        let findings = run_archgraph_check(dir.path(), &["internal/a/a.go".to_string()]);
        assert_eq!(findings.len(), 1, "got: {findings:#?}");
        assert!(
            findings[0]
                .message
                .contains("github.com/example/myapp/internal/b"),
            "got: {}",
            findings[0].message
        );
        assert!(
            findings[0]
                .message
                .contains("github.com/example/myapp/internal/a"),
            "got: {}",
            findings[0].message
        );
    }

    #[test]
    fn reports_the_specific_java_class_crossing_each_edge_in_the_cycle() {
        let dir = tempfile::tempdir().unwrap();
        write_source_file(
            dir.path(),
            "src/com/example/a/A.java",
            "package com.example.a;\n\nimport com.example.b.B;\n\nclass A {\n    B b;\n}\n",
        );
        write_source_file(
            dir.path(),
            "src/com/example/b/B.java",
            "package com.example.b;\n\nimport com.example.a.A;\n\nclass B {\n    A a;\n}\n",
        );

        let findings = run_archgraph_check(dir.path(), &["src/com/example/a/A.java".to_string()]);
        assert_eq!(findings.len(), 1, "got: {findings:#?}");
        assert!(
            findings[0].message.contains("com.example.b.B"),
            "must name the specific class, not just the package — got: {}",
            findings[0].message
        );
        assert!(
            findings[0].message.contains("com.example.a.A"),
            "got: {}",
            findings[0].message
        );
    }

    #[test]
    fn does_not_report_a_cycle_the_diff_never_touches() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("go.mod"),
            "module github.com/example/myapp\n",
        )
        .unwrap();
        write_go_file(
            dir.path(),
            "internal/a/a.go",
            "package a\n\nimport \"github.com/example/myapp/internal/b\"\n\nfunc F() { b.G() }\n",
        );
        write_go_file(
            dir.path(),
            "internal/b/b.go",
            "package b\n\nimport \"github.com/example/myapp/internal/a\"\n\nfunc G() { a.F() }\n",
        );
        write_go_file(
            dir.path(),
            "internal/unrelated/u.go",
            "package unrelated\n\nfunc H() {}\n",
        );

        let findings = run_archgraph_check(dir.path(), &["internal/unrelated/u.go".to_string()]);
        assert!(findings.is_empty());
    }

    #[test]
    fn does_not_report_anything_for_an_acyclic_graph() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("go.mod"),
            "module github.com/example/myapp\n",
        )
        .unwrap();
        write_go_file(
            dir.path(),
            "internal/a/a.go",
            "package a\n\nimport \"github.com/example/myapp/internal/b\"\n\nfunc F() { b.G() }\n",
        );
        write_go_file(dir.path(), "internal/b/b.go", "package b\n\nfunc G() {}\n");

        let findings = run_archgraph_check(dir.path(), &["internal/a/a.go".to_string()]);
        assert!(findings.is_empty());
    }

    fn write_source_file(dir: &Path, rel_path: &str, content: &str) {
        let path = dir.join(rel_path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }

    #[test]
    fn returns_empty_when_no_java_or_kotlin_files_changed() {
        let dir = tempfile::tempdir().unwrap();
        let findings = run_archgraph_check(dir.path(), &["README.md".to_string()]);
        assert!(findings.is_empty());
    }

    #[test]
    fn reports_a_java_cycle_that_touches_a_changed_package() {
        let dir = tempfile::tempdir().unwrap();
        write_source_file(
            dir.path(),
            "src/com/example/a/A.java",
            "package com.example.a;\n\nimport com.example.b.B;\n\nclass A {\n    B b;\n}\n",
        );
        write_source_file(
            dir.path(),
            "src/com/example/b/B.java",
            "package com.example.b;\n\nimport com.example.a.A;\n\nclass B {\n    A a;\n}\n",
        );

        let findings = run_archgraph_check(dir.path(), &["src/com/example/a/A.java".to_string()]);
        assert_eq!(findings.len(), 1, "got: {findings:#?}");
        assert_eq!(findings[0].category, "architecture");
        assert!(findings[0].message.contains("com.example.a"));
        assert!(findings[0].message.contains("com.example.b"));
    }

    #[test]
    fn reports_a_kotlin_to_java_cycle_that_touches_a_changed_package() {
        let dir = tempfile::tempdir().unwrap();
        write_source_file(dir.path(), "src/com/example/a/A.kt", "package com.example.a\n\nimport com.example.b.B\n\nclass A {\n    val b: B? = null\n}\n");
        write_source_file(
            dir.path(),
            "src/com/example/b/B.java",
            "package com.example.b;\n\nimport com.example.a.A;\n\nclass B {\n    A a;\n}\n",
        );

        let findings = run_archgraph_check(dir.path(), &["src/com/example/a/A.kt".to_string()]);
        assert_eq!(findings.len(), 1, "got: {findings:#?}");
    }

    #[test]
    fn does_not_report_a_java_cycle_the_diff_never_touches() {
        let dir = tempfile::tempdir().unwrap();
        write_source_file(
            dir.path(),
            "src/com/example/a/A.java",
            "package com.example.a;\n\nimport com.example.b.B;\n\nclass A {\n    B b;\n}\n",
        );
        write_source_file(
            dir.path(),
            "src/com/example/b/B.java",
            "package com.example.b;\n\nimport com.example.a.A;\n\nclass B {\n    A a;\n}\n",
        );
        write_source_file(
            dir.path(),
            "src/com/example/a/U.java",
            "package com.example.a;\n\nclass U {}\n",
        );

        let findings = run_archgraph_check(dir.path(), &["src/com/example/a/U.java".to_string()]);
        assert!(findings.is_empty());
    }
}
