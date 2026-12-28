//! Runs Clippy on workspace packages that contain changed Rust files, then
//! keeps diagnostics whose primary span points to one of those files.

use std::collections::{BTreeSet, HashSet};
use std::path::Path;
use std::process::Command;

use serde::Deserialize;

use autoreview_schema::{
    AgentFinding, ExecutionConfig, FindingSource, FindingSourceKind, Location, LocationRange, Severity, Side,
};

use crate::execution::{run_linter, LinterRun};

#[derive(Debug, Deserialize)]
struct CargoMessage {
    reason: String,
    #[serde(default)]
    message: Option<ClippyDiagnostic>,
}

#[derive(Debug, Deserialize)]
struct ClippyDiagnostic {
    level: String,
    message: String,
    code: Option<ClippyCode>,
    spans: Vec<ClippySpan>,
    /// `help:` sub-diagnostics, which carry the suggested replacements.
    #[serde(default)]
    children: Vec<ClippyChild>,
}

#[derive(Debug, Deserialize)]
struct ClippyChild {
    message: String,
    #[serde(default)]
    spans: Vec<ClippySpan>,
}

#[derive(Debug, Deserialize)]
struct ClippyCode {
    code: String,
}

#[derive(Debug, Deserialize)]
struct ClippySpan {
    is_primary: bool,
    file_name: String,
    line_start: u32,
    line_end: u32,
    column_start: u32,
    column_end: u32,
    #[serde(default)]
    text: Vec<ClippySourceLine>,
    #[serde(default)]
    byte_start: usize,
    #[serde(default)]
    byte_end: usize,
    #[serde(default)]
    suggested_replacement: Option<String>,
    #[serde(default)]
    suggestion_applicability: Option<String>,
}

/// The fix rustc or clippy rates safe to apply mechanically
/// (`MachineApplicable`), as a patch against `path`.
fn machine_fix(repo_root: &Path, diagnostic: &ClippyDiagnostic, path: &str) -> Option<autoreview_schema::Suggestion> {
    let mut description = None;
    let mut edits = Vec::new();
    for child in &diagnostic.children {
        for span in &child.spans {
            let (Some(text), Some("MachineApplicable")) =
                (&span.suggested_replacement, span.suggestion_applicability.as_deref())
            else {
                continue;
            };
            if span.file_name.replace(std::path::MAIN_SEPARATOR, "/") != path {
                return None;
            }
            description.get_or_insert_with(|| child.message.clone());
            edits.push(crate::text_edits::TextEdit { start: span.byte_start, end: span.byte_end, text: text.clone() });
        }
    }
    let patch = crate::text_edits::patch_for_edits(repo_root, path, &edits)?;
    Some(crate::text_edits::tool_suggestion(description?, patch))
}

#[derive(Debug, Deserialize)]
struct ClippySourceLine {
    text: String,
}

fn map_severity(level: &str) -> Severity {
    match level {
        "error" => Severity::High,
        "warning" => Severity::Medium,
        "note" | "help" => Severity::Low,
        _ => Severity::Medium,
    }
}

fn diagnostic_category(code: Option<&str>) -> &'static str {
    match code.and_then(|code| code.strip_prefix("clippy::")) {
        Some(
            "await_holding_lock"
            | "await_holding_refcell_ref"
            | "infinite_iter"
            | "invalid_regex"
            | "out_of_bounds_indexing"
            | "suspicious_open_options"
            | "unused_io_amount"
            | "zombie_processes"
            | "lines_filter_map_ok"
            | "let_underscore_future"
            | "assertions_on_constants"
            | "should_panic_without_expect"
            | "fallible_impl_from"
            | "uninit_vec",
        ) => "correctness",
        Some(
            "box_collection"
            | "iter_overeager_cloned"
            | "large_enum_variant"
            | "manual_memcpy"
            | "readonly_write_lock"
            | "redundant_allocation"
            | "regex_creation_in_loops"
            | "result_large_err"
            | "slow_vector_initialization"
            | "format_push_string",
        ) => "performance",
        Some(
            "cognitive_complexity"
            | "too_many_arguments"
            | "type_complexity"
            | "ptr_arg"
            | "return_self_not_must_use"
            | "missing_errors_doc"
            | "missing_safety_doc"
            | "undocumented_unsafe_blocks",
        ) => "design",
        Some(_) => "style",
        None => "correctness",
    }
}

fn is_relevant_source_file(path: &str) -> bool {
    Path::new(path).extension().and_then(|e| e.to_str()) == Some("rs")
}

fn parse_clippy_output(repo_root: &Path, stdout: &str, changed_files: &HashSet<&str>) -> Vec<AgentFinding> {
    let mut findings = Vec::new();
    let mut seen = HashSet::new();
    for line in stdout.lines() {
        let Ok(msg) = serde_json::from_str::<CargoMessage>(line) else {
            continue;
        };
        if msg.reason != "compiler-message" {
            continue;
        }
        let Some(diagnostic) = msg.message else {
            continue;
        };
        let code = diagnostic.code.as_ref().map(|code| code.code.as_str());
        let is_clippy = code.is_some_and(|code| code.starts_with("clippy::"));
        let is_error = diagnostic.level == "error";
        if !(is_error
            || diagnostic.level == "warning" && (is_clippy || code == Some("unused_must_use")))
        {
            continue;
        }
        let Some((span, path)) = diagnostic
            .spans
            .iter()
            .filter(|span| span.is_primary)
            .find_map(|span| {
                let path = span.file_name.replace(std::path::MAIN_SEPARATOR, "/");
                changed_files
                    .contains(path.as_str())
                    .then_some((span, path))
            })
        else {
            continue;
        };
        if !seen.insert((
            path.clone(),
            span.line_start,
            span.column_start,
            code.map(str::to_owned),
            diagnostic.message.clone(),
        )) {
            continue;
        }

        let suggestion = machine_fix(repo_root, &diagnostic, &path);
        findings.push(AgentFinding {
            source: FindingSource {
                kind: FindingSourceKind::Analyzer,
                tool: "clippy".to_string(),
                rule_id: code.map(str::to_owned),
                aspect: None,
                backend: None,
            },
            category: diagnostic_category(code).to_string(),
            severity: map_severity(&diagnostic.level),
            confidence: 1.0,
            title: code.unwrap_or("Rust compiler error").to_string(),
            message: diagnostic.message.clone(),
            location: Location {
                path,
                range: LocationRange {
                    start_line: span.line_start,
                    start_col: Some(span.column_start),
                    end_line: Some(span.line_end),
                    end_col: Some(span.column_end),
                },
                snippet: span
                    .text
                    .iter()
                    .map(|line| line.text.as_str())
                    .collect::<Vec<_>>()
                    .join("\n"),
                side: Side::New,
            },
            related_locations: None,
            suggestion,
            tags: None,
            meta: None,
            suggested_patch: None,
        });
    }
    findings
}

fn changed_packages(repo_root: &Path, changed_files: &HashSet<&str>) -> Option<BTreeSet<String>> {
    let root = repo_root.canonicalize().ok()?;
    let metadata = super::cargo_review::load_cargo_metadata(&root.join("Cargo.toml")).ok()?;
    let members: Vec<_> = metadata
        .packages
        .iter()
        .filter(|package| metadata.workspace_members.contains(&package.id))
        .filter_map(|package| {
            package
                .manifest_path
                .parent()?
                .canonicalize()
                .ok()
                .map(|directory| (directory, &package.name))
        })
        .collect();
    let mut packages = BTreeSet::new();
    for file in changed_files {
        let absolute = root.join(file);
        let (_, package) = members
            .iter()
            .filter(|(directory, _)| absolute.starts_with(directory))
            .max_by_key(|(directory, _)| directory.components().count())?;
        packages.insert((*package).clone());
    }
    Some(packages)
}

fn additional_targets(repo_root: &Path, relevant: &HashSet<&str>) -> Vec<&'static str> {
    let includes = |name| {
        relevant
            .iter()
            .any(|path| path.split('/').any(|part| part == name))
    };
    let mut targets = Vec::new();
    if includes("tests")
        || relevant.iter().any(|path| {
            std::fs::read_to_string(repo_root.join(path))
                .is_ok_and(|source| super::rust_review::contains_inline_tests(&source))
        })
    {
        targets.push("--tests");
    }
    if includes("examples") {
        targets.push("--examples");
    }
    if includes("benches") {
        targets.push("--benches");
    }
    targets
}

/// Findings and incomplete invocations are reported independently: a compiler
/// error in one target does not invalidate diagnostics from another target.
#[derive(Default)]
pub struct ClippyRun {
    pub findings: Vec<AgentFinding>,
    pub failures: Vec<String>,
}

pub fn run_clippy(repo_root: &Path, changed_files: &[String]) -> anyhow::Result<Vec<AgentFinding>> {
    let result = run_clippy_with_status(repo_root, changed_files, &ExecutionConfig::default())?;
    if result.findings.is_empty() && !result.failures.is_empty() {
        anyhow::bail!("{}", result.failures.join("; "));
    }
    Ok(result.findings)
}

/// `config` has the limits of a run, which can start build scripts and macros of
/// the reviewed code.
pub fn run_clippy_with_status(
    repo_root: &Path,
    changed_files: &[String],
    config: &ExecutionConfig,
) -> anyhow::Result<ClippyRun> {
    let relevant: HashSet<&str> = changed_files
        .iter()
        .map(String::as_str)
        .filter(|p| is_relevant_source_file(p) && repo_root.join(p).is_file())
        .collect();
    if relevant.is_empty() || !repo_root.join("Cargo.toml").exists() {
        return Ok(ClippyRun::default());
    }

    let mut command = Command::new("cargo");
    command
        .args(["clippy", "--message-format=json", "--quiet"])
        .current_dir(repo_root);
    match changed_packages(repo_root, &relevant) {
        Some(packages) => {
            for package in packages {
                command.arg("--package").arg(package);
            }
        }
        None => {
            command.arg("--workspace");
        }
    }
    // Keep production findings even when an additional target fails to start.
    let production = run_linter(&mut command, repo_root, config)?;
    let was_stopped = production.stopped.is_some();
    let mut result = ClippyRun::default();
    collect_output(repo_root, &mut result, production, "production", &relevant);
    let extra = additional_targets(repo_root, &relevant);
    // They build the same code again.
    if !extra.is_empty() && !was_stopped {
        match run_linter(command.args(extra), repo_root, config) {
            Ok(output) => collect_output(repo_root, &mut result, output, "additional targets", &relevant),
            Err(error) => result.failures.push(format!(
                "cargo clippy additional targets could not start: {error}"
            )),
        }
    }
    Ok(result)
}

fn collect_output(
    repo_root: &Path,
    result: &mut ClippyRun,
    run: LinterRun,
    phase: &str,
    relevant: &HashSet<&str>,
) {
    let LinterRun { output, stopped } = run;
    result.findings.extend(parse_clippy_output(
        repo_root,
        &String::from_utf8_lossy(&output.stdout),
        relevant,
    ));
    if let Some(why) = stopped {
        result.failures.push(format!("cargo clippy {phase} was {why}"));
    } else if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let excerpt = stderr.lines().take(20).collect::<Vec<_>>().join("\n");
        result.failures.push(format!(
            "cargo clippy {phase} failed ({}): {}",
            output.status,
            excerpt.trim()
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn clippy_available() -> bool {
        Command::new("cargo")
            .args(["clippy", "--version"])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }

    #[cfg(unix)]
    #[test]
    fn a_build_script_that_uses_too_much_stops_clippy_once() {
        if !clippy_available() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("src")).unwrap();
        std::fs::write(dir.path().join("Cargo.toml"), "[package]\nname = \"greedy\"\nversion = \"0.1.0\"\nedition = \"2021\"\n").unwrap();
        std::fs::write(dir.path().join("src/lib.rs"), "#[cfg(test)]\nmod tests {}\n").unwrap();
        std::fs::write(
            dir.path().join("build.rs"),
            "fn main() { let filled = vec![1u8; 800_000_000]; std::thread::sleep(std::time::Duration::from_secs(30)); println!(\"{}\", filled[7]); }",
        )
        .unwrap();
        let mut config = ExecutionConfig::default();
        config.limits.memory_mb = Some(500);
        let result = run_clippy_with_status(dir.path(), &["src/lib.rs".to_owned()], &config).unwrap();
        assert_eq!(result.failures, ["cargo clippy production was stopped, as it used more than 500 MB of memory (execution.limits.memoryMb)"]);
    }

    #[test]
    fn maps_known_clippy_categories_without_guessing_unknown_ids() {
        assert_eq!(
            diagnostic_category(Some("clippy::regex_creation_in_loops")),
            "performance"
        );
        assert_eq!(
            diagnostic_category(Some("clippy::await_holding_lock")),
            "correctness"
        );
        assert_eq!(
            diagnostic_category(Some("clippy::type_complexity")),
            "design"
        );
        assert_eq!(
            diagnostic_category(Some("clippy::needless_return")),
            "style"
        );
        assert_eq!(diagnostic_category(Some("E0308")), "correctness");
        assert_eq!(diagnostic_category(None), "correctness");
    }

    #[test]
    fn parses_a_real_compiler_message_line_into_a_finding() {
        let line = r#"{"reason":"compiler-message","package_id":"x","manifest_path":"x","target":{"kind":["lib"],"crate_types":["lib"],"name":"x","src_path":"x","edition":"2021","doc":true,"doctest":true,"test":true},"message":{"rendered":"warning: this could be simplified","message":"this could be simplified","code":{"code":"clippy::needless_return","explanation":null},"level":"warning","spans":[{"file_name":"src/lib.rs","byte_start":0,"byte_end":1,"line_start":10,"line_end":10,"column_start":5,"column_end":20,"is_primary":true,"text":[],"label":null,"suggested_replacement":null,"suggestion_applicability":null,"expansion":null}],"children":[],"$message_type":"diagnostic"}}"#;
        let changed = std::collections::HashSet::from(["src/lib.rs"]);
        let findings = parse_clippy_output(Path::new("."), line, &changed);
        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings[0].source.rule_id.as_deref(),
            Some("clippy::needless_return")
        );
        assert_eq!(findings[0].category, "style");
        assert_eq!(findings[0].location.range.start_line, 10);
    }

    #[test]
    fn ignores_messages_for_files_outside_the_changed_set() {
        let line = r#"{"reason":"compiler-message","package_id":"x","manifest_path":"x","target":{"kind":["lib"],"crate_types":["lib"],"name":"x","src_path":"x","edition":"2021","doc":true,"doctest":true,"test":true},"message":{"rendered":"x","message":"x","code":{"code":"clippy::needless_return","explanation":null},"level":"warning","spans":[{"file_name":"src/other.rs","byte_start":0,"byte_end":1,"line_start":1,"line_end":1,"column_start":1,"column_end":1,"is_primary":true,"text":[],"label":null,"suggested_replacement":null,"suggestion_applicability":null,"expansion":null}],"children":[],"$message_type":"diagnostic"}}"#;
        let changed = std::collections::HashSet::from(["src/lib.rs"]);
        assert!(parse_clippy_output(Path::new("."), line, &changed).is_empty());
    }

    #[test]
    fn ignores_non_compiler_message_lines() {
        let line = r#"{"reason":"compiler-artifact"}"#;
        let changed = std::collections::HashSet::from(["src/lib.rs"]);
        assert!(parse_clippy_output(Path::new("."), line, &changed).is_empty());
    }

    #[test]
    fn ignores_non_clippy_lint_codes() {
        let line = r#"{"reason":"compiler-message","package_id":"x","manifest_path":"x","target":{"kind":["lib"],"crate_types":["lib"],"name":"x","src_path":"x","edition":"2021","doc":true,"doctest":true,"test":true},"message":{"rendered":"x","message":"unused variable","code":{"code":"unused_variables","explanation":null},"level":"warning","spans":[{"file_name":"src/lib.rs","byte_start":0,"byte_end":1,"line_start":1,"line_end":1,"column_start":1,"column_end":1,"is_primary":true,"text":[],"label":null,"suggested_replacement":null,"suggestion_applicability":null,"expansion":null}],"children":[],"$message_type":"diagnostic"}}"#;
        let changed = std::collections::HashSet::from(["src/lib.rs"]);
        assert!(parse_clippy_output(Path::new("."), line, &changed).is_empty());
    }

    #[test]
    fn run_clippy_returns_empty_when_no_changed_file_is_rust() {
        let findings = run_clippy(
            Path::new("/nonexistent-repo-root"),
            &["main.go".to_string()],
        )
        .unwrap();
        assert!(findings.is_empty());
    }

    #[test]
    fn run_clippy_finds_a_real_seeded_issue_in_a_temp_cargo_project() {
        if !clippy_available() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname = \"scratch\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        // A textbook clippy::needless_return lint.
        std::fs::write(
            dir.path().join("src/lib.rs"),
            "pub fn f(x: i32) -> i32 {\n    return x + 1;\n}\n",
        )
        .unwrap();

        let findings = run_clippy(dir.path(), &["src/lib.rs".to_string()]).unwrap();
        assert!(
            findings
                .iter()
                .any(|f| f.source.rule_id.as_deref() == Some("clippy::needless_return")),
            "got: {findings:#?}"
        );
        // Clippy rates this fix machine-applicable, so it comes with a patch.
        let finding = findings
            .iter()
            .find(|f| f.source.rule_id.as_deref() == Some("clippy::needless_return"))
            .unwrap();
        let patch = finding.suggestion.as_ref().and_then(|s| s.patch.as_deref()).unwrap();
        assert!(patch.contains("-    return x + 1;\n+    x + 1\n"), "{patch}");
    }

    #[test]
    fn runs_the_test_target_and_surfaces_compiler_must_use_warnings() {
        if !clippy_available() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname = \"scratch_tests\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::create_dir_all(dir.path().join("examples")).unwrap();
        std::fs::write(
            dir.path().join("examples/unrelated.rs"),
            "compile_error!(\"unrelated example\");\nfn main() {}",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("src/lib.rs"),
            r#"
pub fn outcome() -> Result<(), &'static str> { Ok(()) }

#[cfg(not(test))]
pub fn ignores_production_outcome() { outcome(); }

#[cfg(test)]
mod tests {
    #[test]
    fn ignores_outcome() { super::outcome(); }
}
"#,
        )
        .unwrap();
        let clean_run = run_clippy_with_status(dir.path(), &["src/lib.rs".to_owned()], &ExecutionConfig::default()).unwrap();
        assert!(clean_run.failures.is_empty(), "{:?}", clean_run.failures);
        assert_eq!(
            clean_run
                .findings
                .iter()
                .filter(|finding| {
                    finding.source.rule_id.as_deref() == Some("unused_must_use")
                        && finding.category == "correctness"
                })
                .count(),
            2,
            "{:#?}",
            clean_run.findings
        );

        std::fs::create_dir_all(dir.path().join("tests")).unwrap();
        std::fs::write(
            dir.path().join("tests/unrelated.rs"),
            "compile_error!(\"unrelated integration test\");",
        )
        .unwrap();
        let result = run_clippy_with_status(dir.path(), &["src/lib.rs".to_owned()], &ExecutionConfig::default()).unwrap();
        assert!(
            result.findings.iter().any(|finding| {
                finding.source.rule_id.as_deref() == Some("unused_must_use")
                    && finding
                        .location
                        .snippet
                        .contains("ignores_production_outcome")
            }),
            "{:#?}",
            result.findings
        );
        assert_eq!(result.failures.len(), 1);
        assert!(
            result.failures[0].contains("additional targets failed"),
            "{:?}",
            result.failures
        );
    }
}
