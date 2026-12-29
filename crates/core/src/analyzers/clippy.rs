//! Runs Clippy on workspace packages that contain changed Rust files, then
//! keeps diagnostics whose primary span points to one of those files.

use std::collections::{BTreeSet, HashSet};
use std::path::Path;
use std::process::Command;

use serde::Deserialize;

use autoreview_schema::{
    AgentFinding, ExecutionConfig, FindingSource, FindingSourceKind, Location, LocationRange, Severity, Side,
};

use crate::execution::isolated_cargo::{isolate, IsolatedCargo};
use crate::execution::{run_linter, LinterRun};

#[derive(Debug, Deserialize)]
struct CargoMessage {
    #[serde(default)]
    package_id: String,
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
    label: Option<String>,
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

/// The errors that Clippy printed when it ran in the sandbox. A build can print a
/// lot of anything between them.
struct Sandboxed {
    errors: Vec<(String, ClippyDiagnostic)>,
}

impl Sandboxed {
    fn new(stdout: &str) -> Self {
        let messages = stdout.lines().filter_map(|line| serde_json::from_str::<CargoMessage>(line).ok());
        let diagnostics = messages.filter_map(|message| Some((message.package_id, message.message?)));
        // One without a place is a summary, or tells of the toolchain.
        Self { errors: diagnostics.filter(|(_, diagnostic)| diagnostic.level == "error" && !diagnostic.spans.is_empty()).collect() }
    }

    /// Whether the sandbox can have caused the error: a macro of the build misses a
    /// variable (`env!`), a file (`include!`) or a database (`sqlx::query!`), and can
    /// say so in any words, at any place. The compiler gives most of its own errors a
    /// code, a label or advice, which a macro can't, except for those named here.
    fn is_suspect(error: &ClippyDiagnostic) -> bool {
        const OWN: [&str; 2] = ["cannot find ", "format string"];
        const OF_MACROS: [&str; 3] = ["panicked", "environment variable", "couldn't "];
        let says = |texts: &[&str]| texts.iter().any(|text| error.message.contains(text));
        let is_bare = error.code.is_none() && error.spans.iter().all(|span| span.label.is_none());
        is_bare && !says(&OWN) && (error.children.is_empty() || says(&OF_MACROS))
    }

    /// The first such error, and the packages that have one. What else the compiler
    /// says of them can follow from it.
    fn suspects(&self) -> (Option<String>, HashSet<String>) {
        let mut suspects = self.errors.iter().filter(|(_, error)| Self::is_suspect(error)).peekable();
        let first = suspects.peek().map(|(_, error)| {
            let details = error.children.iter().map(|child| child.message.as_str());
            std::iter::once(error.message.as_str()).chain(details).collect::<Vec<_>>().join("\n")
        });
        (first, suspects.map(|(package, _)| package.clone()).collect())
    }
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
            | "empty_loop"
            | "iter_overeager_cloned"
            | "large_enum_variant"
            | "manual_memcpy"
            | "missing_spin_loop"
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

fn parse_clippy_output(repo_root: &Path, stdout: &str, changed_files: &HashSet<&str>, suspects: &HashSet<String>) -> Vec<AgentFinding> {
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
        // Lints can be errors too, but are right whatever the rest says.
        if is_error && !is_clippy && suspects.contains(&msg.package_id) {
            continue;
        }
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

/// How to have what the sandbox doesn't give.
const WITHOUT_SANDBOX: &str = "built in a sandbox: execution.passEnv and execution.readablePaths give a build more, execution.linterSandbox: none builds without one";

/// Clippy for the reviewed code, whose build scripts and macros it starts.
struct Clippy<'a> {
    repo_root: &'a Path,
    config: &'a ExecutionConfig,
    /// With what made it impossible to download the packages, which only
    /// matters if some aren't there.
    isolated: Option<(IsolatedCargo, Option<String>)>,
}

impl Clippy<'_> {
    fn run(&self, arguments: &[String]) -> anyhow::Result<LinterRun> {
        match &self.isolated {
            Some((cargo, _)) => cargo.run(arguments),
            None => Ok(run_linter(Command::new("cargo").args(arguments).current_dir(self.repo_root), self.repo_root, self.config)?),
        }
    }

    fn collect_output(&self, result: &mut ClippyRun, run: LinterRun, phase: &str, relevant: &HashSet<&str>) {
        let LinterRun { output, stopped } = run;
        let stdout = String::from_utf8_lossy(&output.stdout);
        let sandboxed = self.isolated.as_ref().map(|_| Sandboxed::new(&stdout));
        let (missing, suspects) = sandboxed.as_ref().map(Sandboxed::suspects).unwrap_or_default();
        let mut findings = parse_clippy_output(self.repo_root, &stdout, relevant, &suspects);
        for finding in &mut findings {
            finding.message = self.redact(&finding.message);
        }
        result.findings.extend(findings);
        let failure = if let Some(why) = stopped {
            format!("was {why}")
        } else if let Some(error) = missing {
            format!("failed on an error that the sandbox can have caused: {} ({WITHOUT_SANDBOX})", first_lines(&error))
        } else if !output.status.success() {
            let mut failure = format!("failed ({}): {}", output.status, first_lines(&String::from_utf8_lossy(&output.stderr)));
            // Such as a failed build script. Errors in the code are its own.
            if let Some((_, download)) = self.isolated.as_ref().filter(|_| sandboxed.is_some_and(|run| run.errors.is_empty())) {
                failure += &download.iter().map(|error| format!("; its packages could not be downloaded: {}", first_lines(error))).collect::<String>();
                failure += &format!(" ({WITHOUT_SANDBOX})");
            }
            failure
        } else {
            return;
        };
        result.failures.push(self.redact(&format!("cargo clippy {phase} {failure}")));
    }

    fn redact(&self, text: &str) -> String {
        self.isolated.as_ref().map_or_else(|| text.to_string(), |(cargo, _)| cargo.redact(text))
    }
}

fn first_lines(text: &str) -> String {
    text.lines().take(20).collect::<Vec<_>>().join("\n").trim().to_string()
}

/// Runs Clippy in a sandbox if `config` wants it and bubblewrap works here, and
/// always within its limits.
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

    let isolated = isolate(repo_root, config)?;
    let clippy = Clippy { repo_root, config, isolated };
    let mut arguments: Vec<String> = ["clippy", "--message-format=json", "--quiet"].map(String::from).into();
    if clippy.isolated.is_some() && !config.network {
        arguments.push("--offline".into());
    }
    match changed_packages(repo_root, &relevant) {
        Some(packages) => arguments.extend(packages.into_iter().flat_map(|package| ["--package".to_string(), package])),
        None => arguments.push("--workspace".into()),
    }
    // Keep production findings even when an additional target fails to start.
    let production = clippy.run(&arguments)?;
    let was_stopped = production.stopped.is_some();
    let mut result = ClippyRun::default();
    clippy.collect_output(&mut result, production, "production", &relevant);
    let extra = additional_targets(repo_root, &relevant);
    // They build the same code again.
    if !extra.is_empty() && !was_stopped {
        arguments.extend(extra.into_iter().map(String::from));
        match clippy.run(&arguments) {
            Ok(output) => clippy.collect_output(&mut result, output, "additional targets", &relevant),
            Err(error) => result.failures.push(format!(
                "cargo clippy additional targets could not start: {error}"
            )),
        }
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use autoreview_schema::SandboxMode;

    use super::*;
    use crate::execution::{detect_sandbox, SandboxKind};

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

    /// A package whose `lib.rs` has a finding, linted with `config`.
    fn lint(build: &str, lib: &str, config: &ExecutionConfig) -> ClippyRun {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("src")).unwrap();
        std::fs::write(dir.path().join("Cargo.toml"), "[package]\nname = \"linted\"\nversion = \"0.1.0\"\nedition = \"2021\"\n").unwrap();
        std::fs::write(dir.path().join("build.rs"), build).unwrap();
        std::fs::write(dir.path().join("src/lib.rs"), format!("pub fn old(x: &Vec<u8>) -> usize {{ x.len() }}\n{lib}")).unwrap();
        let result = run_clippy_with_status(dir.path(), &["src/lib.rs".to_owned()], config).unwrap();
        // What the build wrote stays in its copy.
        assert!(!is_isolated(config) || !dir.path().join("src/made.rs").exists());
        result
    }

    fn rules(result: &ClippyRun) -> Vec<&str> {
        result.findings.iter().map(|finding| finding.source.rule_id.as_deref().unwrap_or("error")).collect()
    }

    fn is_isolated(config: &ExecutionConfig) -> bool {
        config.linter_sandbox == SandboxMode::Auto && detect_sandbox() == SandboxKind::Bubblewrap
    }

    #[test]
    fn a_build_script_reaches_nothing_outside() {
        if !clippy_available() || !is_isolated(&ExecutionConfig::default()) {
            return;
        }
        let secret = tempfile::NamedTempFile::new_in(dirs::home_dir().unwrap()).unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let build = format!(
            r#"fn main() {{
    assert!(std::fs::read({path:?}).is_err(), "read a file");
    let _ = std::fs::write({path:?}, "changed");
    assert!(std::net::TcpStream::connect({address:?}).is_err(), "made a connection");
    std::fs::write("src/made.rs", "pub fn made() {{}}").unwrap();
}}"#,
            path = secret.path(),
            address = listener.local_addr().unwrap().to_string(),
        );
        let result = lint(&build, "mod made;\npub use made::made;\n", &ExecutionConfig::default());
        assert!(result.failures.is_empty(), "{:?}", result.failures);
        assert_eq!(rules(&result), ["clippy::ptr_arg"]);
        assert_eq!(std::fs::read(secret.path()).unwrap(), b"");
        // Without the sandbox it does, so the script tries the right things.
        let config = ExecutionConfig { linter_sandbox: SandboxMode::None, ..Default::default() };
        assert!(lint(&build, "", &config).failures[0].contains("read a file"));
    }

    #[test]
    fn an_error_of_a_macro_is_a_gap_only_in_the_sandbox() {
        if !clippy_available() || !is_isolated(&ExecutionConfig::default()) {
            return;
        }
        let missing = "pub const TOKEN: &str = env!(\"NOT_IN_THE_SANDBOX\");\npub const N: usize = MISSING;\n";
        let inside = lint("fn main() {}", missing, &ExecutionConfig::default());
        assert!(!rules(&inside).contains(&"error") && !rules(&inside).contains(&"E0425"), "{:?}", rules(&inside));
        assert!(inside.failures[0].contains("NOT_IN_THE_SANDBOX") && inside.failures[0].contains("execution.linterSandbox"), "{:?}", inside.failures);
        let config = ExecutionConfig { linter_sandbox: SandboxMode::None, ..Default::default() };
        assert!(rules(&lint("fn main() {}", missing, &config)).contains(&"error"));
        // The code's own errors are findings, and no reason to turn it off.
        let own = lint("fn main() {}", "pub const N: usize = MISSING;\n", &ExecutionConfig::default());
        assert!(rules(&own).contains(&"E0425") && !own.failures[0].contains("linterSandbox"), "{:?}", own.failures);
        // `PATH` stands for a variable with a secret, as a test can't set one.
        let config = ExecutionConfig { pass_env: vec!["PATH".into()], ..Default::default() };
        let script = lint("fn main() { panic!(\"no database {}\", std::env::var(\"PATH\").unwrap()) }", "", &config);
        assert!(script.failures[0].contains("[PATH]") && !script.failures[0].contains(&std::env::var("PATH").unwrap()));
        assert!(script.failures[0].contains("no database") && script.failures[0].contains("linterSandbox"), "{:?}", script.failures);
    }

    /// A workspace with `packages`, each its manifest's end, and its `lib.rs`.
    fn workspace(packages: &[(&str, &str, &str)]) -> (tempfile::TempDir, Vec<String>) {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("Cargo.toml"), "[workspace]\nresolver = \"2\"\nmembers = [\"*\"]\nexclude = [\"target\"]\n").unwrap();
        let files = packages.iter().map(|(name, manifest, lib)| {
            std::fs::create_dir_all(dir.path().join(name).join("src")).unwrap();
            std::fs::write(dir.path().join(name).join("Cargo.toml"), format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n{manifest}")).unwrap();
            std::fs::write(dir.path().join(name).join("src/lib.rs"), lib).unwrap();
            format!("{name}/src/lib.rs")
        });
        let files = files.collect();
        (dir, files)
    }

    #[test]
    fn a_macro_of_the_project_that_fails_is_a_gap_and_the_rest_is_found() {
        if !clippy_available() || !is_isolated(&ExecutionConfig::default()) {
            return;
        }
        let macros = r#"
use proc_macro::{Delimiter, Group, Ident, Punct, Spacing, Literal, TokenStream, TokenTree};
#[proc_macro_derive(Panics)]
pub fn panics(_: TokenStream) -> TokenStream { panic!("no database") }
/// As `syn::Error` does it: the error has the place of the input.
#[proc_macro]
pub fn tells(input: TokenStream) -> TokenStream {
    let span = input.into_iter().next().unwrap().span();
    let mut text = Literal::string("no database"); text.set_span(span);
    let mut group = Group::new(Delimiter::Brace, TokenStream::from(TokenTree::from(text))); group.set_span(span);
    let mut mark = Punct::new('!', Spacing::Alone); mark.set_span(span);
    [TokenTree::from(Ident::new("compile_error", span)), mark.into(), group.into()].into_iter().collect()
}
"#;
        // Cargo stops at an error, so the sound one has to come first.
        let uses = "[dependencies]\nmacros = { path = \"../macros\" }\nsound = { path = \"../sound\" }\n";
        for code in ["#[derive(macros::Panics)]\npub struct A;\npub const N: usize = MISSING;\n", "macros::tells!(a);\n"] {
            let sound = "pub fn old(x: &Vec<u8>) -> usize { x.len() }\n";
            let (dir, files) = workspace(&[("macros", "[lib]\nproc-macro = true\n", macros), ("broken", uses, code), ("sound", "", sound)]);
            let result = run_clippy_with_status(dir.path(), &files, &ExecutionConfig::default()).unwrap();
            assert_eq!(rules(&result), ["clippy::ptr_arg"], "{code}: {:?}", result.failures);
            assert!(result.failures[0].contains("no database") && result.failures[0].contains("linterSandbox"), "{:?}", result.failures);
        }
    }

    #[test]
    fn only_compile_errors_beside_a_suspect_one_are_left_out() {
        let line = |package: &str, code: &str| format!(r#"{{"reason":"compiler-message","package_id":"{package}","message":{{"message":"x","code":{{"code":"{code}"}},"level":"error","spans":[{{"file_name":"src/lib.rs","line_start":1,"line_end":1,"column_start":1,"column_end":1,"is_primary":true,"text":[]}}],"children":[]}}}}"#);
        let changed = HashSet::from(["src/lib.rs"]);
        let kept = |package: &str, code: &str| parse_clippy_output(Path::new("."), &line(package, code), &changed, &HashSet::from(["a".to_string()])).len();
        assert_eq!([kept("a", "E0425"), kept("a", "clippy::eq_op"), kept("b", "E0425")], [0, 1, 1]);
    }

    #[test]
    fn errors_of_the_code_itself_stay_findings() {
        if !clippy_available() || !is_isolated(&ExecutionConfig::default()) {
            return;
        }
        for code in ["pub fn a( {}\n", "pub fn a() { no_such_macro!() }\n", "pub fn a() { println!(\"{}\") }\n", "pub fn a() {\n", "pub fn a<'a, 'b>(_: &'a str, b: &'b str) -> &'a str { b }\n", "pub fn a() { fn s<T: Send>(_: T) {} async fn g() {} s(async { let r = std::rc::Rc::new(1); g().await; drop(r); }) }\n"] {
            let result = lint("fn main() {}", code, &ExecutionConfig::default());
            assert!(rules(&result).contains(&"error") && !result.failures[0].contains("linterSandbox"), "{code}: {:?}", result.failures);
        }
    }

    #[test]
    fn what_macros_say_is_told_from_the_compilers_own_errors() {
        // As the compiler prints them, shortened.
        let is_suspect = |message: &str, label: &str, child: &str| {
            let children = if child.is_empty() { String::new() } else { format!(r#"{{"message":"{child}"}}"#) };
            let label = if label.is_empty() { "null".to_string() } else { format!("{label:?}") };
            Sandboxed::is_suspect(&serde_json::from_str(&format!(r#"{{"message":"{message}","code":null,"level":"error","spans":[{{"file_name":"src/lib.rs","line_start":1,"line_end":1,"column_start":1,"column_end":1,"is_primary":true,"label":{label}}}],"children":[{children}]}}"#)).unwrap())
        };
        assert!(is_suspect("proc-macro derive panicked", "", "message: no database"));
        assert!(is_suspect("environment variable `A` not defined at compile time", "", "use `std::env::var`"));
        assert!(is_suspect("couldn't read `src/a.txt`: No such file or directory (os error 2)", "", ""));
        assert!(is_suspect("set DATABASE_URL to use query macros online", "", ""));
        assert!(!is_suspect("lifetime may not live long enough", "lifetime `'a` defined here", "consider adding a bound"));
        assert!(!is_suspect("character literal may only contain one codepoint", "", "if you meant to write a string"));
        assert!(!is_suspect("cannot find macro `a` in this scope", "", ""));
        assert!(!is_suspect("1 positional argument in format string, but no arguments were given", "", ""));
    }

    #[cfg(unix)]
    #[test]
    fn a_link_in_place_of_the_lock_file_is_not_followed() {
        if !clippy_available() || !is_isolated(&ExecutionConfig::default()) {
            return;
        }
        let elsewhere = tempfile::tempdir().unwrap();
        let (dir, files) = workspace(&[("one", "", "pub fn old(x: &Vec<u8>) -> usize { x.len() }\n")]);
        let made = elsewhere.path().join("made");
        std::os::unix::fs::symlink(&made, dir.path().join("Cargo.lock")).unwrap();
        run_clippy_with_status(dir.path(), &files, &ExecutionConfig::default()).unwrap();
        assert!(!made.exists());
        // The workspace can be another than that at the top.
        std::fs::create_dir(dir.path().join("ws")).unwrap();
        std::fs::rename(dir.path().join("Cargo.lock"), dir.path().join("ws/Cargo.lock")).unwrap();
        std::fs::write(dir.path().join("ws/Cargo.toml"), "[workspace]\nmembers = [\"..\"]\n").unwrap();
        std::fs::write(dir.path().join("Cargo.toml"), "[package]\nname = \"top\"\nversion = \"0.1.0\"\nedition = \"2021\"\nworkspace = \"ws\"\n[lib]\npath = \"one/src/lib.rs\"\n").unwrap();
        run_clippy_with_status(dir.path(), &files, &ExecutionConfig::default()).unwrap();
        assert!(!made.exists());
        // Its directory can be a link, also to the checkout itself.
        std::fs::rename(dir.path().join("ws"), dir.path().join("w")).unwrap();
        std::os::unix::fs::symlink(dir.path().join("w"), dir.path().join("ws")).unwrap();
        run_clippy_with_status(dir.path(), &files, &ExecutionConfig::default()).unwrap();
        assert!(!made.exists());
    }

    #[test]
    fn maps_known_clippy_categories_without_guessing_unknown_ids() {
        assert_eq!(
            diagnostic_category(Some("clippy::regex_creation_in_loops")),
            "performance"
        );
        assert_eq!(
            diagnostic_category(Some("clippy::missing_spin_loop")),
            "performance"
        );
        assert_eq!(
            diagnostic_category(Some("clippy::empty_loop")),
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
        let findings = parse_clippy_output(Path::new("."), line, &changed, &HashSet::new());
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
        assert!(parse_clippy_output(Path::new("."), line, &changed, &HashSet::new()).is_empty());
    }

    #[test]
    fn ignores_non_compiler_message_lines() {
        let line = r#"{"reason":"compiler-artifact"}"#;
        let changed = std::collections::HashSet::from(["src/lib.rs"]);
        assert!(parse_clippy_output(Path::new("."), line, &changed, &HashSet::new()).is_empty());
    }

    #[test]
    fn ignores_non_clippy_lint_codes() {
        let line = r#"{"reason":"compiler-message","package_id":"x","manifest_path":"x","target":{"kind":["lib"],"crate_types":["lib"],"name":"x","src_path":"x","edition":"2021","doc":true,"doctest":true,"test":true},"message":{"rendered":"x","message":"unused variable","code":{"code":"unused_variables","explanation":null},"level":"warning","spans":[{"file_name":"src/lib.rs","byte_start":0,"byte_end":1,"line_start":1,"line_end":1,"column_start":1,"column_end":1,"is_primary":true,"text":[],"label":null,"suggested_replacement":null,"suggestion_applicability":null,"expansion":null}],"children":[],"$message_type":"diagnostic"}}"#;
        let changed = std::collections::HashSet::from(["src/lib.rs"]);
        assert!(parse_clippy_output(Path::new("."), line, &changed, &HashSet::new()).is_empty());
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
