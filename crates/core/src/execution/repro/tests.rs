use std::sync::Mutex;

use autoreview_schema::{
    ExecutionConfig, FindingFingerprints, FindingSource, Location, LocationRange, Side as LineSide,
};

use super::*;
use crate::agents::claude_code::InvokeResult;
use crate::execution::SandboxKind;
use crate::execution::ExecutionEnv;

struct Scripted {
    responses: Mutex<Vec<String>>,
    prompts: Mutex<Vec<String>>,
}

impl Scripted {
    fn new(responses: &[String]) -> Self {
        Self { responses: Mutex::new(responses.to_vec()), prompts: Mutex::new(Vec::new()) }
    }
}

impl AgentBackend for Scripted {
    fn invoke(&self, req: &InvokeRequest) -> anyhow::Result<InvokeResult> {
        self.prompts.lock().unwrap().push(req.prompt.clone());
        let mut responses = self.responses.lock().unwrap();
        anyhow::ensure!(!responses.is_empty(), "no more scripted responses");
        Ok(InvokeResult { final_text: responses.remove(0), usage: Usage::default(), wall_ms: 1 })
    }
}

fn finding(path: &str, severity: Severity, confidence: f64) -> Finding {
    Finding {
        id: path.to_string(),
        fingerprints: FindingFingerprints { primary: path.to_string(), secondary: None },
        source: FindingSource {
            kind: FindingSourceKind::Agent,
            tool: "claude-code".into(),
            rule_id: None,
            aspect: Some("correctness".into()),
            backend: None,
        },
        category: "correctness".into(),
        severity,
        confidence,
        title: "Clamp returns hi-1 at the limit".into(),
        message: "Clamp(5, 5) returns 4; values equal to hi should be kept.".into(),
        location: Location {
            path: path.into(),
            range: LocationRange { start_line: 4, ..Default::default() },
            snippet: "if v >= hi {".into(),
            side: LineSide::New,
        },
        related_locations: None,
        suggestion: None,
        tags: None,
        meta: None,
    }
}

const BASE: &str = "package demo\n\nfunc Clamp(v, hi int) int {\n\tif v > hi {\n\t\treturn hi\n\t}\n\treturn v\n}\n";
const HEAD: &str = "package demo\n\nfunc Clamp(v, hi int) int {\n\tif v >= hi {\n\t\treturn hi - 1\n\t}\n\treturn v\n}\n";
const GOOD_TEST: &str = "package demo\n\nimport \"testing\"\n\nfunc TestAutoreviewReproClamp(t *testing.T) {\n\tif got := Clamp(5, 5); got != 5 {\n\t\tt.Fatalf(\"Clamp(5, 5) = %d, want 5\", got)\n\t}\n}\n";
const BROKEN_TEST: &str = "package demo\n\nimport \"testing\"\n\nfunc TestAutoreviewReproClamp(t *testing.T) {\n\tif got := Clampp(5, 5); got != 5 {\n\t\tt.Fatal(got)\n\t}\n}\n";
const PASSING_TEST: &str = "package demo\n\nimport \"testing\"\n\nfunc TestAutoreviewReproClamp(t *testing.T) {\n\tif got := Clamp(1, 5); got != 1 {\n\t\tt.Fatal(got)\n\t}\n}\n";

fn draft(code: &str) -> String {
    let json = serde_json::json!({
        "skip": false,
        "reason": "Clamp at the limit",
        "file": "clamp_autoreview_test.go",
        "mode": "create",
        "name": "TestAutoreviewReproClamp",
        "code": code,
    });
    format!("I read clamp.go.\n```json\n{json}\n```")
}

fn verdict(demonstrates: bool) -> String {
    judged(demonstrates, true)
}

fn judged(demonstrates: bool, at_location: bool) -> String {
    format!(
        "```json\n{{\"demonstrates\": {demonstrates}, \"at_location\": {at_location}, \"reason\": \"the assertion shows hi-1\"}}\n```"
    )
}

/// Base and head checkouts of a one-function Go module, or `None` when Go
/// is not installed.
fn go_env() -> Option<(tempfile::TempDir, ExecutionEnv)> {
    let go = std::process::Command::new("go").arg("version").output();
    if !go.is_ok_and(|output| output.status.success()) {
        return None;
    }
    let scratch = tempfile::tempdir().unwrap();
    let env = ExecutionEnv {
        base: scratch.path().join("base"),
        head: scratch.path().join("head"),
        cache: scratch.path().join("cache"),
        sandbox: crate::execution::detect_sandbox(),
        config: ExecutionConfig { flake_runs: 2, repair_rounds: 1, ..Default::default() },
        copies: Default::default(),
        without_submodules: None,
        packages: Default::default(),
        python: None,
    };
    for (dir, body) in [(&env.base, BASE), (&env.head, HEAD)] {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join("go.mod"), "module demo\n\ngo 1.21\n").unwrap();
        std::fs::write(dir.join("clamp.go"), body).unwrap();
    }
    std::fs::create_dir_all(&env.cache).unwrap();
    Some((scratch, env))
}

fn options() -> ReproOptions<'static> {
    ReproOptions { writer_model: "writer", judge_model: "judge", max_turns: 4, deadline: None }
}

#[test]
fn a_failing_test_the_judge_accepts_reproduces_the_finding() {
    let Some((_scratch, env)) = go_env() else { return };
    let backend = Scripted::new(&[draft(GOOD_TEST), verdict(true)]);
    let mut target = finding("clamp.go", Severity::High, 0.7);
    let run = reproduce(&backend, &env, &target, "diff", &options());
    let reproduction = run.reproduction;
    assert_eq!(reproduction.status, ReproStatus::Reproduced, "{reproduction:?}");
    assert_eq!(reproduction.head.as_ref().unwrap().outcome, TestOutcome::Failed);
    assert_eq!(reproduction.base.as_ref().unwrap().outcome, TestOutcome::Passed);
    assert!(reproduction.head.as_ref().unwrap().excerpt.contains("want 5"));
    assert!(!env.head.join("clamp_autoreview_test.go").exists(), "the test must be removed");
    assert!(!env.base.join("clamp_autoreview_test.go").exists(), "the test must be removed");
    assert!(reproduction.retries.is_empty());

    attach(&mut target, &reproduction);
    assert_eq!(target.confidence, 0.95);
    assert_eq!(target.tags.as_deref(), Some(&["reproduced".to_string()][..]));
    assert_eq!(Reproduction::of(&target), Some(reproduction));
}

const SETUP_FAILURE_TEST: &str = "package demo\n\nimport \"testing\"\n\nfunc TestAutoreviewReproClamp(t *testing.T) {\n\tt.Fatal(\"sql: unknown driver\")\n}\n";

#[test]
fn a_test_that_also_fails_before_the_change_is_repaired() {
    let Some((_scratch, env)) = go_env() else { return };
    let backend = Scripted::new(&[draft(SETUP_FAILURE_TEST), draft(GOOD_TEST), verdict(true)]);
    let run = reproduce(&backend, &env, &finding("clamp.go", Severity::High, 0.7), "diff", &options());
    assert_eq!(run.reproduction.status, ReproStatus::Reproduced, "{:?}", run.reproduction);
    assert_eq!(run.reproduction.retries, vec![RetryReason::FailsOnBase]);
    let prompts = backend.prompts.lock().unwrap();
    assert!(prompts[1].contains("also fails on the commit before the change"), "{}", prompts[1]);
    assert!(prompts[1].contains("unknown driver"));
}

#[test]
fn a_test_that_keeps_failing_before_the_change_is_inconclusive_without_a_judge() {
    let Some((_scratch, env)) = go_env() else { return };
    let backend = Scripted::new(&[draft(SETUP_FAILURE_TEST), draft(SETUP_FAILURE_TEST)]);
    let run = reproduce(&backend, &env, &finding("clamp.go", Severity::High, 0.7), "diff", &options());
    assert_eq!(run.reproduction.status, ReproStatus::Inconclusive, "{:?}", run.reproduction);
    assert_eq!(run.reproduction.base.as_ref().unwrap().outcome, TestOutcome::Failed);
    assert_eq!(backend.prompts.lock().unwrap().len(), 2, "no judge call");
}

#[test]
fn a_build_error_goes_back_to_the_model_once() {
    let Some((_scratch, env)) = go_env() else { return };
    let backend = Scripted::new(&[draft(BROKEN_TEST), draft(GOOD_TEST), verdict(true)]);
    let run = reproduce(&backend, &env, &finding("clamp.go", Severity::High, 0.7), "diff", &options());
    assert_eq!(run.reproduction.status, ReproStatus::Reproduced);
    assert_eq!(run.reproduction.attempts, 2);
    assert_eq!(run.reproduction.retries, vec![RetryReason::BuildError]);
    let prompts = backend.prompts.lock().unwrap();
    assert!(prompts[1].contains("did not build"), "{}", prompts[1]);
    assert!(prompts[1].contains("Clampp"));
}

#[cfg(unix)]
/// Head fails at once; base first runs `on_base`, then passes. Nothing is
/// compiled, so a one-second limit is only ever hit by `on_base`.
fn slow_base_env(on_base: &str) -> (tempfile::TempDir, ExecutionEnv) {
    let scratch = tempfile::tempdir().unwrap();
    let command = format!("if [ -e slow ]; then {on_base}; echo ok; else echo '--- FAIL: x'; exit 1; fi");
    let env = ExecutionEnv {
        base: scratch.path().join("base"),
        head: scratch.path().join("head"),
        cache: scratch.path().join("cache"),
        sandbox: SandboxKind::None,
        config: ExecutionConfig {
            flake_runs: 1,
            run_timeout_sec: 1,
            commands: [("go".to_string(), command)].into(),
            ..Default::default()
        },
        copies: Default::default(),
        without_submodules: None,
        packages: Default::default(),
        python: None,
    };
    for dir in [&env.base, &env.head, &env.cache] {
        std::fs::create_dir_all(dir).unwrap();
    }
    std::fs::write(env.base.join("slow"), "").unwrap();
    (scratch, env)
}

#[cfg(unix)]
#[test]
fn a_base_run_that_keeps_timing_out_is_inconclusive_without_a_judge() {
    let (_scratch, env) = slow_base_env("sleep 30");
    let backend = Scripted::new(&[draft(GOOD_TEST)]);
    let run = reproduce(&backend, &env, &finding("clamp.go", Severity::High, 0.7), "diff", &options());
    assert_eq!(run.reproduction.status, ReproStatus::Inconclusive, "{:?}", run.reproduction);
    assert!(run.reproduction.reason.contains("timed out on the commit before"), "{}", run.reproduction.reason);
    assert_eq!(run.reproduction.base.as_ref().unwrap().outcome, TestOutcome::TimedOut);
    assert_eq!(backend.prompts.lock().unwrap().len(), 1, "no judge call");
}

#[cfg(unix)]
#[test]
fn a_base_run_that_times_out_once_is_run_again() {
    let (_scratch, env) = slow_base_env("if [ ! -e built ]; then touch built; sleep 30; fi");
    let backend = Scripted::new(&[draft(GOOD_TEST), verdict(true)]);
    let run = reproduce(&backend, &env, &finding("clamp.go", Severity::High, 0.7), "diff", &options());
    assert_eq!(run.reproduction.status, ReproStatus::Reproduced, "{:?}", run.reproduction);
    assert_eq!(run.reproduction.base.unwrap().outcome, TestOutcome::Passed);
}

#[test]
fn a_rust_test_that_cargo_does_not_build_is_asked_for_elsewhere() {
    let Some((_scratch, mut env)) = go_env() else { return };
    env.config.commands.insert("rust".into(), "echo 'test result: ok. 0 passed; 0 failed; 9 filtered out'".into());
    let json = serde_json::json!({
        "skip": false, "reason": "", "file": "tests/new.rs", "mode": "create", "name": "autoreview_repro_x", "code": "#[test] fn autoreview_repro_x() {}",
    });
    let backend = Scripted::new(&[format!("```json\n{json}\n```"), r#"```json
{"skip": true, "reason": "done"}
```"#.into()]);
    let finding = finding("src/lib.rs", Severity::High, 0.7);
    reproduce(&backend, &env, &finding, "diff", &options());
    let prompts = backend.prompts.lock().unwrap();
    assert!(prompts[1].contains("belongs to no target"), "{}", prompts[1]);
    // That is for the model and not for the report.
    let answer = format!("```json\n{json}\n```");
    let run = reproduce(&Scripted::new(&vec![answer; 9]), &env, &finding, "diff", &options());
    let reason = run.reproduction.reason;
    assert!(reason.starts_with("No test ran after "), "{reason}");
}

/// Head always fails. A test that sometimes fails without the bug would turn
/// down a correct fix.
#[cfg(unix)]
#[test]
fn a_test_that_does_not_always_pass_on_base_is_flaky() {
    for (failing, limit, reason) in [
        ("exit 1", 30, "flaky: a repeat run before the change ended Failed"),
        ("sleep 30", 1, "the test timed out on the commit before the change"),
        ("exit 137", 30, "on the commit before the change, the run was killed by signal 9, as the system does when memory runs out"),
    ] {
        let (_scratch, mut env) = slow_base_env(&format!("echo x >> runs; if [ $(wc -l < runs) -eq 3 ]; then echo '--- FAIL: x'; {failing}; fi"));
        env.config.run_timeout_sec = limit;
        env.config.flake_runs = 3;
        let backend = Scripted::new(&[draft(GOOD_TEST), verdict(true)]);
        let run = reproduce(&backend, &env, &finding("clamp.go", Severity::High, 0.7), "diff", &options());
        assert_eq!(run.reproduction.status, ReproStatus::Inconclusive, "{:?}", run.reproduction);
        assert_eq!(run.reproduction.reason, reason);
        assert_eq!(backend.prompts.lock().unwrap().len(), 1, "no judge call");
        // Two runs don't get to the third, which would fail.
        std::fs::write(env.base.join("runs"), "").unwrap();
        env.config.flake_runs = 2;
        let backend = Scripted::new(&[draft(GOOD_TEST), verdict(true)]);
        let run = reproduce(&backend, &env, &finding("clamp.go", Severity::High, 0.7), "diff", &options());
        assert_eq!(run.reproduction.status, ReproStatus::Reproduced, "{:?}", run.reproduction);
    }
}

#[test]
fn a_missing_test_program_is_inconclusive_without_a_retry() {
    let Some((_scratch, mut env)) = go_env() else { return };
    let npx = "npm error request to https://registry.npmjs.org/vitest failed: cache mode is 'only-if-cached'";
    for (command, says) in [
        ("autoreview-no-such-program test {dir} -run '^{name}$'".to_string(), "autoreview-no-such-program"),
        (format!("echo npm error code ENOTCACHED; echo \"{npx}\"; exit 1"), "org/vitest"),
        ("echo '/usr/bin/python: No module named pytest'; exit 1".into(), "/usr/bin/python"),
        ("echo 'npm error npx canceled due to missing packages: [vitest@5]'; exit 1".into(), "vitest@5"),
        ("echo 'npm error code EBADDEVENGINES'; echo 'npm error EBADDEVENGINES Invalid devEngines.runtime'; exit 1".into(), "devEngines.runtime"),
    ] {
        env.config.commands.insert("go".into(), command);
        let backend = Scripted::new(&[draft(GOOD_TEST)]);
        let run = reproduce(&backend, &env, &finding("clamp.go", Severity::High, 0.7), "diff", &options());
        assert_eq!(run.reproduction.status, ReproStatus::Inconclusive, "{:?}", run.reproduction);
        let reason = &run.reproduction.reason;
        assert!(reason.contains("not installed") && reason.contains(says), "{reason}");
        assert!(run.reproduction.retries.is_empty());
        assert_eq!(backend.prompts.lock().unwrap().len(), 1, "no repair or judge call");
    }
}

#[test]
fn a_race_test_without_the_race_detector_is_inconclusive() {
    let scratch = tempfile::tempdir().unwrap();
    let mut config = ExecutionConfig::default();
    config.commands.insert("go".into(), "go test {dir} -count=1 -run '^{name}$'".into());
    let env = ExecutionEnv {
        base: scratch.path().join("base"),
        head: scratch.path().join("head"),
        cache: scratch.path().join("cache"),
        sandbox: SandboxKind::None,
        config,
        copies: Default::default(),
        without_submodules: None,
        packages: Default::default(),
        python: None,
    };
    let json = serde_json::json!({"file": "x_autoreview_test.go", "name": "TestAutoreviewReproRace", "race": true, "code": "package x"});
    let backend = Scripted::new(&[format!("```json\n{json}\n```")]);
    let run = reproduce(&backend, &env, &finding("x.go", Severity::Low, 0.4), "diff", &options());
    assert_eq!(run.reproduction.status, ReproStatus::Inconclusive, "{:?}", run.reproduction);
    assert!(run.reproduction.reason.contains("race detector"), "{}", run.reproduction.reason);
    assert!(!env.head.join("x_autoreview_test.go").exists(), "nothing runs");
}

#[test]
fn a_passing_test_does_not_reproduce_and_leaves_the_finding_alone() {
    let Some((_scratch, env)) = go_env() else { return };
    let backend = Scripted::new(&[draft(PASSING_TEST)]);
    let mut target = finding("clamp.go", Severity::High, 0.7);
    let run = reproduce(&backend, &env, &target, "diff", &options());
    assert_eq!(run.reproduction.status, ReproStatus::NotReproduced);
    attach(&mut target, &run.reproduction);
    assert_eq!(target.confidence, 0.7);
    assert!(target.tags.is_none());
}

#[test]
fn a_judge_can_quote_code() {
    let Some((_scratch, env)) = go_env() else { return };
    let backend = Scripted::new(&[draft(GOOD_TEST), verdict(true).replace("hi-1", "\"hi-1\"")]);
    let run = reproduce(&backend, &env, &finding("clamp.go", Severity::High, 0.7), "diff", &options());
    assert_eq!(run.reproduction.status, ReproStatus::Reproduced);
    assert_eq!(run.reproduction.reason, "the assertion shows \"hi-1\"");
}

#[test]
fn a_judge_no_is_not_reproduced() {
    let Some((_scratch, env)) = go_env() else { return };
    let backend = Scripted::new(&[draft(GOOD_TEST), verdict(false)]);
    let run = reproduce(&backend, &env, &finding("clamp.go", Severity::High, 0.7), "diff", &options());
    assert_eq!(run.reproduction.status, ReproStatus::NotReproduced);
}

#[test]
fn a_failure_in_other_code_than_the_finding_is_not_reproduced() {
    let Some((_scratch, env)) = go_env() else { return };
    let backend = Scripted::new(&[draft(GOOD_TEST), judged(true, false)]);
    let mut target = finding("clamp.go", Severity::High, 0.7);
    let run = reproduce(&backend, &env, &target, "diff", &options());
    assert_eq!(run.reproduction.status, ReproStatus::NotReproduced, "{:?}", run.reproduction);
    assert!(run.reproduction.reason.contains("other code than clamp.go:"), "{}", run.reproduction.reason);
    let prompts = backend.prompts.lock().unwrap();
    assert!(prompts[1].contains("at_location"));
    attach(&mut target, &run.reproduction);
    assert_eq!(target.confidence, 0.7);
}

#[test]
fn skip_and_model_failures_are_inconclusive() {
    let scratch = tempfile::tempdir().unwrap();
    let env = ExecutionEnv {
        base: scratch.path().join("base"),
        head: scratch.path().join("head"),
        cache: scratch.path().join("cache"),
        sandbox: SandboxKind::None,
        config: ExecutionConfig::default(),
        copies: Default::default(),
        without_submodules: None,
        packages: Default::default(),
        python: None,
    };
    let skip = Scripted::new(&["```json\n{\"skip\": true, \"reason\": \"needs a database\"}\n```".to_string()]);
    let run = reproduce(&skip, &env, &finding("clamp.go", Severity::High, 0.7), "diff", &options());
    assert_eq!(run.reproduction.status, ReproStatus::Inconclusive);
    assert!(run.reproduction.reason.contains("needs a database"));

    let silent = Scripted::new(&[]);
    let run = reproduce(&silent, &env, &finding("clamp.go", Severity::High, 0.7), "diff", &options());
    assert_eq!(run.reproduction.status, ReproStatus::Inconclusive);
}

#[test]
fn an_unsafe_name_is_sent_back_instead_of_run() {
    let scratch = tempfile::tempdir().unwrap();
    let env = ExecutionEnv {
        base: scratch.path().join("base"),
        head: scratch.path().join("head"),
        cache: scratch.path().join("cache"),
        sandbox: SandboxKind::None,
        config: ExecutionConfig { repair_rounds: 0, ..Default::default() },
        copies: Default::default(),
        without_submodules: None,
        packages: Default::default(),
        python: None,
    };
    let json = serde_json::json!({"file": "x_test.go", "name": "Test; touch /tmp/pwned", "code": "package x"});
    let backend = Scripted::new(&[format!("```json\n{json}\n```")]);
    let run = reproduce(&backend, &env, &finding("x.go", Severity::High, 0.7), "diff", &options());
    assert_eq!(run.reproduction.status, ReproStatus::Inconclusive);
    assert_eq!(run.reproduction.retries, vec![RetryReason::NoCommand]);
    assert!(!env.head.join("x_test.go").exists());
}

#[test]
fn targets_are_agent_correctness_findings_by_severity_then_confidence() {
    let mut findings = vec![
        finding("a.go", Severity::Medium, 0.9),
        finding("b.go", Severity::High, 0.5),
        finding("c.go", Severity::High, 0.8),
        finding("d.go", Severity::Low, 0.9),
        finding("e.md", Severity::Blocker, 0.9),
        finding("f.go", Severity::Blocker, 0.9),
    ];
    // The model names its own category; the reviewer that raised it decides.
    findings[0].category = "resource-leak".into();
    findings[5].source.aspect = Some("security".into());
    assert_eq!(select_targets(&findings, 10, Severity::Medium), vec![2, 1, 0]);
    assert_eq!(select_targets(&findings, 2, Severity::Medium), vec![2, 1]);
    assert_eq!(select_targets(&findings, 10, Severity::Low), vec![2, 1, 0, 3]);
    assert_eq!(select_targets(&findings, 10, Severity::High), vec![2, 1]);
    assert_eq!(select_targets(&findings, 10, Severity::Info), vec![2, 1, 0, 3], "info findings are never tested");
    // No small test shows wasted CPU or memory. A fix is possible all the same.
    findings[2].category = "Performance".into();
    assert_eq!(select_targets(&findings, 2, Severity::Medium), vec![1, 0]);
    assert_eq!(select_fix_targets(&findings, 10, Severity::Medium), vec![2, 1, 0]);
}

#[test]
fn proven_bugs_come_first_among_fixes_whoever_found_them() {
    let with_status = |mut finding: Finding, status: ReproStatus| {
        let reproduction = Reproduction { status, ..Reproduction::inconclusive("", 1) };
        let value = serde_json::to_value(&reproduction).unwrap();
        finding.meta = Some([(META_KEY.to_string(), value)].into_iter().collect());
        finding
    };
    let mut probe = with_status(finding("a.go", Severity::Low, 0.9), ReproStatus::Reproduced);
    probe.source.aspect = Some("probe".into());
    let mut security = finding("a.go", Severity::High, 0.9);
    security.source.aspect = Some("security".into());
    let in_test = with_status(finding("test_a.py", Severity::High, 0.9), ReproStatus::Reproduced);
    let findings = vec![
        finding("a.go", Severity::High, 0.5),
        probe,
        with_status(finding("a.go", Severity::High, 0.9), ReproStatus::NotReproduced),
        with_status(finding("a.go", Severity::Medium, 0.9), ReproStatus::Reproduced),
        with_status(finding("a.go", Severity::High, 0.9), ReproStatus::Inconclusive),
        security,
        finding("a.go", Severity::Low, 0.9),
        in_test,
    ];
    assert_eq!(select_fix_targets(&findings, 10, Severity::Medium), vec![3, 1, 4, 0]);
    assert_eq!(select_fix_targets(&findings, 1, Severity::Medium), vec![3]);
}

#[cfg(unix)]
#[test]
fn a_python_test_is_not_retried_where_none_can_run() {
    use crate::execution::any_test::tests::{python_env, write, BOTH};

    let Some((_scratch, env)) = python_env() else { return };
    let draft = "```json\n{\"file\": \"bad/test_a.py\", \"mode\": \"create\", \"name\": \"test_a\", \"code\": \"def test_a(): pass\\n\"}\n```";
    write(&env, BOTH, "bad/conftest.py", "import no_such_package\n");
    // Another directory will do, so the model is told and asked again.
    let backend = Scripted::new(&[draft.to_string(), draft.replace("bad/", "ok/")]);
    let run = reproduce(&backend, &env, &finding("a.py", Severity::High, 0.7), "diff", &options());
    assert_eq!(run.reproduction.status, ReproStatus::NotReproduced, "{:?}", run.reproduction);
    assert!(backend.prompts.lock().unwrap()[1].contains("No test can run in the directory"));
    write(&env, BOTH, "conftest.py", "import no_such_package\n");
    let backend = Scripted::new(&[draft.to_string()]);
    let run = reproduce(&backend, &env, &finding("a.py", Severity::High, 0.7), "diff", &options());
    assert_eq!(run.reproduction.status, ReproStatus::Inconclusive);
    assert!(run.reproduction.reason.starts_with("no test can run there: ModuleNotFoundError"), "{}", run.reproduction.reason);
}

/// The first run on the change, or a later one. Either way it isn't a bug.
#[cfg(unix)]
#[test]
fn a_killed_test_reproduces_nothing() {
    for (first, runs) in [(1, 1), (2, 2)] {
        let (_scratch, mut env) = slow_base_env("exit 0");
        let command = format!("echo x >> runs; [ $(wc -l < runs) -ge {first} ] && exit 137; echo '--- FAIL: x'; exit 1");
        env.config.commands.insert("go".into(), command);
        env.config.flake_runs = 3;
        let backend = Scripted::new(&[draft(GOOD_TEST), verdict(true)]);
        let result = reproduce(&backend, &env, &finding("clamp.go", Severity::High, 0.7), "diff", &options()).reproduction;
        assert_eq!(result.status, ReproStatus::Inconclusive, "{result:?}");
        assert_eq!(result.reason, "the run was killed by signal 9, as the system does when memory runs out");
        assert_eq!(std::fs::read_to_string(env.head.join("runs")).unwrap().lines().count(), runs);
        assert_eq!(backend.prompts.lock().unwrap().len(), 1, "no judge call");
    }
}
