use std::sync::Mutex;

use autoreview_schema::ExecutionConfig;

use super::*;
use crate::agents::claude_code::InvokeResult;
use crate::execution::ExecutionEnv;

pub(super) struct Scripted {
    responses: Mutex<Vec<String>>,
    pub(super) prompts: Mutex<Vec<String>>,
}

impl AgentBackend for Scripted {
    fn invoke(&self, req: &InvokeRequest) -> anyhow::Result<InvokeResult> {
        self.prompts.lock().unwrap().push(req.prompt.clone());
        let mut responses = self.responses.lock().unwrap();
        anyhow::ensure!(!responses.is_empty(), "no more scripted responses");
        Ok(InvokeResult { final_text: responses.remove(0), usage: Usage::default(), wall_ms: 1 })
    }
}

pub(super) fn scripted(responses: &[String]) -> Scripted {
    Scripted { responses: Mutex::new(responses.to_vec()), prompts: Mutex::default() }
}

const BASE: &str = "package demo\n\n// Clamp limits v to at most hi.\nfunc Clamp(v, hi int) int {\n\tif v > hi {\n\t\treturn hi\n\t}\n\treturn v\n}\n\nfunc Double(v int) int {\n\treturn v * 2\n}\n";
const HEAD: &str = "package demo\n\n// Clamp limits v to at most hi.\nfunc Clamp(v, hi int) int {\n\tif v >= hi {\n\t\treturn hi - 1\n\t}\n\treturn v\n}\n\nfunc Double(v int) int {\n\treturn v * 3\n}\n";

fn go_test(name: &str, body: &str) -> String {
    format!("package demo\n\nimport \"testing\"\n\nfunc {name}(t *testing.T) {{\n{body}\n}}\n")
}

fn probe(title: &str, file: &str, name: &str, code: &str, line: u32, snippet: &str) -> serde_json::Value {
    serde_json::json!({
        "title": title, "risk": format!("{title}."), "file": file, "mode": "create", "name": name, "code": code,
        "location": {"path": "clamp.go", "line": line, "snippet": snippet},
    })
}

fn plan(probes: Vec<serde_json::Value>) -> String {
    let json = serde_json::json!({"intent": "Clamp values to hi", "probes": probes});
    format!("```json\n{json}\n```")
}

pub(super) fn judge(bug: bool) -> String {
    format!("```json\n{{\"bug\": {bug}, \"severity\": \"blocker\", \"reason\": \"values equal to hi must be kept\"}}\n```")
}

pub(super) fn go_env() -> Option<(tempfile::TempDir, ExecutionEnv)> {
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

pub(super) fn changed(path: &str) -> FileChange {
    FileChange { path: path.into(), old_path: None, additions: 1, deletions: 0 }
}

fn run_on_change(backend: &Scripted, env: &ExecutionEnv, diff: &str, intent: &str) -> ProbeRun {
    let files: Vec<_> = diff.lines().filter_map(|line| line.strip_prefix("+++ b/")).map(changed).collect();
    let change = Change { diff, files: &files, diff_about: &|path, line| format!("the diff around {path}:{line}"), intent: Some(intent) };
    run_probes(backend, env, &change, &options())
}

pub(super) fn options() -> ProbeOptions<'static> {
    ProbeOptions { writer_model: "w", judge_model: "j", max_turns: 4, deadline: None, max_probes: 5, models: false, is_spent: &|_| false }
}

#[test]
fn a_probe_that_fails_only_on_head_becomes_a_finding() {
    let Some((_scratch, env)) = go_env() else { return };
    let catches = go_test("TestProbeClampLimit", "\tif got := Clamp(5, 5); got != 5 {\n\t\tt.Fatalf(\"Clamp(5, 5) = %d, want 5\", got)\n\t}");
    let passes = go_test("TestProbeClampBelow", "\tif got := Clamp(1, 5); got != 1 {\n\t\tt.Fatal(got)\n\t}");
    let backend = scripted(&[
        plan(vec![
            probe("Clamp drops values equal to hi", "limit_probe_test.go", "TestProbeClampLimit", &catches, 5, "\tif v >= hi {"),
            probe("Clamp changes values below hi", "below_probe_test.go", "TestProbeClampBelow", &passes, 5, "\tif v >= hi {"),
        ]),
        judge(true),
    ]);
    let run = run_on_change(&backend, &env, "+++ b/clamp.go\n", "Clamp values");
    assert_eq!(run.results.len(), 2);
    assert_eq!(run.results[0].outcome, ProbeOutcome::Caught);
    assert_eq!(run.results[1].outcome, ProbeOutcome::Passed);
    let [finding] = run.findings.as_slice() else { panic!("{:?}", run.results) };
    assert_eq!(finding.source.tool, TOOL);
    assert_eq!(finding.severity, Severity::High, "blocker is capped at high");
    assert_eq!(finding.location.range.start_line, 5);
    let reproduction: Reproduction =
        serde_json::from_value(finding.meta.as_ref().unwrap()[META_KEY].clone()).unwrap();
    assert_eq!(reproduction.base.unwrap().outcome, TestOutcome::Passed);
    assert!(!env.head.join("limit_probe_test.go").exists());
}

#[test]
fn a_probe_that_fails_on_base_too_is_dismissed_without_asking_the_judge_if_the_model_gives_up() {
    let Some((_scratch, env)) = go_env() else { return };
    let always = go_test("TestProbeDouble", "\tif got := Double(2); got != 5 {\n\t\tt.Fatalf(\"Double(2) = %d\", got)\n\t}");
    let mut wrong = probe("Double is wrong", "double_probe_test.go", "TestProbeDouble", &always, 12, "");
    // Nor where it is.
    wrong["location"] = serde_json::Value::Null;
    let backend = scripted(&[plan(vec![wrong]), rewrite(true, "")]);
    let run = run_on_change(&backend, &env, "", "");
    assert_eq!(run.results[0].outcome, ProbeOutcome::Dismissed, "{:?}", run.results);
    assert!(run.findings.is_empty() && run.gaps.is_empty(), "{:?}", run.gaps);
}

/// A test of `Double` that expects `want` for 2.
fn double(want: u32) -> String {
    go_test("TestProbeDouble", &format!("\tif got := Double(2); got != {want} {{\n\t\tt.Fatalf(\"Double(2) = %d, want {want}\", got)\n\t}}"))
}

/// A probe that expects 5, which neither version returns.
fn wrong_double() -> serde_json::Value {
    probe("Double(2) is not 5", "double_probe_test.go", "TestProbeDouble", &double(5), 12, "\treturn v * 3")
}

fn correction(code: &str) -> String {
    format!("```json\n{}\n```", serde_json::json!({"skip": false, "title": "Double(2) is not 4", "risk": "It returns 6.", "code": code}))
}

#[test]
fn a_probe_that_fails_on_base_too_is_corrected_once_after_the_others_ran() {
    let Some((_scratch, env)) = go_env() else { return };
    let other = go_test("TestProbeClamp", "\tif Clamp(5, 5) != 5 {\n\t\tt.Fatal()\n\t}");
    // It would not build on base.
    std::fs::write(env.head.join("new.go"), "package demo\n\nfunc Triple(v int) int {\n\treturn v * 2\n}\n").unwrap();
    let new = go_test("TestProbeDouble", "\tif Triple(2) != 6 {\n\t\tt.Fatal()\n\t}");
    let cases = [
        (double(4), true, ProbeOutcome::Caught, "corrected"),
        (double(6), false, ProbeOutcome::Passed, "corrected"),
        (double(7), false, ProbeOutcome::Dismissed, "so does the corrected test"),
        (new, false, ProbeOutcome::Dismissed, "can't run on the base commit"),
    ];
    for (code, judged, outcome, reason) in cases {
        let first = plan(vec![wrong_double(), probe("Other", "other_probe_test.go", "TestProbeClamp", &other, 5, "")]);
        let mut answers = vec![first, judge(true), correction(&code)];
        answers.extend(judged.then(|| judge(true)));
        let backend = scripted(&answers);
        let run = run_on_change(&backend, &env, "+++ b/clamp.go\n+\treturn v * 3\n", "Tidy up");
        assert_eq!(run.results.iter().map(|result| result.outcome).collect::<Vec<_>>(), [outcome, ProbeOutcome::Caught], "{:?}", run.results);
        assert!(run.results[0].reason.contains(reason), "{:?}", run.results);
        assert!(run.gaps.is_empty(), "{:?}", run.gaps);
        let prompts = backend.prompts.lock().unwrap();
        assert_eq!(prompts.len(), answers.len());
        for given in ["Tidy up", "+\treturn v * 3", "Double(2) is not 5", "Double(2) = 6, want 5", "Double(2) = 4, want 5"] {
            assert!(prompts[2].contains(given), "{given}: {}", prompts[2]);
        }
        assert_eq!(run.findings.len(), 1 + usize::from(judged));
        if judged {
            // Both versions, so that the judge sees what was changed.
            for given in ["want 4", "want 5", "Double(2) is not 4", "It returns 6."] {
                assert!(prompts[3].contains(given), "{given}: {}", prompts[3]);
            }
            let finding = &run.findings[1];
            assert_eq!(finding.title, "Double(2) is not 4");
            let reproduction: Reproduction = serde_json::from_value(finding.meta.as_ref().unwrap()[META_KEY].clone()).unwrap();
            assert!(reproduction.test.unwrap().code.contains("want 4"));
            assert_eq!((reproduction.attempts, reproduction.retries), (2, vec![RetryReason::FailsOnBase]));
        }
    }
}

#[test]
fn a_probe_that_fails_on_base_too_stays_dismissed_without_a_correction() {
    let Some((_scratch, env)) = go_env() else { return };
    let skip = "```json\n{\"skip\": true, \"title\": null, \"code\": null}\n```".to_string();
    // It never builds, and no more answer is there for the repair.
    let broken = correction(&go_test("TestProbeDouble", "\tt.Fatal(Doublee(2))"));
    // The last call fails, as there is no more answer.
    for (answer, reason) in [(Some(broken), "shows nothing either: no more scripted responses"), (Some(skip), "commit"), (Some("no idea".to_string()), "did not match the contract"), (None, "no more scripted responses")] {
        let backend = scripted(&[vec![plan(vec![wrong_double()])], answer.into_iter().collect()].concat());
        let run = run_on_change(&backend, &env, "", "");
        assert_eq!(run.results[0].outcome, ProbeOutcome::Dismissed, "{:?}", run.results);
        assert!(run.results[0].reason.ends_with(reason), "{:?}", run.results);
        assert!(run.gaps.is_empty(), "{:?}", run.gaps);
    }
}

#[test]
fn a_probe_appended_to_a_file_is_corrected_there() {
    let Some((_scratch, env)) = go_env() else { return };
    for checkout in [&env.head, &env.base] {
        std::fs::write(checkout.join("double_probe_test.go"), go_test("TestExisting", "")).unwrap();
    }
    let body = |want: u32| double(want).split_once("import \"testing\"\n").unwrap().1.to_string();
    let mut wrong = wrong_double();
    (wrong["mode"], wrong["code"]) = ("append".into(), body(5).into());
    let backend = scripted(&[plan(vec![wrong]), correction(&body(4)), judge(true)]);
    let run = run_on_change(&backend, &env, "", "");
    assert_eq!(run.results[0].outcome, ProbeOutcome::Caught, "{:?}", run.results);
    assert!(backend.prompts.lock().unwrap()[1].contains("only the code to append"));
}

#[cfg(unix)]
#[test]
fn a_probe_that_fails_on_base_too_stays_dismissed_if_no_time_is_left() {
    let scratch = tempfile::tempdir().unwrap();
    let env = ExecutionEnv {
        base: scratch.path().join("base"),
        head: scratch.path().join("head"),
        cache: scratch.path().join("cache"),
        sandbox: crate::execution::SandboxKind::None,
        config: ExecutionConfig {
            flake_runs: 1,
            commands: [("go".to_string(), "sleep 2; echo '--- FAIL: x'; exit 1".to_string())].into(),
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
    let backend = scripted(&[plan(vec![wrong_double()])]);
    let change = Change { diff: "", files: &[], diff_about: &|_, _| String::new(), intent: None };
    let deadline = Some(Instant::now() + std::time::Duration::from_secs(2));
    let run = run_probes(&backend, &env, &change, &ProbeOptions { deadline, ..options() });
    assert_eq!(run.results[0].reason, "also fails on the base commit", "{:?}", run.results);
    assert!(run.gaps.is_empty(), "{:?}", run.gaps);
    assert_eq!(backend.prompts.lock().unwrap().len(), 1);
}

#[test]
fn a_corrected_probe_that_cannot_be_judged_is_a_gap() {
    let Some((_scratch, env)) = go_env() else { return };
    let backend = scripted(&[plan(vec![wrong_double()]), correction(&double(4))]);
    let run = run_on_change(&backend, &env, "", "");
    assert_eq!(run.results[0].outcome, ProbeOutcome::Inconclusive, "{:?}", run.results);
    assert!(run.gaps[0].contains("Double(2) is not 4") && run.gaps[0].contains("could not be judged"), "{:?}", run.gaps);
}

#[cfg(unix)]
#[test]
fn a_probe_whose_base_run_times_out_is_inconclusive_without_asking_the_judge() {
    let scratch = tempfile::tempdir().unwrap();
    let command = "if [ -e slow ]; then sleep 30; else echo '--- FAIL: x'; exit 1; fi";
    let env = ExecutionEnv {
        base: scratch.path().join("base"),
        head: scratch.path().join("head"),
        cache: scratch.path().join("cache"),
        sandbox: crate::execution::SandboxKind::None,
        config: ExecutionConfig {
            flake_runs: 1,
            run_timeout_sec: 1,
            commands: [("go".to_string(), command.to_string())].into(),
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
    let test = go_test("TestProbeSlow", "\tt.Fatal()");
    let backend = scripted(&[plan(vec![probe("Slow", "slow_probe_test.go", "TestProbeSlow", &test, 5, "\tif v >= hi {")])]);
    let run = run_on_change(&backend, &env, "", "");
    assert_eq!(run.results[0].outcome, ProbeOutcome::Inconclusive, "{:?}", run.results);
    assert!(run.results[0].reason.contains("timed out on the commit before"), "{:?}", run.results);
    assert!(matches!(run.gaps.as_slice(), [gap] if gap.contains(&run.results[0].reason)), "{:?}", run.gaps);
    assert!(run.findings.is_empty());
}

#[test]
fn a_probe_that_does_not_always_pass_on_base_is_dismissed_without_asking_the_judge() {
    let Some((_scratch, mut env)) = go_env() else { return };
    env.config.flake_runs = 2;
    let count = format!("cd '{}' && echo x >> runs && [ $(wc -l < runs) -eq 1 ]", env.base.display());
    let command = format!("if [ -e runs ] || [ $PWD -ef '{}' ]; then ({count}) || {{ echo '--- FAIL: x'; exit 1; }}; else echo '--- FAIL: x'; exit 1; fi", env.base.display());
    env.config.commands = [("go".to_string(), command)].into();
    let test = go_test("TestProbeFlaky", "\tt.Fatal()");
    let backend = scripted(&[plan(vec![probe("Flaky", "flaky_probe_test.go", "TestProbeFlaky", &test, 5, "\tif v >= hi {")])]);
    let run = run_on_change(&backend, &env, "", "");
    assert_eq!(run.results[0].outcome, ProbeOutcome::Dismissed, "{:?}", run.results);
    assert!(run.results[0].reason.starts_with("flaky: a repeat run before"), "{:?}", run.results);
    assert!(run.findings.is_empty());
}

#[test]
fn a_judge_no_dismisses_an_intended_change() {
    let Some((_scratch, env)) = go_env() else { return };
    let changed = go_test("TestProbeDoubleOld", "\tif got := Double(2); got != 4 {\n\t\tt.Fatalf(\"Double(2) = %d, want 4\", got)\n\t}");
    let backend = scripted(&[
        plan(vec![probe("Double no longer doubles", "double_probe_test.go", "TestProbeDoubleOld", &changed, 12, "\treturn v * 3")]),
        judge(false),
    ]);
    let run = run_on_change(&backend, &env, "", "Triple instead of double");
    assert_eq!(run.results[0].outcome, ProbeOutcome::Dismissed);
    assert!(run.findings.is_empty());
    // The author's words, what the writer made of them, and the change as
    // someone without tools can read it.
    let prompts = backend.prompts.lock().unwrap();
    for given in ["Triple instead of double", "Clamp values to hi", "the diff around clamp.go:12", "`TestProbeDoubleOld`"] {
        assert!(prompts[1].contains(given), "{given}: {}", prompts[1]);
    }
}

#[test]
fn a_broken_probe_is_repaired_once() {
    let Some((_scratch, env)) = go_env() else { return };
    let broken = go_test("TestProbeClampLimit", "\tif got := Clampp(5, 5); got != 5 {\n\t\tt.Fatal(got)\n\t}");
    let fixed = go_test("TestProbeClampLimit", "\tif got := Clamp(5, 5); got != 5 {\n\t\tt.Fatal(got)\n\t}");
    let repair = format!("```json\n{}\n```", serde_json::json!({"skip": false, "code": fixed}));
    let backend = scripted(&[
        plan(vec![probe("Clamp drops values equal to hi", "limit_probe_test.go", "TestProbeClampLimit", &broken, 5, "\tif v >= hi {")]),
        repair,
        judge(true),
    ]);
    let run = run_on_change(&backend, &env, "", "");
    assert_eq!(run.results[0].outcome, ProbeOutcome::Caught, "{:?}", run.results);
}

fn appended(name: &str, code: &str) -> serde_json::Value {
    let mut probe = probe(name, "clamp_probe_test.go", name, code, 5, "\tif v >= hi {");
    probe["mode"] = "append".into();
    probe
}

fn rewrite(skip: bool, code: &str) -> String {
    format!("```json\n{}\n```", serde_json::json!({"skip": skip, "code": code}))
}

#[test]
fn a_probe_appended_to_the_file_of_another_one_gets_its_own() {
    let Some((_scratch, env)) = go_env() else { return };
    let limit = go_test("TestProbeLimit", "\tif got := Clamp(5, 5); got != 5 {\n\t\tt.Fatal(got)\n\t}");
    let double = "func TestProbeDouble(t *testing.T) {\n\tif got := Double(2); got != 4 {\n\t\tt.Fatal(got)\n\t}\n}\n";
    let whole = format!("package demo\n\nimport \"testing\"\n\n{double}");
    let backend = scripted(&[
        plan(vec![
            probe("limit", "clamp_probe_test.go", "TestProbeLimit", &limit, 5, "\tif v >= hi {"),
            appended("TestProbeDouble", double),
            appended("TestProbeLimitAgain", ""),
        ]),
        judge(true),
        rewrite(false, &whole),
        judge(true),
        rewrite(true, ""),
    ]);
    let run = run_on_change(&backend, &env, "", "");
    let outcomes: Vec<_> = run.results.iter().map(|result| result.outcome).collect();
    assert_eq!(outcomes, [ProbeOutcome::Caught, ProbeOutcome::Caught, ProbeOutcome::Inconclusive], "{:?}", run.results);
    let prompts = backend.prompts.lock().unwrap();
    assert!(prompts[2].contains(&limit) && prompts[2].contains(double), "{}", prompts[2]);
    assert!(prompts[4].contains(&limit), "the file as its probe created it: {}", prompts[4]);
    let reproduction: Reproduction =
        serde_json::from_value(run.findings[1].meta.as_ref().unwrap()[META_KEY].clone()).unwrap();
    let test = reproduction.test.unwrap();
    assert_eq!((test.mode, test.code), (PlaceMode::Create, whole));
    assert_eq!(reproduction.base.unwrap().outcome, TestOutcome::Passed);
    assert!(!env.head.join("clamp_probe_test.go").exists());
}

#[test]
fn a_probe_appended_to_a_missing_file_is_inconclusive_if_the_model_gives_up() {
    let Some((_scratch, env)) = go_env() else { return };
    let backend = scripted(&[plan(vec![appended("TestProbeLost", "")]), rewrite(true, "")]);
    let run = run_on_change(&backend, &env, "", "");
    assert_eq!(run.results[0].outcome, ProbeOutcome::Inconclusive, "{:?}", run.results);
    assert!(run.results[0].reason.contains("which the test appends to"), "{:?}", run.results);
}

#[test]
fn a_probe_appended_to_a_file_that_the_change_deletes_is_not_rewritten() {
    let Some((_scratch, env)) = go_env() else { return };
    std::fs::write(env.base.join("clamp_probe_test.go"), go_test("TestExisting", "")).unwrap();
    let backend = scripted(&[plan(vec![appended("TestProbeLost", "")])]);
    let run = run_on_change(&backend, &env, "", "");
    assert_eq!(run.results[0].outcome, ProbeOutcome::Inconclusive, "{:?}", run.results);
    assert_eq!(backend.prompts.lock().unwrap().len(), 1);
}

#[test]
fn a_probe_appended_to_a_file_of_the_repository_stays_as_it_is() {
    let Some((_scratch, env)) = go_env() else { return };
    let existing = go_test("TestExisting", "");
    std::fs::write(env.head.join("clamp_probe_test.go"), &existing).unwrap();
    let below = "func TestProbeBelow(t *testing.T) {\n\tif got := Clamp(1, 5); got != 1 {\n\t\tt.Fatal(got)\n\t}\n}\n";
    let run = run_on_change(&scripted(&[plan(vec![appended("TestProbeBelow", below)])]), &env, "", "");
    assert_eq!(run.results[0].outcome, ProbeOutcome::Passed, "{:?}", run.results);
    assert_eq!(std::fs::read_to_string(env.head.join("clamp_probe_test.go")).unwrap(), existing);
}

#[test]
fn no_plan_means_no_probes() {
    let scratch = tempfile::tempdir().unwrap();
    let env = ExecutionEnv {
        base: scratch.path().join("base"),
        head: scratch.path().join("head"),
        cache: scratch.path().join("cache"),
        sandbox: crate::execution::SandboxKind::None,
        config: ExecutionConfig::default(),
        copies: Default::default(),
        without_submodules: None,
        packages: Default::default(),
        python: None,
    };
    for (answers, gap) in [
        (vec!["no json here".to_string()], "it has no JSON block"),
        (vec!["no json here".to_string(), plan(vec![])], "it has no JSON block"),
        (vec!["```json\n{\"intent\": \"\"}\n```".to_string()], "missing field `probes`"),
        (vec![], "no more scripted responses"),
    ] {
        let run = run_on_change(&scripted(&answers), &env, "", "");
        assert!(run.results.is_empty() && run.findings.is_empty());
        assert!(matches!(run.gaps.as_slice(), [only] if only.contains(gap)), "{:?}", run.gaps);
    }
    let run = run_on_change(&scripted(&[plan(vec![])]), &env, "", "");
    assert!(run.results.is_empty() && run.gaps.is_empty(), "no risk is an answer: {:?}", run.gaps);
    let late = ProbeOptions { deadline: Some(Instant::now()), ..options() };
    let change = Change { diff: "", files: &[], diff_about: &|_, _| String::new(), intent: None };
    let run = run_probes(&scripted(&[plan(vec![appended("TestA", ""), appended("TestB", "")])]), &env, &change, &late);
    assert_eq!(run.gaps, ["Time ran out before 2 of 2 probe tests ran."]);
}

#[test]
fn an_answer_that_cannot_be_read_is_asked_for_once_more() {
    let Some((_scratch, env)) = go_env() else { return };
    let below = go_test("TestBelow", "\tif Clamp(1, 5) != 1 {\n\t\tt.Fatal()\n\t}");
    let good = plan(vec![probe("Below", "below_test.go", "TestBelow", &below, 5, "")]);
    // The object is closed before its location.
    let broken = good.replacen("\"location\"", "\"mode\": \"create\"}, \"location\"", 1);
    assert!(read_plan(&broken).is_err());
    let backend = scripted(&[broken.clone(), good]);
    let run = run_on_change(&backend, &env, "", "");
    assert_eq!(run.results[0].outcome, ProbeOutcome::Passed, "{:?}", run.results);
    assert!(run.gaps.is_empty(), "{:?}", run.gaps);
    assert!(backend.prompts.lock().unwrap()[1].contains(&broken));
    // Also if the code is still missing then.
    let whole = plan(vec![probe("Below", "below_test.go", "TestBelow", &below, 5, "")]);
    let bare = whole.replacen("\"code\"", "\"no\"", 1);
    let backend = scripted(&[broken, bare, whole]);
    let run = run_on_change(&backend, &env, "", "");
    assert_eq!(run.results[0].outcome, ProbeOutcome::Passed, "{:?}", run.results);
    assert!(run.gaps.is_empty(), "{:?}", run.gaps);
}

#[test]
fn a_repair_can_move_a_probe_to_a_file_that_the_runner_picks_up() {
    let Some((_scratch, env)) = go_env() else { return };
    // Go takes no tests from it.
    std::fs::write(env.head.join("notes.go"), "package demo\n").unwrap();
    for checkout in [&env.head, &env.base] {
        std::fs::write(checkout.join("old_test.go"), go_test("TestOld", "")).unwrap();
    }
    let function = "func TestLimit(t *testing.T) {\n\tif got := Clamp(5, 5); got != 5 {\n\t\tt.Fatal(got)\n\t}\n}\n";
    let whole = format!("package demo\n\nimport \"testing\"\n\n{function}");
    for (from, mode, to, code, placed) in [
        ("limit.go", "create", "limit_test.go", whole.as_str(), ("limit_test.go", PlaceMode::Create)),
        ("notes.go", "append", "./limit_test.go", whole.as_str(), ("limit_test.go", PlaceMode::Create)),
        ("limit.go", "create", "old_test.go", function, ("old_test.go", PlaceMode::Append)),
        // The test stays where it is, which is fine for a broken one.
        ("limit_test.go", "create", "./limit_test.go", whole.as_str(), ("limit_test.go", PlaceMode::Create)),
        ("limit_test.go", "create", "../limit_test.go", whole.as_str(), ("limit_test.go", PlaceMode::Create)),
    ] {
        let mut lost = probe("limit", from, "TestLimit", "package demo\n", 5, "");
        lost["mode"] = mode.into();
        if mode == "append" {
            lost["code"] = "// nothing yet".into();
        }
        let moved = serde_json::json!({"file": to, "code": code});
        let backend = scripted(&[plan(vec![lost]), format!("```json\n{moved}\n```"), judge(true)]);
        let run = run_on_change(&backend, &env, "", "");
        assert_eq!(run.results[0].outcome, ProbeOutcome::Caught, "{from} to {to}: {:?}", run.results);
        let reproduction: Reproduction =
            serde_json::from_value(run.findings[0].meta.as_ref().unwrap()[META_KEY].clone()).unwrap();
        let test = reproduction.test.unwrap();
        assert_eq!((test.file.as_str(), test.mode), placed);
        assert!(!env.head.join("limit_test.go").exists());
    }
}

#[test]
fn a_probe_without_a_location_is_asked_for_it_only_if_it_fails() {
    let Some((_scratch, env)) = go_env() else { return };
    let without = |name: &str, body: &str, location: serde_json::Value| {
        let mut probe = probe(name, &format!("{}_test.go", name.to_lowercase()), name, &go_test(name, body), 5, "");
        probe["location"] = location;
        probe
    };
    let limit = "\tif got := Clamp(5, 5); got != 5 {\n\t\tt.Fatal(got)\n\t}";
    let mut nameless = without("TestNameless", limit, serde_json::Value::Null);
    nameless.as_object_mut().unwrap().remove("name");
    let mut bare = without("TestBare", limit, serde_json::Value::Null);
    bare.as_object_mut().unwrap().remove("location");
    let found = serde_json::json!({"path": "clamp.go", "line": 5, "snippet": "\tif v >= hi {"});
    let backend = scripted(&[
        plan(vec![
            nameless,
            without("TestBelow", "\tif Clamp(1, 5) != 1 {\n\t\tt.Fatal()\n\t}", serde_json::Value::Null),
            bare,
            without("TestPart", limit, serde_json::json!({"path": "clamp.go"})),
        ]),
        "I can't complete it.".to_string(),
        format!("```json\n{found}\n```"),
        judge(true),
        "I can't tell.".to_string(),
    ]);
    let run = run_on_change(&backend, &env, "the diff", "");
    let outcomes: Vec<_> = run.results.iter().map(|result| result.outcome).collect();
    assert_eq!(outcomes, [ProbeOutcome::Passed, ProbeOutcome::Caught, ProbeOutcome::Inconclusive], "{:?}", run.results);
    let [unread, unjudged] = run.gaps.as_slice() else { panic!("{:?}", run.gaps) };
    assert!(unread.starts_with("1 probe test(s)") && unread.contains("`name`"), "{unread}");
    assert!(unjudged.contains("\"TestPart\"") && unjudged.contains("which line of the change"), "{unjudged}");
    let [finding] = run.findings.as_slice() else { panic!("{:?}", run.results) };
    assert_eq!((finding.location.path.as_str(), finding.location.range.start_line), ("clamp.go", 5));
    let prompts = backend.prompts.lock().unwrap();
    assert!(prompts[2].contains("the diff") && prompts[2].contains("`TestBare`"), "{}", prompts[2]);
    assert!(prompts[3].contains("the diff around clamp.go:5"), "{}", prompts[3]);
}

#[test]
fn a_malformed_probe_beyond_the_limit_is_not_missing() {
    let backend = scripted(&[]);
    let Some((_scratch, env)) = go_env() else { return };
    let below = go_test("TestBelow", "\tif Clamp(1, 5) != 1 {\n\t\tt.Fatal()\n\t}");
    let answer = plan(vec![probe("Below", "below_test.go", "TestBelow", &below, 5, ""), serde_json::json!({"title": "cut off"})]);
    let change = Change { diff: "", files: &[], diff_about: &|_, _| String::new(), intent: None };
    for (max_probes, gaps) in [(1, 0), (2, 1)] {
        backend.responses.lock().unwrap().push(answer.clone());
        let run = run_probes(&backend, &env, &change, &ProbeOptions { max_probes, ..options() });
        assert_eq!((run.results.len(), run.gaps.len()), (1, gaps), "{:?}", run.gaps);
    }
    assert_eq!(backend.prompts.lock().unwrap().len(), 3);
}

#[test]
fn a_probe_without_its_code_is_asked_for_once_more() {
    let Some((_scratch, env)) = go_env() else { return };
    let test = |name: &str| probe(name, &format!("{}_test.go", name.to_lowercase()), name, &go_test(name, "\tif Clamp(1, 5) != 1 {\n\t\tt.Fatal()\n\t}"), 5, "");
    let without = |name: &str| {
        let mut probe = test(name);
        probe.as_object_mut().unwrap().remove("code");
        probe
    };
    let first = plan(vec![test("TestA"), without("TestB"), without("TestC")]);
    for (second, ran, gap) in [
        (Some(plan(vec![test("TestB"), test("TestC"), test("TestD")])), 3, None),
        (Some(plan(vec![test("TestA"), test("TestB"), without("TestC")])), 2, Some("1 probe test(s) of the model could not be read: missing field `code`")),
        (Some("no idea".to_string()), 1, Some("2 probe test(s) of the model could not be read: missing field `code`, and neither could the model's second answer: it has no JSON block")),
        (None, 1, Some("and the model gave no second answer: no more scripted responses")),
    ] {
        let backend = scripted(&[vec![first.clone()], second.into_iter().collect()].concat());
        let run = run_on_change(&backend, &env, "+++ b/clamp.go\n", "");
        assert_eq!(run.results.iter().filter(|result| result.outcome == ProbeOutcome::Passed).count(), ran, "{:?}", run.results);
        assert_eq!(run.gaps.len(), usize::from(gap.is_some()), "{:?}", run.gaps);
        assert!(run.gaps.iter().all(|told| told.contains(gap.unwrap())), "{:?}", run.gaps);
        let prompts = backend.prompts.lock().unwrap();
        assert!(prompts[1].contains("\"name\":\"TestB\"") && prompts[1].contains("\"name\":\"TestC\"") && !prompts[1].contains("\"name\":\"TestA\""), "{}", prompts[1]);
    }
}

#[test]
fn guides_follow_the_changed_languages() {
    let guides = guides_for(&["a.go", "b.go", "c.py", "README.md"].map(changed));
    assert!(guides.contains("Go:") && guides.contains("Python:") && !guides.contains("Rust:"));
}

#[cfg(unix)]
#[test]
fn a_python_probe_is_repaired_only_where_a_test_can_run() {
    use crate::execution::any_test::tests::{python_env, write, BOTH};

    let Some((_scratch, env)) = python_env() else { return };
    let test = |name: &str, body: &str| format!("def {name}():\n    {body}\n");
    let in_dir = |dir: &str, name: &str, body: &str| probe(name, &format!("{dir}/{name}.py"), name, &test(name, body), 1, "");
    write(&env, BOTH, "ok/a.py", "");
    write(&env, BOTH, "bad/conftest.py", "import no_such_package\n");
    // The first can move to another directory, where one can run. The second
    // only prints that a program is missing.
    let moved = serde_json::json!({"skip": false, "file": "ok/test_a.py", "code": test("test_a", "pass")});
    let fixed = serde_json::json!({"skip": false, "code": test("test_b", "pass")});
    let backend = scripted(&[
        plan(vec![in_dir("bad", "test_a", "pass"), in_dir("ok", "test_b", "raise OSError('sh: 1: x: command not found')")]),
        format!("```json\n{moved}\n```"),
        format!("```json\n{fixed}\n```"),
    ]);
    let run = run_on_change(&backend, &env, "", "");
    assert_eq!(run.results.iter().map(|result| result.outcome).collect::<Vec<_>>(), [ProbeOutcome::Passed; 2], "{:?}", run.results);
    assert!(run.gaps.is_empty(), "{:?}", run.gaps);
    let prompts = backend.prompts.lock().unwrap();
    assert!(prompts[1].contains("No test can run in the directory") && prompts[1].contains("no_such_package"), "{}", prompts[1]);
    assert!(!prompts[2].contains("No test can run"), "{}", prompts[2]);
    drop(prompts);
    // No test at all: nothing is asked for, and one gap says so for both.
    write(&env, BOTH, "pytest.ini", "[pytest]\naddopts = --no-such-option\n");
    let backend = scripted(&[plan(vec![in_dir("ok", "test_a", "pass"), in_dir("ok", "test_b", "pass")])]);
    let run = run_on_change(&backend, &env, "", "");
    assert!(run.results.iter().all(|result| result.outcome == ProbeOutcome::Inconclusive && result.reason.contains("--no-such-option")), "{:?}", run.results);
    let [gap] = run.gaps.as_slice() else { panic!("{:?}", run.gaps) };
    assert!(gap.starts_with("No Python test can run in `ok`: `"), "{gap}");
}

/// Checkouts in which `wait()` returns 1 before the change and never after it,
/// and a probe that calls it. `None` without pytest.
#[cfg(unix)]
fn hanging() -> Option<(tempfile::TempDir, ExecutionEnv, serde_json::Value)> {
    use crate::execution::any_test::tests::{python_env, write};

    let (scratch, mut env) = python_env()?;
    env.config.run_timeout_sec = 5;
    write(&env, &[Side::Base], "mod.py", "def wait():\n    return 1\n");
    write(&env, &[Side::Head], "mod.py", "import time\n\ndef wait():\n    while True:\n        time.sleep(0.1)\n");
    let code = "import mod\n\ndef test_wait():\n    assert mod.wait() == 1\n";
    let probe = probe("wait() returns another value", "test_wait.py", "test_wait", code, 4, "    while True:");
    Some((scratch, env, probe))
}

/// `test_wait` with a limit, which then expects `want`.
#[cfg(unix)]
fn limited(want: u32) -> String {
    let code = format!(
        "import threading\nimport mod\n\ndef test_wait():\n    got = []\n    thread = threading.Thread(target=lambda: got.append(mod.wait()), daemon=True)\n    thread.start()\n    thread.join(1)\n    assert got, 'wait() did not finish within 1 s'\n    assert got == [{want}]\n"
    );
    format!("```json\n{}\n```", serde_json::json!({"skip": false, "title": "wait() never returns", "risk": "A caller hangs.", "code": code}))
}

#[cfg(unix)]
#[test]
fn a_probe_that_hangs_only_on_the_change_gets_a_version_with_a_limit() {
    let Some((_scratch, env, wait)) = hanging() else { return };
    let other = probe("Other", "test_other.py", "test_other", "def test_other():\n    pass\n", 1, "");
    let backend = scripted(&[plan(vec![wait, other]), limited(1), judge(true)]);
    let run = run_on_change(&backend, &env, "+++ b/mod.py\n+    while True:\n", "Tidy up");
    assert_eq!(run.results.iter().map(|result| result.outcome).collect::<Vec<_>>(), [ProbeOutcome::Caught, ProbeOutcome::Passed], "{:?}", run.results);
    assert!(run.results[0].reason.ends_with("(corrected, as the first version didn't finish on the change)"), "{:?}", run.results);
    assert!(run.gaps.is_empty(), "{:?}", run.gaps);
    let prompts = backend.prompts.lock().unwrap();
    // A third of the time for a run, as the usual 10 s is too long here.
    for given in ["stopped after 5 s", "goes on after 1 s", "after 1 s at most", "Tidy up", "+    while True:", "assert mod.wait() == 1"] {
        assert!(prompts[1].contains(given), "{given}: {}", prompts[1]);
    }
    for given in ["didn't finish on the changed code", "did not finish within 1 s", "assert mod.wait() == 1", "\"wait() never returns\""] {
        assert!(prompts[2].contains(given), "{given}: {}", prompts[2]);
    }
    let finding = &run.findings[0];
    assert_eq!(finding.title, "wait() never returns");
    let reproduction: Reproduction = serde_json::from_value(finding.meta.as_ref().unwrap()[META_KEY].clone()).unwrap();
    assert_eq!((reproduction.attempts, reproduction.retries), (2, vec![RetryReason::HangsOnHead]));
}

#[cfg(unix)]
#[test]
fn a_probe_that_uses_too_much_only_on_the_change_gets_a_version_with_a_limit() {
    use crate::execution::any_test::tests::{python_env, write};

    let Some((_scratch, mut env)) = python_env() else { return };
    env.config.run_timeout_sec = 20;
    env.config.limits.memory_mb = Some(300);
    let greedy = "import time\n\ndef retry(call):\n    kept = []\n    while True:\n        kept.append(b'x' * 1_000_000)\n        try:\n            if call() == 'stop': return 0\n        except Exception:\n            time.sleep(0.004)\n";
    write(&env, &[Side::Base], "mod.py", "def retry(call):\n    try:\n        call()\n    except Exception:\n        return 1\n");
    write(&env, &[Side::Head], "mod.py", greedy);
    let first = probe("retry() returns another value", "test_retry.py", "test_retry", "import mod\n\ndef fail():\n    raise OSError()\n\ndef test_retry():\n    assert mod.retry(fail) == 1\n", 6, "        kept.append(b'x' * 1_000_000)");
    let limited = "import mod\n\ndef test_retry():\n    calls = []\n    def call():\n        calls.append(1)\n        if len(calls) == 20: return 'stop'\n        raise OSError()\n    mod.retry(call)\n    assert len(calls) < 20, 'retry() called 20 times'\n";
    let limited = format!("```json\n{}\n```", serde_json::json!({"skip": false, "title": "retry() never stops", "risk": "It fills the memory.", "code": limited}));
    let backend = scripted(&[plan(vec![first.clone()]), limited, judge(true)]);
    let run = run_on_change(&backend, &env, "", "");
    assert_eq!(run.results[0].outcome, ProbeOutcome::Caught, "{:?}", run.results);
    assert!(run.gaps.is_empty(), "{:?}", run.gaps);
    let prompts = backend.prompts.lock().unwrap();
    for given in ["on the changed code: the run was stopped, as it used more than 300 MB of memory", "goes on after 2 s", "also limit the amount"] {
        assert!(prompts[1].contains(given), "{given}: {}", prompts[1]);
    }
    assert!(prompts[2].contains("as memory, disk or processes ran out") && prompts[2].contains("retry() called 20 times"), "{}", prompts[2]);
    let reproduction: Reproduction = serde_json::from_value(run.findings[0].meta.as_ref().unwrap()[META_KEY].clone()).unwrap();
    assert_eq!((reproduction.attempts, reproduction.retries), (2, vec![RetryReason::StoppedOnHead]));
    // Why it was stopped is also said if no time is left.
    let options = ProbeOptions { deadline: Some(Instant::now() + std::time::Duration::from_secs(1)), ..options() };
    let change = Change { diff: "", files: &[], diff_about: &|_, _| String::new(), intent: None };
    let run = run_probes(&scripted(&[plan(vec![first.clone()])]), &env, &change, &options);
    assert!(run.gaps[0].contains("the change (the run was stopped, as it used more than 300 MB") && run.gaps[0].contains("time ran out"), "{:?}", run.gaps);
    // Without a better version it stays open, and one that uses too much on
    // base as well isn't written again.
    let why = "the run was stopped, as it used more than 300 MB of memory (execution.limits.memoryMb)";
    let run = run_on_change(&scripted(&[plan(vec![first.clone()]), "```json\n{\"skip\": true}\n```".into()]), &env, "", "");
    assert_eq!((run.results[0].outcome, &run.results[0].reason), (ProbeOutcome::Inconclusive, &format!("doesn't finish on the change ({why}), but passes on the base commit")));
    std::fs::write(env.base.join("mod.py"), greedy).unwrap();
    let run = run_on_change(&scripted(&[plan(vec![first])]), &env, "", "");
    assert_eq!((run.results[0].outcome, run.results[0].reason.as_str()), (ProbeOutcome::Inconclusive, why));
    assert!(run.findings.is_empty() && run.gaps.is_empty(), "{:?}", run.gaps);
}

#[cfg(unix)]
#[test]
fn a_probe_that_hangs_stays_inconclusive_without_a_better_version() {
    let Some((_scratch, env, wait)) = hanging() else { return };
    let skip = "```json\n{\"skip\": true}\n```".to_string();
    // It uses something that only the change has.
    std::fs::write(env.head.join("new.py"), "").unwrap();
    let new = limited(1).replace("import threading", "import new\\nimport threading");
    let same = format!("```json\n{}\n```", serde_json::json!({"skip": false, "code": wait["code"]}));
    for (answer, reason) in [(skip, "passes on the base commit"), (limited(2), "fails on both"), (new, "nothing either: can't run on the base commit"), (same, "nothing either: head run ended TimedOut")] {
        let backend = scripted(&[plan(vec![wait.clone()]), answer]);
        let run = run_on_change(&backend, &env, "", "");
        assert_eq!(run.results[0].outcome, ProbeOutcome::Inconclusive, "{:?}", run.results);
        assert!(run.results[0].reason.ends_with(reason), "{:?}", run.results);
        assert!(run.findings.is_empty() && run.gaps.is_empty(), "{:?}", run.gaps);
    }
    // That no better version came because a call failed is a gap, also if that
    // was the call to repair it.
    let broken = format!("```json\n{}\n```", serde_json::json!({"skip": false, "code": "import no_such_module\n\ndef test_wait():\n    pass\n"}));
    for answers in [vec![], vec!["no idea".to_string()], vec![broken]] {
        let backend = scripted(&[vec![plan(vec![wait.clone()])], answers].concat());
        let run = run_on_change(&backend, &env, "", "");
        assert_eq!(run.results[0].outcome, ProbeOutcome::Inconclusive, "{:?}", run.results);
        let [gap] = run.gaps.as_slice() else { panic!("{:?}", run.gaps) };
        assert!(gap.contains("was not finished: "), "{gap}");
    }
    // One that has no place before the change, as it appends to a new file,
    // isn't written again, and one that hangs or fails there neither.
    std::fs::write(env.head.join("test_new.py"), "import mod\n").unwrap();
    let mut appended = wait.clone();
    (appended["file"], appended["mode"], appended["code"]) = ("test_new.py".into(), "append".into(), "\ndef test_wait():\n    assert mod.wait() == 1\n".into());
    let run = run_on_change(&scripted(&[plan(vec![appended])]), &env, "", "");
    assert_eq!((run.results[0].outcome, run.results[0].reason.as_str()), (ProbeOutcome::Inconclusive, "head run ended TimedOut"));
    assert!(run.gaps.is_empty(), "{:?}", run.gaps);
    let slow = "import time\n\ndef wait():\n    time.sleep(60)\n";
    for (base, code) in [(slow, wait["code"].as_str().unwrap()), ("", "import mod\n\ndef test_wait():\n    mod.wait()\n")] {
        std::fs::write(env.base.join("mod.py"), base).unwrap();
        let mut probe = wait.clone();
        probe["code"] = code.into();
        let run = run_on_change(&scripted(&[plan(vec![probe])]), &env, "", "");
        assert_eq!((run.results[0].outcome, run.results[0].reason.as_str()), (ProbeOutcome::Inconclusive, "head run ended TimedOut"));
    }
}

#[cfg(unix)]
#[test]
fn a_probe_that_hangs_is_a_gap_if_no_time_is_left() {
    let Some((_scratch, mut env, wait)) = hanging() else { return };
    std::fs::write(env.head.join("slow"), "").unwrap();
    env.config.run_timeout_sec = 6;
    env.config.commands = [("python".to_string(), "if [ -e slow ]; then sleep 30; else sleep 4; fi".to_string())].into();
    let backend = scripted(&[plan(vec![wait.clone()]), plan(vec![wait.clone(), wait])]);
    let change = Change { diff: "", files: &[], diff_about: &|_, _| String::new(), intent: None };
    // It ends during the run on base, or already during the one on the change.
    let run_until = |secs| run_probes(&backend, &env, &change, &ProbeOptions { deadline: Some(Instant::now() + std::time::Duration::from_secs(secs)), ..options() });
    let run = run_until(2);
    assert!(run.gaps[0].contains("time ran out before it ran on the base commit"), "{:?}", run.gaps);
    let run = run_until(8);
    assert_eq!(run.results[0].reason, "doesn't finish on the change, but passes on the base commit", "{:?}", run.results);
    let [other, gap] = run.gaps.as_slice() else { panic!("{:?}", run.gaps) };
    assert!(other.contains("before 1 of 2 probe tests ran"), "{other}");
    assert!(gap.ends_with("it doesn't finish on the change, but passes on the base commit, and time ran out"), "{gap}");
}

/// On the change, at a repeat there, or before the change.
#[cfg(unix)]
#[test]
fn a_probe_that_is_killed_shows_no_bug() {
    let killed = "the run was killed by signal 9, as the system does when memory runs out";
    let fail = "echo '--- FAIL: x'; exit 1";
    for (head, base, reason, gaps) in [
        ("touch left; exit 137", "exit 0", killed.to_string(), 0),
        ("[ -e runs ] && { touch left; exit 137; }; touch runs; echo '--- FAIL: x'; exit 1", "exit 0", format!("it failed on the change, but at a repeat {killed}"), 0),
        (fail, "touch left; exit 137", format!("it fails on the change, but on the commit before the change, {killed}"), 1),
    ] {
        let Some((_scratch, mut env)) = go_env() else { return };
        env.config.flake_runs = 2;
        std::fs::write(env.base.join("is-base"), "").unwrap();
        env.config.commands = [("go".to_string(), format!("if [ -e is-base ]; then {base}; else {head}; fi"))].into();
        let test = go_test("TestProbeKilled", "\tt.Fatal()");
        let backend = scripted(&[plan(vec![probe("Killed", "killed_probe_test.go", "TestProbeKilled", &test, 5, "\tif v >= hi {")])]);
        let run = run_on_change(&backend, &env, "", "");
        assert_eq!((run.results[0].outcome, &run.results[0].reason), (ProbeOutcome::Inconclusive, &reason));
        assert_eq!((run.findings.len(), run.gaps.len()), (0, gaps), "{:?}", run.gaps);
        // The next probe must not find what this one left.
        if env.sandbox == crate::execution::SandboxKind::Bubblewrap {
            env.config.commands = [("go".to_string(), "[ ! -e left ]".to_string())].into();
            for side in [Side::Head, Side::Base] {
                let (_, next) = env.run(side, "x_test.go", "TestX", false).unwrap();
                assert_eq!(next.exit_code, Some(0), "{side:?}: {}", next.output);
            }
        }
    }
}

/// Without models, the writer isn't told of them, and an answer with one has none.
#[test]
fn a_unit_for_a_model_is_only_asked_for_if_models_are_on() {
    let Some((_scratch, env)) = go_env() else { return };
    let change = Change { diff: "+++ b/clamp.go\n", files: &[changed("clamp.go")], diff_about: &|_, _| String::new(), intent: None };
    let ask = |models: bool, model: serde_json::Value, slips: bool| {
        let mut json: serde_json::Value = serde_json::from_str(&plan(vec![]).replace("```json", "").replace("```", "")).unwrap();
        json["unit"] = model;
        let answer = format!("```json\n{json}\n```");
        // Also if the answer has to be asked for again.
        let answers = if slips { vec![answer.replacen('{', "{,", 1), answer] } else { vec![answer] };
        let backend = scripted(&answers);
        let run = run_probes(&backend, &env, &change, &ProbeOptions { models, ..options() });
        assert!(run.gaps.is_empty(), "{:?}", run.gaps);
        let asked = backend.prompts.lock().unwrap()[0].contains("`touched`");
        assert_eq!(asked, models);
        run.wanted
    };
    let with = |models: bool, model: serde_json::Value| ask(models, model, false);
    let unit = serde_json::json!({"name": "Queue", "touched": "items", "setters": ["Put", "Take"], "orders": [{"calls": ["Put", "Take"]}], "existed": true, "alone": true});
    assert!(with(true, unit.clone()).unwrap().is_some());
    assert!(ask(true, unit.clone(), true).unwrap().is_some());
    assert!(with(false, unit).unwrap().is_none());
    assert!(with(true, serde_json::json!({"name": "clamp"})).unwrap().is_none());
    assert!(with(true, serde_json::Value::Null).is_err() && with(true, serde_json::json!("not needed")).is_err());
}

/// The diff of a large change is only a list of its files.
#[test]
fn the_writer_of_a_large_change_is_told_how_tests_look_too() {
    let Some((_scratch, env)) = go_env() else { return };
    let backend = scripted(&[plan(vec![])]);
    let change = Change { diff: "The diff is too large. Changed files:\n- src/a.ts\n", files: &[changed("src/a.ts")], diff_about: &|_, _| String::new(), intent: None };
    run_probes(&backend, &env, &change, &options());
    assert!(backend.prompts.lock().unwrap()[0].contains(language_guide(TestLanguage::TypeScript)));
}
