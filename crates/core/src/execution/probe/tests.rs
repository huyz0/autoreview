use std::sync::Mutex;

use autoreview_schema::ExecutionConfig;

use super::*;
use crate::agents::claude_code::InvokeResult;
use crate::execution::ExecutionEnv;

struct Scripted {
    responses: Mutex<Vec<String>>,
    prompts: Mutex<Vec<String>>,
}

impl AgentBackend for Scripted {
    fn invoke(&self, req: &InvokeRequest) -> anyhow::Result<InvokeResult> {
        self.prompts.lock().unwrap().push(req.prompt.clone());
        let mut responses = self.responses.lock().unwrap();
        anyhow::ensure!(!responses.is_empty(), "no more scripted responses");
        Ok(InvokeResult { final_text: responses.remove(0), usage: Usage::default(), wall_ms: 1 })
    }
}

fn scripted(responses: &[String]) -> Scripted {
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

fn judge(bug: bool) -> String {
    format!("```json\n{{\"bug\": {bug}, \"severity\": \"blocker\", \"reason\": \"values equal to hi must be kept\"}}\n```")
}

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

fn run_on_change(backend: &Scripted, env: &ExecutionEnv, diff: &str, intent: &str) -> ProbeRun {
    let change = Change { diff, diff_about: &|path, line| format!("the diff around {path}:{line}"), intent: Some(intent) };
    run_probes(backend, env, &change, &options())
}

fn options() -> ProbeOptions<'static> {
    ProbeOptions { writer_model: "w", judge_model: "j", max_turns: 4, deadline: None, max_probes: 5 }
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

#[test]
fn a_probe_that_fails_on_base_too_gets_a_second_version_and_no_third() {
    let Some((_scratch, env)) = go_env() else { return };
    let double = |want: u32| go_test("TestProbeDouble", &format!("\tif got := Double(2); got != {want} {{\n\t\tt.Fatalf(\"Double(2) = %d, want {want}\", got)\n\t}}"));
    // What the second version expects, whether the judge is asked, and the end.
    let cases = [(4, true, ProbeOutcome::Caught), (6, false, ProbeOutcome::Passed), (7, false, ProbeOutcome::Dismissed)];
    for (want, judged, outcome) in cases {
        let first = plan(vec![probe("Double is wrong", "double_probe_test.go", "TestProbeDouble", &double(5), 12, "\treturn v * 3")]);
        let mut answers = vec![first, rewrite(false, &double(want))];
        answers.extend(judged.then(|| judge(true)));
        let backend = scripted(&answers);
        let run = run_on_change(&backend, &env, "+++ b/clamp.go\n+\treturn v * 3\n", "Tidy up");
        assert_eq!(run.results[0].outcome, outcome, "{:?}", run.results);
        assert!(run.results[0].reason.contains("second version"), "{:?}", run.results);
        assert!(run.gaps.is_empty(), "{:?}", run.gaps);
        let prompts = backend.prompts.lock().unwrap();
        assert_eq!(prompts.len(), answers.len());
        for given in ["Tidy up", "+\treturn v * 3", "Double(2) = 6, want 5", "Double(2) = 4, want 5"] {
            assert!(prompts[1].contains(given), "{given}: {}", prompts[1]);
        }
        assert_eq!(run.findings.len(), usize::from(judged));
        if judged {
            // Both versions, so that the judge sees what was changed.
            assert!(prompts[2].contains("want 4") && prompts[2].contains("want 5"), "{}", prompts[2]);
            let reproduction: Reproduction = serde_json::from_value(run.findings[0].meta.as_ref().unwrap()[META_KEY].clone()).unwrap();
            assert!(reproduction.test.unwrap().code.contains("want 4"));
            assert_eq!(reproduction.attempts, 2);
        }
    }
}

#[test]
fn a_probe_whose_correction_cannot_be_read_is_a_gap() {
    let Some((_scratch, env)) = go_env() else { return };
    let wrong = go_test("TestProbeDouble", "\tt.Fatal(Double(2))");
    let backend = scripted(&[plan(vec![probe("Double is wrong", "double_probe_test.go", "TestProbeDouble", &wrong, 12, "")]), "no idea".to_string()]);
    let run = run_on_change(&backend, &env, "", "");
    assert_eq!(run.results[0].outcome, ProbeOutcome::Inconclusive, "{:?}", run.results);
    assert!(run.gaps[0].contains("fails on the base commit too"), "{:?}", run.gaps);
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
    let change = Change { diff: "", diff_about: &|_, _| String::new(), intent: None };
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
    assert!(prompts[1].contains("the diff") && prompts[1].contains("`TestBare`"), "{}", prompts[1]);
    assert!(prompts[2].contains("the diff around clamp.go:5"), "{}", prompts[2]);
}

#[test]
fn a_malformed_probe_beyond_the_limit_is_not_missing() {
    let backend = scripted(&[]);
    let Some((_scratch, env)) = go_env() else { return };
    let below = go_test("TestBelow", "\tif Clamp(1, 5) != 1 {\n\t\tt.Fatal()\n\t}");
    let answer = plan(vec![probe("Below", "below_test.go", "TestBelow", &below, 5, ""), serde_json::json!({"title": "cut off"})]);
    let change = Change { diff: "", diff_about: &|_, _| String::new(), intent: None };
    for (max_probes, gaps) in [(1, 0), (2, 1)] {
        backend.responses.lock().unwrap().push(answer.clone());
        let run = run_probes(&backend, &env, &change, &ProbeOptions { max_probes, ..options() });
        assert_eq!((run.results.len(), run.gaps.len()), (1, gaps), "{:?}", run.gaps);
    }
}

#[test]
fn guides_follow_the_changed_languages() {
    let guides = guides_for("+++ b/a.go\n+++ b/b.go\n+++ b/c.py\n+++ b/README.md\n");
    assert!(guides.contains("Go:") && guides.contains("Python:") && !guides.contains("Rust:"));
}
