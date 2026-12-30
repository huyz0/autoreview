//! `autoreview diff --execute repro` end to end, with a scripted `claude`
//! on PATH standing in for the model and a real Go toolchain running the
//! generated test.

use std::path::Path;

use assert_cmd::Command;
use autoreview_test_support::init_repo;
use serde_json::Value;

const BASE: &str = "package demo\n\nfunc Clamp(v, hi int) int {\n\tif v > hi {\n\t\treturn hi\n\t}\n\treturn v\n}\n";
const HEAD: &str = "package demo\n\nfunc Clamp(v, hi int) int {\n\tif v >= hi {\n\t\treturn hi - 1\n\t}\n\treturn v\n}\n";

/// Stands in for Vitest: runs the test file it is given.
const FAKE_VITEST: &str = r#"#!/usr/bin/env node
import { resolve } from "node:path";
try {
  await import(resolve(process.argv[3]));
  console.log("Tests  1 passed");
} catch (error) {
  console.log(`Tests  1 failed\n${error}`);
  process.exit(1);
}
"#;

/// Stands in for pytest: runs one function of a test file.
const FAKE_PYTEST: &str = r#"import runpy, sys
if __name__ == "__main__":
    file, name = sys.argv[-1].split("::")
    try:
        runpy.run_path(file)[name]()
        print("1 passed")
    except AssertionError as error:
        print(f"AssertionError: {error}\n1 failed")
        sys.exit(1)
"#;

/// Answers each kind of prompt the review sends: one correctness finding
/// from the correctness specialist, keep from the verifier, a Go test from
/// the repro writer, and yes from the repro judge.
const FAKE_CLAUDE: &str = r##"#!/usr/bin/env python3
import json, sys

DRAFT = r"""{
  "intent": "clear the latch", "observe": ["lit"], "file": "latch_steps_test.go", "mode": "create", "name": "TestAutoreviewReproLatch",
  "model": "model \"Latch\"\n\nvar lit: bool = false\n\naction set_it:\n    lit = true\n\naction clear:\n    lit = false\n",
  "code": "package demo\n\nimport (\n\t\"fmt\"\n\t\"strings\"\n\t\"testing\"\n)\n\nfunc autoreviewNew(t *testing.T) *Latch { return &Latch{} }\n\nfunc autoreviewStep(l *Latch, name string, args []string) {\n\tswitch name {\n\tcase \"set_it\":\n\t\tl.Set()\n\tcase \"clear\":\n\t\tl.Clear()\n\tdefault:\n\t\tpanic(name)\n\t}\n}\n\nfunc autoreviewSee(l *Latch) []any { return []any{l.on} }\n\nfunc TestAutoreviewReproLatch(t *testing.T) {\n\tAUTOREVIEW_LOOP\n}\n"
}"""

if "--version" in sys.argv:
    print("2.1.0 (fake)")
    sys.exit(0)
system = sys.argv[sys.argv.index("--append-system-prompt") + 1] if "--append-system-prompt" in sys.argv else ""
prompt = sys.stdin.read()
if "Write the smallest automated test" in prompt:
    test = 'package demo\n\nimport "testing"\n\nfunc TestAutoreviewReproClamp(t *testing.T) {\n\tif got := Clamp(5, 5); got != 5 {\n\t\tt.Fatalf("Clamp(5, 5) = %d, want 5", got)\n\t}\n}\n'
    body = {"skip": False, "reason": "Clamp at the limit", "file": "clamp_autoreview_test.go", "mode": "create", "name": "TestAutoreviewReproClamp", "code": test}
    if "litter" in prompt:
        write = 'os.WriteFile("gen.go", []byte("package demo\\n\\nconst unused = 2\\n"), 0o644)'
        body["code"] = test.replace('import "testing"', 'import (\n\t"os"\n\t"testing"\n)').replace(") {\n", ") {\n\t" + write + "\n", 1)
    if "judge: no" in prompt:
        body["code"] += "\n// judge: no\n"
    if "clamp.js" in prompt:
        test = 'import { clamp } from "@w/clamp";\nif (clamp(5, 5) !== 5) throw new Error(`clamp(5, 5) = ${clamp(5, 5)}, want 5`);\n'
        body |= {"file": "clamp_autoreview.test.js", "name": "clamp-at-the-limit", "code": test}
    if "clamp.py" in prompt:
        test = 'from demo.clamp import clamp\n\ndef test_clamp_limit():\n    assert clamp(5, 5) == 5, f"clamp(5, 5) = {clamp(5, 5)}, want 5"\n'
        body |= {"file": "tests/test_clamp_autoreview.py", "name": "test_clamp_limit", "code": test}
elif "You are testing a code change before it lands" in prompt:
    test = 'package demo\n\nimport "testing"\n\nfunc TestProbeClampLimit(t *testing.T) {\n\tif got := Clamp(5, 5); got != 5 {\n\t\tt.Fatalf("Clamp(5, 5) = %d, want 5", got)\n\t}\n}\n'
    body = {"intent": "clamp at the limit", "probes": [{
        "title": "Clamp lowers values equal to hi", "risk": "Clamp(5, 5) should stay 5.",
        "file": "limit_probe_test.go", "mode": "create", "name": "TestProbeClampLimit", "code": test,
        "location": {"path": "clamp.go", "line": 5, "snippet": "\t\treturn hi - 1"}},
        {"title": "a probe without a test"}]}
    if "`touched`" in prompt:
        body["unit"] = {"name": "Latch", "file": "clamp.go", "setters": ["Set", "Clear"], "state": "on", "touched": "on, by Clear", "orders": [{"calls": ["Set", "Clear"], "wrong": "it is still set"}], "existed": True, "alone": True}
    if "func (l *Latch)" in prompt:
        body["probes"] = []
elif "Write a model of one unit" in prompt:
    body = json.loads(DRAFT)
elif "This order of calls does something else since a code change" in prompt:
    body = {"verdict": "bug", "title": "Clear leaves the latch set", "risk": "Set, Clear, IsSet is true.", "location": {"path": "clamp.go", "line": 7, "snippet": "func (l *Latch) Clear() {}"}}
elif "Is this failure a real bug in the change" in prompt:
    body = {"bug": True, "severity": "high", "reason": "values equal to hi must be kept"}
elif "Does this failure demonstrate" in prompt:
    body = {"demonstrates": "judge: no" not in prompt, "at_location": True, "reason": "Clamp(5, 5) returned 4"}
elif "Fix it with the smallest correct code change" in prompt:
    asked = "fixer: good for probes" not in prompt or "title: Clamp lowers values equal" in prompt
    new = "if v > hi {\n\t\treturn hi" if "fixer: good" in prompt and asked else "if v >= hi {\n\t\treturn hi - 2"
    if "fixer: good once" in prompt and 'failed the "' in prompt:
        new = "if v > hi {\n\t\treturn unknown"
    body = {"skip": False, "reason": "keep hi", "edits": [{"file": "clamp.go", "old": "if v >= hi {\n\t\treturn hi - 1", "new": new}]}
    if "fixer: two files" in prompt and "title: Clamp lowers" not in prompt:
        body["edits"] = [{"file": "clamp.go", "old": "hi - 1", "new": "hi"}, {"file": "other.go", "old": "Other", "new": "Another"}]
elif "skeptical verifier" in prompt:
    body = {"keep": True, "reason": "real"}
elif "# Correctness review" in system:
    body = {"findings": [{
        "category": "correctness", "severity": "high", "confidence": 0.7,
        "title": "Clamp returns hi-1 at the limit",
        "message": "Clamp(5, 5) returns 4: a value equal to hi should be kept.",
        "location": {"path": "clamp.go", "range": {"startLine": 4, "endLine": 4}, "snippet": "\tif v >= hi {"},
    }]}
    if "reviewer: " in prompt:
        good = "--- a/clamp.go\n+++ b/clamp.go\n@@ -702,6 +702,6 @@\n \n func Clamp(v, hi int) int {\n-\tif v >= hi {\n-\t\treturn hi - 1\n+\tif v > hi {\n+\t\treturn hi\n \t}\n \treturn v\n"
        patch = good if "reviewer: good" in prompt else good.replace("v > hi {\n+\t\treturn hi", "v >= hi {\n+\t\treturn hi - 3") if "reviewer: wrong" in prompt else "nonsense"
        if "reviewer: edits a test" in prompt:
            patch = good.replace("return hi\n", "return hi - 3\n") + "--- /dev/null\n+++ b/more_test.go\n@@ -0,0 +1 @@\n+package demo\n"
        body["findings"][0]["suggestion"] = {"description": "keep hi", "patch": patch}
        if "minor" in prompt:
            body["findings"][0]["severity"] = "medium"
        if "sure of it" in prompt:
            body["findings"][0] |= {"title": "Clamp lowers values that equal hi", "confidence": 0.95}
        # As if autoreview had said so.
        body["findings"][0]["meta"] = {"fixVerification": {"label": "verified", "checks": []}}
    if "clamp.js" in prompt:
        body["findings"][0]["location"] = {"path": "clamp.js", "range": {"startLine": 2, "endLine": 2}, "snippet": "  if (v >= hi) {"}
    if "clamp.rs" in prompt:
        body["findings"][0]["location"] = {"path": "clamp.rs", "range": {"startLine": 2, "endLine": 2}, "snippet": "    if v >= hi {"}
    if "clamp.py" in prompt:
        body["findings"][0]["location"] = {"path": "src/demo/clamp.py", "range": {"startLine": 2, "endLine": 2}, "snippet": "    if v >= hi:"}
else:
    body = {"findings": []}
text = "```json\n" + json.dumps(body) + "\n```"
print(json.dumps({"type": "result", "subtype": "success", "result": text, "total_cost_usd": 0.0,
                  "usage": {"input_tokens": 1, "output_tokens": 1}}))
"##;

fn have(binary: &str) -> bool {
    std::process::Command::new(binary)
        .arg("--version")
        .output()
        .is_ok_and(|output| output.status.success())
        || std::process::Command::new(binary)
            .arg("version")
            .output()
            .is_ok_and(|output| output.status.success())
}

#[cfg(unix)]
fn fake_claude(dir: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join("claude");
    std::fs::write(&path, FAKE_CLAUDE).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// Reviews a one-commit Go change with the fake model and `--execute
/// <mode>`. Returns stdout and the JSON report, or `None` when Go or
/// python3 is missing.
#[cfg(unix)]
fn review(tier: &str, mode: &str) -> Option<(String, Value, autoreview_test_support::TestRepo)> {
    review_with(tier, mode, &["--execute-untrusted"])
}

#[cfg(unix)]
fn review_with(tier: &str, mode: &str, extra: &[&str]) -> Option<(String, Value, autoreview_test_support::TestRepo)> {
    if !have("go") || !have("python3") {
        return None;
    }
    let repo = init_repo(&[("go.mod", "module demo\n\ngo 1.21\n"), ("clamp.go", BASE)]);
    repo.commit(&[("clamp.go", HEAD)], "clamp at the limit");
    let (stdout, report) = review_repo(&repo, tier, mode, extra);
    Some((stdout, report, repo))
}

/// Reviews the last commit of `repo` with the fake model.
#[cfg(unix)]
fn review_repo(repo: &autoreview_test_support::TestRepo, tier: &str, mode: &str, extra: &[&str]) -> (String, Value) {
    let report = repo.path().join("report.json");
    let args = ["diff", "--base", "HEAD~1", "--tier", tier, "--aspects", "correctness", "--execute", mode, "--report-json", report.to_str().unwrap()];
    let output = autoreview(repo, &[&args, extra].concat());
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(report.exists(), "{stdout}\n{}", String::from_utf8_lossy(&output.stderr));
    let report: Value = serde_json::from_slice(&std::fs::read(&report).unwrap()).unwrap();
    (stdout, report)
}

/// Runs autoreview in `repo` with the fake model.
#[cfg(unix)]
fn autoreview(repo: &autoreview_test_support::TestRepo, args: &[&str]) -> std::process::Output {
    let bin = tempfile::tempdir().unwrap();
    fake_claude(bin.path());
    let config_home = tempfile::tempdir().unwrap();
    // Activated, if there is one.
    let environment = repo.path().join("env");
    let path = format!("{}:{}/bin:{}", bin.path().display(), environment.display(), std::env::var("PATH").unwrap_or_default());
    Command::cargo_bin("autoreview")
        .unwrap()
        .current_dir(repo.path())
        .env("PATH", path)
        .env("VIRTUAL_ENV", environment)
        .env("XDG_CONFIG_HOME", config_home.path())
        // The checkouts keep the line endings of the commit all the same.
        .env("GIT_CONFIG_PARAMETERS", "'core.autocrlf=true'")
        .args(args)
        .output()
        .unwrap()
}

/// The packages installed in the user's repository are used, but the
/// repository's own package comes from the reviewed commit: the working tree
/// has the bug fixed.
#[cfg(unix)]
#[test]
fn a_javascript_test_uses_the_installed_packages() {
    use autoreview_core::execution::{detect_sandbox, SandboxKind};
    use std::os::unix::fs::PermissionsExt;
    if detect_sandbox() != SandboxKind::Bubblewrap || !have("npx") || !have("python3") {
        return;
    }
    let base = "export function clamp(v, hi) {\n  if (v > hi) {\n    return hi;\n  }\n  return v;\n}\n";
    let package = r#"{"name": "@w/clamp", "type": "module", "exports": "./clamp.js", "devDependencies": {"vitest": "3"}}"#;
    let repo = init_repo(&[("package.json", package), (".gitignore", "node_modules\n"), ("clamp.js", base)]);
    repo.commit(&[("clamp.js", &base.replace("v > hi", "v >= hi").replace("return hi", "return hi - 1"))], "clamp");
    std::fs::write(repo.path().join("clamp.js"), base).unwrap();
    let modules = repo.path().join("node_modules");
    for dir in ["vitest", ".bin", "@w"] {
        std::fs::create_dir_all(modules.join(dir)).unwrap();
    }
    std::fs::write(modules.join("vitest/vitest.mjs"), FAKE_VITEST).unwrap();
    std::fs::set_permissions(modules.join("vitest/vitest.mjs"), std::fs::Permissions::from_mode(0o755)).unwrap();
    std::os::unix::fs::symlink("../vitest/vitest.mjs", modules.join(".bin/vitest")).unwrap();
    std::os::unix::fs::symlink("../..", modules.join("@w/clamp")).unwrap();
    let (stdout, report) = review_repo(&repo, "standard", "repro", &[]);
    let found = report["findings"].as_array().unwrap().iter().find(|finding| finding["meta"]["reproduction"].is_object());
    let reproduction = &found.expect("the agent finding is reported")["meta"]["reproduction"];
    assert_eq!(reproduction["status"], "reproduced", "{stdout}\n{reproduction}");
    assert!(reproduction["head"]["excerpt"].as_str().unwrap().contains("clamp(5, 5) = 4, want 5"));
}

/// The same for Python, without a sandbox, which would hide `/tmp` and so the
/// environment here. The active environment comes before `.venv`. It has
/// pytest and an editable install, which points at the working tree. The
/// submodule is as it was committed. The package needs a file that its build
/// wrote.
#[cfg(unix)]
#[test]
fn a_python_test_uses_the_environment_but_not_the_working_tree() {
    let base = "from limits import SHIFT\n\ndef clamp(v, hi):\n    if v > hi:\n        return hi\n    return v - SHIFT\n";
    let repo = init_repo(&[("pyproject.toml", ""), (".gitignore", ".venv\nenv\n_version.py\n"), ("src/demo/__init__.py", "from ._version import version\n"), ("src/demo/clamp.py", base)]);
    let submodule = repo.path().join("src/limits");
    std::fs::create_dir(&submodule).unwrap();
    std::fs::write(submodule.join("__init__.py"), "SHIFT = 0\n").unwrap();
    for args in [&["init", "-q"][..], &["add", "."], &["-c", "user.name=a", "-c", "user.email=a@b", "commit", "-qm", "x"]] {
        assert!(std::process::Command::new("git").args(args).current_dir(&submodule).status().unwrap().success());
    }
    repo.commit(&[("README", "")], "submodule");
    repo.commit(&[("src/demo/clamp.py", &base.replace("v > hi", "v >= hi").replace("return hi", "return hi - 1"))], "clamp");
    std::fs::write(repo.path().join("src/demo/clamp.py"), base).unwrap();
    std::fs::write(submodule.join("__init__.py"), "SHIFT = 7\n").unwrap();
    std::fs::write(repo.path().join("src/demo/_version.py"), "version = '1'\n").unwrap();
    // Nothing runs with the pytest of the one that isn't active.
    let mut packages = std::path::PathBuf::new();
    for (environment, pytest) in [(".venv", ""), ("env", FAKE_PYTEST)] {
        let environment = repo.path().join(environment);
        let made = std::process::Command::new("python3").args(["-m", "venv", "--without-pip"]).arg(&environment).status();
        if !made.is_ok_and(|status| status.success()) {
            return;
        }
        let find = "import site; print(site.getsitepackages()[0])";
        let found = std::process::Command::new(environment.join("bin/python")).args(["-c", find]).output().unwrap();
        packages = String::from_utf8(found.stdout).unwrap().trim().into();
        std::fs::write(packages.join("pytest.py"), pytest).unwrap();
    }
    std::fs::write(packages.join("demo.pth"), repo.path().join("src").to_str().unwrap()).unwrap();
    let (stdout, report) = review_repo(&repo, "standard", "repro", &["--execute-sandbox", "none"]);
    let found = report["findings"].as_array().unwrap().iter().find(|finding| finding["meta"]["reproduction"].is_object());
    let reproduction = &found.expect("the agent finding is reported")["meta"]["reproduction"];
    assert_eq!(reproduction["status"], "reproduced", "{stdout}\n{reproduction}");
    assert!(reproduction["head"]["excerpt"].as_str().unwrap().contains("clamp(5, 5) = 4, want 5"));
}

#[cfg(unix)]
#[test]
fn a_reproduced_finding_carries_its_test_and_gains_confidence() {
    let Some((stdout, report, repo)) = review("standard", "repro") else { return };
    assert!(stdout.contains("✓ reproduced by clamp_autoreview_test.go::TestAutoreviewReproClamp"), "{stdout}");
    let finding = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|finding| finding["title"] == "Clamp returns hi-1 at the limit")
        .expect("the agent finding is reported");
    assert_eq!(finding["confidence"], 0.95);
    let reproduction = &finding["meta"]["reproduction"];
    assert_eq!(reproduction["status"], "reproduced");
    assert_eq!(reproduction["head"]["outcome"], "failed");
    assert_eq!(reproduction["base"]["outcome"], "passed");
    assert!(reproduction["head"]["excerpt"].as_str().unwrap().contains("want 5"));
    assert!(report["costs"]["perStage"]["execution"].is_object(), "{}", report["costs"]);
    // The user's tree is never touched.
    assert!(!repo.path().join("clamp_autoreview_test.go").exists());
}

#[cfg(unix)]
#[test]
fn sandbox_none_runs_tests_directly() {
    let Some((stdout, report, _repo)) = review_with("standard", "repro", &["--execute-sandbox", "none"]) else { return };
    assert!(stdout.contains("without autoreview's sandbox"), "{stdout}");
    assert!(stdout.contains("✓ reproduced by"), "{stdout}");
    assert!(report["analysisCoverage"].as_array().unwrap().iter().all(|gap| gap["reason"] != "no_sandbox"));
}

#[cfg(unix)]
#[test]
fn a_failing_probe_on_a_deep_review_is_reported_as_a_finding() {
    let Some((stdout, report, repo)) = review("deep", "probe") else { return };
    assert!(stdout.contains("✓ caught: Clamp lowers values equal to hi"), "{stdout}");
    let finding = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|finding| finding["source"]["tool"] == "autoreview-execution")
        .unwrap_or_else(|| panic!("no probe finding in {}", report["findings"]));
    assert_eq!(finding["title"], "Clamp lowers values equal to hi");
    assert_eq!(finding["location"]["range"]["startLine"], 5);
    assert_eq!(finding["meta"]["reproduction"]["base"]["outcome"], "passed");
    assert!(finding["tags"].as_array().unwrap().contains(&Value::from("probe-test")));
    assert!(!repo.path().join("limit_probe_test.go").exists());
    let gaps = report["analysisCoverage"].as_array().unwrap();
    assert!(gaps.iter().any(|gap| gap["reason"] == "probes_missing"), "{gaps:?}");
}

/// A model is made only if the tests catch nothing.
#[cfg(unix)]
#[test]
fn a_qedo_model_is_the_fallback_of_the_probes() {
    if !have("qedo") {
        return;
    }
    let Some((stdout, _, _repo)) = review("deep", "qedo") else { return };
    assert!(stdout.contains("✓ caught: Clamp lowers values equal to hi") && stdout.contains("no model, as a test caught a bug already"), "{stdout}");
    let base = "package demo\n\ntype Latch struct{ on bool }\n\nfunc (l *Latch) Set() { l.on = true }\n\nfunc (l *Latch) Clear() { l.on = false }\n";
    let repo = init_repo(&[("go.mod", "module demo\n\ngo 1.21\n"), ("clamp.go", base)]);
    repo.commit(&[("clamp.go", &base.replace(" l.on = false ", ""))], "clear");
    let (stdout, report) = review_repo(&repo, "deep", "qedo", &["--execute-untrusted"]);
    assert!(stdout.contains("order of calls matters: on, by Clear; Set, Clear: it is still set") && stdout.contains("✓ caught: Clear leaves the latch set"), "{stdout}");
    let finding = report["findings"].as_array().unwrap().iter().find(|finding| finding["title"] == "Clear leaves the latch set").expect("it is reported");
    assert!(finding["message"].as_str().unwrap().contains("Calls: `new, set_it, clear`"), "{finding}");
    assert_eq!(finding["location"]["range"]["startLine"], 7);
    let (stdout, _) = review_repo(&repo, "deep", "probe", &["--execute-untrusted"]);
    assert!(!stdout.contains("qedo"), "{stdout}");
}

#[cfg(unix)]
#[test]
fn probes_skip_tiers_outside_probe_tiers() {
    let Some((stdout, report, _repo)) = review("standard", "probe") else { return };
    assert!(!stdout.contains("probe:"), "{stdout}");
    assert!(report["findings"].as_array().unwrap().iter().all(|f| f["source"]["tool"] != "autoreview-execution"));
}

/// The model is asked for neither a test nor a probe. A changed file for
/// which nothing is known brings the probes back.
#[cfg(unix)]
#[test]
fn a_project_that_cannot_run_tests_costs_no_model_call() {
    if !have("python3") || !have("cargo") {
        return;
    }
    let manifest = "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[lib]\npath = \"clamp.rs\"\n[dependencies]\nmissing = { path = \"missing\" }\n";
    let before = "pub fn clamp(v: i32, hi: i32) -> i32 {\n    if v > hi {\n        return hi;\n    }\n    v\n}\n";
    let after = "pub fn clamp(v: i32, hi: i32) -> i32 {\n    if v >= hi {\n        return hi - 1;\n    }\n    v\n}\n";
    let repo = init_repo(&[("Cargo.toml", manifest), ("clamp.rs", before)]);
    repo.commit(&[("clamp.rs", after)], "clamp at the limit");
    let (stdout, report) = review_repo(&repo, "deep", "repro,probe", &["--execute-untrusted"]);
    assert!(stdout.contains("? inconclusive: Clamp returns hi-1 at the limit — the project doesn't build: error: "), "{stdout}");
    assert!(stdout.contains("? no probes: the project doesn't build: error: "), "{stdout}");
    assert!(!stdout.contains("repro: ") && !stdout.contains("probe: "), "{stdout}");
    let findings = report["findings"].as_array().unwrap();
    let finding = findings.iter().find(|finding| finding["title"] == "Clamp returns hi-1 at the limit").unwrap();
    assert_eq!(finding["meta"]["reproduction"]["status"], "inconclusive");
    assert_eq!(finding["meta"]["reproduction"]["attempts"], 0);
    assert!(report["costs"]["perStage"]["execution"].is_null(), "{}", report["costs"]);
    // Too large for a prompt, which then only names the files.
    let large = format!("{after}{}", "// more\n".repeat(3000));
    repo.commit(&[("clamp.rs", before)], "back");
    repo.commit(&[("clamp.rs", &large)], "clamp at the limit");
    let (stdout, _) = review_repo(&repo, "deep", "probe", &["--execute-untrusted"]);
    assert!(stdout.contains("? no probes: "), "{stdout}");
    repo.commit(&[("clamp.rs", before), ("page.vue", "")], "back");
    repo.commit(&[("clamp.rs", after), ("page.vue", "<p/>\n")], "clamp at the limit");
    let (stdout, _) = review_repo(&repo, "deep", "probe", &["--execute-untrusted"]);
    assert!(stdout.contains("probe: ") && !stdout.contains("no probes"), "{stdout}");
}

/// Reviews the usual change with `notes`, which tell the fake model how good
/// the reviewer's patch and the fixer's fix are. Returns stdout and the
/// finding.
#[cfg(unix)]
fn review_and_fix(mode: &str, notes: &str, tool: &str) -> Option<(String, Value)> {
    if !have("go") || !have("python3") {
        return None;
    }
    let repo = init_repo(&[("go.mod", "module demo\n\ngo 1.21\n"), ("clamp.go", BASE)]);
    repo.commit(&[("clamp.go", &format!("{HEAD}\n// {notes}\n"))], "clamp at the limit");
    let (stdout, report) = review_repo(&repo, "deep", mode, &["--execute-untrusted"]);
    let findings = report["findings"].as_array().unwrap();
    let finding = findings.iter().find(|finding| finding["source"]["tool"] == tool).unwrap_or_else(|| panic!("{stdout}\n{report}"));
    Some((stdout, finding.clone()))
}

/// `apply` finds the fix beside the report and needs no model.
#[cfg(unix)]
#[test]
fn a_fix_asked_for_later_can_be_applied() {
    if !have("go") || !have("python3") {
        return;
    }
    let repo = init_repo(&[("go.mod", "module demo\n\ngo 1.21\n"), ("clamp.go", BASE)]);
    repo.commit(&[("clamp.go", &format!("{HEAD}\n// reviewer: wrong, fixer: good\n"))], "clamp at the limit");
    let (_, report) = review_repo(&repo, "standard", "repro", &["--execute-untrusted"]);
    let finding = report["findings"].as_array().unwrap().iter().find(|finding| finding["meta"]["reproduction"].is_object()).expect("a finding");
    assert!(finding["suggestion"]["patch"].as_str().unwrap().contains("hi - 3"), "{finding}");
    let id = finding["id"].as_str().unwrap();
    let source = || std::fs::read_to_string(repo.path().join("clamp.go")).unwrap().replace('\r', "");
    for (args, says) in [
        (&["fix", id, "--untrusted"][..], format!("Apply it with `autoreview apply {id}`.")),
        (&["apply", id, "--check", "--untrusted"], "label: verified".to_string()),
    ] {
        assert!(source().contains("v >= hi"));
        let output = autoreview(&repo, args);
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success() && text.contains(&says), "{text}\n{}", String::from_utf8_lossy(&output.stderr));
    }
    assert!(source().contains("if v > hi {\n\t\treturn hi\n"), "{}", source());
}

/// A repository with a finding that the review wrote no test for, and its id.
#[cfg(unix)]
fn untested_finding(notes: &str) -> Option<(autoreview_test_support::TestRepo, String)> {
    if !have("go") || !have("python3") {
        return None;
    }
    let repo = init_repo(&[("go.mod", "module demo\n\ngo 1.21\n"), ("clamp.go", BASE)]);
    repo.commit(&[("clamp.go", &format!("{HEAD}\n// {notes}\n"))], "clamp at the limit");
    let (_, report) = review_repo(&repo, "standard", "probe", &["--execute-untrusted"]);
    let finding = report["findings"].as_array().unwrap().iter().find(|finding| finding["category"] == "correctness").expect("a finding");
    assert!(finding["meta"]["reproduction"].is_null(), "{finding}");
    Some((repo, finding["id"].as_str().unwrap().to_string()))
}

/// For a finding that the review didn't test. `fix` keeps the test, so later
/// commands come to the same label.
#[cfg(unix)]
#[test]
fn a_fix_asked_for_gets_a_test_first() {
    let Some((repo, id)) = untested_finding("fixer: good") else { return };
    let id = id.as_str();
    for (args, says, not) in [
        (&["fix", id, "--untrusted", "--no-test"][..], "label: builds", "writing a test"),
        (&["fix", id, "--untrusted"], "✓ reproduced: ", "label: builds"),
        (&["fix", id, "--untrusted"], "label: verified", "writing a test"),
        (&["apply", id, "--keep-test"], "Added test TestAutoreviewReproClamp to ", "no generated test"),
        (&["apply", id, "--check", "--untrusted"], "label: verified", "label: builds"),
    ] {
        let output = autoreview(&repo, args);
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success() && text.contains(says) && !text.contains(not), "{args:?}: {text}\n{}", String::from_utf8_lossy(&output.stderr));
    }
    let test = Command::new("go").args(["test", "./..."]).current_dir(repo.path()).output().unwrap();
    assert!(test.status.success(), "{}", String::from_utf8_lossy(&test.stdout));
}

/// Neither a test that shows something else nor one that asks for the wrong
/// thing keeps the user from getting a fix.
#[cfg(unix)]
#[test]
fn a_fix_is_there_without_a_good_test() {
    let Some((repo, id)) = untested_finding("fixer: good once") else { return };
    let id = id.as_str();
    let run = |args: &[&str]| {
        let output = autoreview(&repo, args);
        (output.status.success(), String::from_utf8_lossy(&output.stdout).into_owned())
    };
    let (_, text) = run(&["fix", id, "--untrusted"]);
    let saved = text.lines().find_map(|line| line.strip_prefix("  test: ")?.split(" (`").next()).unwrap_or_else(|| panic!("{text}"));
    let mut test: Value = serde_json::from_slice(&std::fs::read(saved).unwrap()).unwrap();
    let code = test["test"]["code"].as_str().unwrap();
    test["test"]["code"] = code.replace("got != 5", "got != 6").into();
    std::fs::write(saved, test.to_string()).unwrap();
    let says = format!("If the test is wrong, delete {saved} and use `autoreview fix {id} --no-test`.");
    let (done, text) = run(&["fix", id, "--untrusted"]);
    assert!(!done && text.contains("turned down: repro test: ") && !text.contains("✗ repro test") && text.contains(&says), "{text}");
    let (done, text) = run(&["fix", id, "--untrusted", "--no-test"]);
    assert!(done && text.contains("label: builds"), "{text}");
    let (done, text) = run(&["apply", id, "--check", "--untrusted"]);
    assert!(!done && text.contains("label: rejected") && text.contains(&says), "{text}");
}

#[cfg(unix)]
#[test]
fn a_fix_goes_on_without_a_test_that_shows_something_else() {
    let Some((repo, id)) = untested_finding("fixer: good, judge: no") else { return };
    let id = id.as_str();
    let output = autoreview(&repo, &["fix", id, "--untrusted"]);
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success() && text.contains("· not reproduced: ") && text.contains("label: builds"), "{text}");
}

#[cfg(unix)]
#[test]
fn a_bug_that_a_probe_caught_gets_a_fix() {
    let Some((stdout, finding)) = review_and_fix("probe,fix", "fixer: good", "autoreview-execution") else { return };
    assert!(stdout.contains("✓ fix verified: Clamp lowers values equal to hi"), "{stdout}");
    assert_eq!(finding["meta"]["fixVerification"]["label"], "verified");
    assert!(finding["suggestion"]["patch"].as_str().unwrap().contains("+\tif v > hi {"), "{finding}");
    // The reviewer is surer of the same bug, without a test and with a wrong
    // patch. The report still keeps the probe.
    let (stdout, finding) = review_and_fix("probe,fix", "reviewer: wrong, sure of it, fixer: good for probes", "autoreview-execution").unwrap();
    assert!(stdout.contains("suppressed 1 duplicate"), "{stdout}");
    assert_eq!(finding["meta"]["fixVerification"]["label"], "verified");
    assert!(finding["suggestion"]["patch"].as_str().unwrap().contains("+\tif v > hi {"), "{finding}");
}

/// The test for the finding and the probe show the same bug. The second fix
/// costs no model call and isn't counted.
#[cfg(unix)]
#[test]
fn one_fix_serves_a_finding_and_a_probe_of_the_same_bug() {
    if !have("go") || !have("python3") {
        return;
    }
    // With `minor`, the probe comes first. Its fix replaces a wrong patch, or it
    // gets the good one without asking the fixer. In the last two, the fixer
    // has no fix for the first finding, or one that isn't proven.
    for (notes, max) in [
        ("fixer: good", 1),
        ("reviewer: good, fixer: bad", 1),
        ("reviewer: wrong, minor, fixer: good", 1),
        ("reviewer: good, minor, fixer: bad", 1),
        ("fixer: good for probes", 2),
        ("fixer: two files, fixer: good for probes", 2),
    ] {
        let config = &format!("execution:\n  fix:\n    maxFixes: {max}\n");
        let repo = init_repo(&[("go.mod", "module demo\n\ngo 1.21\n"), ("clamp.go", BASE), ("other.go", "package demo\n\nconst Other = 1\n"), (".autoreview/config.yaml", config)]);
        repo.commit(&[("clamp.go", &format!("{HEAD}\n// {notes}\n"))], "clamp at the limit");
        let (stdout, report) = review_repo(&repo, "deep", "repro,probe,fix", &["--execute-untrusted"]);
        assert!(stdout.contains(&format!("then 2 other finding(s), writing up to {max}...")), "{stdout}");
        assert_eq!(stdout.matches("= the fix for ").count(), 1, "{notes}: {stdout}");
        assert_eq!(stdout.matches("✓ fix builds").count(), usize::from(notes.contains("two files")), "{notes}: {stdout}");
        assert_eq!(stdout.matches("✓ fix verified").count(), 2, "{stdout}");
        let findings = report["findings"].as_array().unwrap();
        let fixed: Vec<_> = findings.iter().filter(|finding| finding["meta"]["fixVerification"]["label"] == "verified").collect();
        assert_eq!(fixed.len(), 2, "{report}");
        let shared = |finding: &&&Value| finding["suggestion"]["description"].as_str().unwrap().contains("(The same patch is suggested for ");
        assert_eq!(fixed.iter().filter(shared).count(), 1, "{report}");
        assert_eq!(fixed[0]["suggestion"]["patch"], fixed[1]["suggestion"]["patch"], "{notes}");
    }
}

/// Without bwrap, tests write into the checkout that fixes are checked in.
#[cfg(unix)]
#[test]
fn what_a_test_left_behind_does_not_turn_down_a_patch() {
    if !have("go") || !have("python3") {
        return;
    }
    let repo = init_repo(&[("go.mod", "module demo\n\ngo 1.21\n"), ("clamp.go", BASE)]);
    repo.commit(&[("clamp.go", &format!("{HEAD}\n// reviewer: good, litter\n"))], "clamp at the limit");
    let (stdout, _) = review_repo(&repo, "deep", "repro,fix", &["--execute-untrusted", "--execute-sandbox", "none"]);
    assert!(stdout.contains("✓ fix verified: Clamp returns hi-1 at the limit"), "{stdout}");
}

/// The label is always that of the patch the finding carries.
#[cfg(unix)]
#[test]
fn a_patch_of_the_reviewer_is_checked_and_replaced_if_it_fails() {
    let fixer = "Fix written by the model";
    let cases = [
        ("reviewer: good, fixer: bad", Some("verified"), "keep hi"),
        ("reviewer: wrong, fixer: good", Some("verified"), fixer),
        ("reviewer: wrong, fixer: bad", Some("rejected"), "keep hi"),
        ("reviewer: nonsense, fixer: good", Some("verified"), fixer),
        ("reviewer: edits a test, fixer: good", Some("verified"), fixer),
        ("reviewer: edits a test, fixer: bad", Some("unchecked"), "keep hi"),
    ];
    std::thread::scope(|scope| {
        for (notes, label, description) in cases {
            scope.spawn(move || {
                let Some((stdout, finding)) = review_and_fix("repro,fix", notes, "claude-code") else { return };
                assert_eq!(finding["meta"]["fixVerification"]["label"].as_str(), label, "{notes}: {stdout}");
                assert!(finding["suggestion"]["description"].as_str().unwrap().starts_with(description), "{notes}: {finding}");
                assert_eq!(finding["suggestion"]["safety"], "needs-review", "{notes}");
                assert_eq!(stdout.contains("(`autoreview apply "), label == Some("verified"), "{notes}: {stdout}");
                if label != Some("unchecked") {
                    // The reviewer's line numbers are wrong.
                    assert!(!finding["suggestion"]["patch"].as_str().unwrap().contains("@@ -702,"), "{notes}: {finding}");
                }
                if label == Some("unchecked") {
                    let checks = finding["meta"]["fixVerification"]["checks"].as_array().unwrap();
                    assert!(checks.len() == 1 && checks[0]["detail"].as_str().unwrap().contains("it creates more_test.go"), "{notes}: {finding}");
                }
                assert_eq!(stdout.matches("✓ fix verified").count(), usize::from(label == Some("verified")), "{notes}: {stdout}");
            });
        }
    });
}
