use std::process::Command;

use autoreview_schema::{
    ExecutionConfig, FindingFingerprints, FindingSource, FindingSourceKind, FixLabel, Location,
    LocationRange, Severity, Side as LineSide,
};

use super::*;
use crate::execution::repro::{META_KEY, ReproTest};
use crate::execution::{PlaceMode, SandboxKind};

const HEAD: &str = "package demo\n\nfunc Clamp(v, hi int) int {\n\tif v >= hi {\n\t\treturn hi - 1\n\t}\n\treturn v\n}\n";
const KEPT_TEST: &str = "package demo\n\nimport \"testing\"\n\nfunc TestClampBelow(t *testing.T) {\n\tif got := Clamp(1, 5); got != 1 {\n\t\tt.Fatal(got)\n\t}\n}\n";
const REPRO_TEST: &str = "package demo\n\nimport \"testing\"\n\nfunc TestAutoreviewReproClamp(t *testing.T) {\n\tif got := Clamp(5, 5); got != 5 {\n\t\tt.Fatalf(\"Clamp(5, 5) = %d, want 5\", got)\n\t}\n}\n";

/// A diff of `clamp.go` from HEAD to `fixed`.
fn patch_for(fixed_body: &str) -> String {
    let old: Vec<&str> = HEAD.lines().collect();
    let new: Vec<&str> = fixed_body.lines().collect();
    let mut patch = format!(
        "diff --git a/clamp.go b/clamp.go\n--- a/clamp.go\n+++ b/clamp.go\n@@ -1,{} +1,{} @@\n",
        old.len(),
        new.len()
    );
    for line in &old {
        patch.push_str(&format!("-{line}\n"));
    }
    for line in &new {
        patch.push_str(&format!("+{line}\n"));
    }
    patch
}

const FIXED: &str = "package demo\n\nfunc Clamp(v, hi int) int {\n\tif v > hi {\n\t\treturn hi\n\t}\n\treturn v\n}\n";
const NO_BUILD: &str = "package demo\n\nfunc Clamp(v, hi int) int {\n\tif v > hi {\n\t\treturn hi\n\t}\n\treturn w\n}\n";
/// Passes the repro test but breaks `TestClampBelow`.
const GAMED: &str = "package demo\n\nfunc Clamp(v, hi int) int {\n\treturn hi\n}\n";

fn git(dir: &Path, args: &[&str]) {
    let output = Command::new("git")
        .current_dir(dir)
        .args([
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@t",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// A head checkout of a Go module with one passing test, or `None`
/// without Go.
fn go_env(extra: &[(&str, &str)]) -> Option<(tempfile::TempDir, ExecutionEnv)> {
    let go = Command::new("go").arg("version").output();
    if !go.is_ok_and(|output| output.status.success()) {
        return None;
    }
    let scratch = tempfile::tempdir().unwrap();
    let head = scratch.path().join("head");
    std::fs::create_dir_all(&head).unwrap();
    std::fs::create_dir_all(scratch.path().join("cache")).unwrap();
    std::fs::write(head.join("go.mod"), "module demo\n\ngo 1.21\n").unwrap();
    std::fs::write(head.join("clamp.go"), HEAD).unwrap();
    std::fs::write(head.join("clamp_test.go"), KEPT_TEST).unwrap();
    for (path, body) in extra {
        std::fs::create_dir_all(head.join(path).parent().unwrap()).unwrap();
        std::fs::write(head.join(path), body).unwrap();
    }
    git(&head, &["init", "-q"]);
    git(&head, &["add", "-A"]);
    git(&head, &["commit", "-qm", "head"]);
    let env = ExecutionEnv {
        base: head.clone(),
        head,
        cache: scratch.path().join("cache"),
        sandbox: SandboxKind::None,
        config: ExecutionConfig {
            flake_runs: 1,
            ..Default::default()
        },
        copies: Default::default(),
        without_submodules: None,
        packages: Default::default(),
        python: None,
    };
    Some((scratch, env))
}

fn finding(reproduced: bool) -> Finding {
    let mut finding = Finding {
        id: "f1".into(),
        fingerprints: FindingFingerprints {
            primary: "f1".into(),
            secondary: None,
        },
        source: FindingSource {
            kind: FindingSourceKind::Agent,
            tool: "claude-code".into(),
            rule_id: None,
            aspect: Some("correctness".into()),
            backend: None,
        },
        category: "correctness".into(),
        severity: Severity::High,
        confidence: 0.95,
        title: "Clamp returns hi-1 at the limit".into(),
        message: "Clamp(5, 5) returns 4.".into(),
        location: Location {
            path: "clamp.go".into(),
            range: LocationRange {
                start_line: 4,
                ..Default::default()
            },
            snippet: "if v >= hi {".into(),
            side: LineSide::New,
        },
        related_locations: None,
        suggestion: None,
        tags: None,
        meta: None,
    };
    if reproduced {
        let reproduction = Reproduction {
            status: ReproStatus::Reproduced,
            reason: "Clamp(5, 5) returned 4".into(),
            test: Some(ReproTest {
                file: "clamp_autoreview_test.go".into(),
                name: "TestAutoreviewReproClamp".into(),
                mode: PlaceMode::Create,
                code: REPRO_TEST.into(),
                command: String::new(),
                race: false,
            }),
            head: None,
            base: None,
            attempts: 1,
            retries: Vec::new(),
        };
        let value = serde_json::to_value(&reproduction).unwrap();
        finding.meta = Some([(META_KEY.to_string(), value)].into_iter().collect());
    }
    finding
}

fn gone(_: &Path, _: &[String]) -> FixCheck {
    check(FixCheckKind::FindingGone, FixCheckStatus::Passed, None, "")
}

fn statuses(verification: &FixVerification) -> Vec<(FixCheckKind, FixCheckStatus)> {
    verification
        .checks
        .iter()
        .map(|check| (check.kind, check.status))
        .collect()
}

#[test]
fn a_real_fix_is_verified() {
    let Some((_scratch, env)) = go_env(&[]) else {
        return;
    };
    let verification = check_fix(&env, &finding(true), &patch_for(FIXED), 1, &mut gone).unwrap();
    assert_eq!(verification.label, FixLabel::Verified, "{verification:#?}");
    use FixCheckKind::*;
    use FixCheckStatus::*;
    assert_eq!(
        statuses(&verification),
        vec![
            (Applies, Passed),
            (FindingGone, Passed),
            (Builds, Passed),
            (ReproTest, Passed),
            (ExistingTests, Passed)
        ]
    );
    assert!(
        !env.head.join("clamp_autoreview_test.go").exists(),
        "the repro test must be taken out again"
    );
}

/// They say how the user wants to write code, not whether a fix works.
#[test]
fn gits_settings_for_whitespace_do_not_decide_about_a_fix() {
    let (Some((_dir, env)), spaces) = (go_env(&[]), FIXED.replace("return hi\n", "return hi  \n")) else { return };
    for setting in ["error-all", "fix"] {
        git(&env.head, &["config", "apply.whitespace", setting]);
        let verification = check_fix(&env, &finding(true), &patch_for(&spaces), 1, &mut gone).unwrap();
        assert_eq!(verification.label, FixLabel::Verified, "{setting}: {verification:?}");
        assert_eq!(std::fs::read_to_string(env.head.join("clamp.go")).unwrap(), spaces);
        git(&env.head, &["checkout", "-q", "."]);
    }
}

#[test]
fn a_fix_that_does_not_compile_is_rejected_at_the_build() {
    let Some((_scratch, env)) = go_env(&[]) else {
        return;
    };
    let verification = check_fix(&env, &finding(true), &patch_for(NO_BUILD), 1, &mut gone).unwrap();
    assert_eq!(verification.label, FixLabel::Rejected);
    let failure = verification.failure().unwrap();
    assert_eq!(failure.kind, FixCheckKind::Builds);
    assert!(
        failure.detail.contains("undefined: w"),
        "{}",
        failure.detail
    );
    assert_eq!(verification.checks.len(), 3, "later checks must not run");
}

/// Two projects, each with the output and status of its command without and
/// with the fix.
#[test]
fn each_project_counts_unless_it_fails_without_the_fix_too() {
    use FixCheckStatus::{Failed, Passed, Skipped};
    let (ok, old, new) = ("ok 0", "old error 1", "new error 1");
    let (missing, slow) = ("gone 127", "slow 9");
    let (greedy, killed) = ("greedy 8", "Killed 137");
    let cold = "1 passed 7";
    let again = "already failing without the fix";
    for (projects, build, tests, detail) in [
        ([[ok, ok], [ok, ok]], Passed, Passed, ""),
        ([[ok, new], [ok, ok]], Failed, Failed, "new"),
        ([[ok, ok], [ok, new]], Failed, Failed, "new"),
        ([[old, ok], [ok, ok]], Passed, Passed, ""),
        ([[old, new], [ok, ok]], Skipped, Passed, again),
        ([[old, old], [old, new]], Skipped, Skipped, again),
        ([[old, new], [ok, new]], Failed, Failed, "new"),
        // Not installed, or too slow, which says nothing about the fix.
        ([[missing, missing], [ok, ok]], Skipped, Skipped, "not installed"),
        ([[missing, missing], [ok, new]], Failed, Failed, "new"),
        ([[missing, new], [ok, ok]], Failed, Failed, "new"),
        ([[ok, slow], [ok, ok]], Skipped, Skipped, "timed out"),
        ([[ok, slow], [ok, new]], Failed, Failed, "new"),
        ([[slow, new], [ok, ok]], Failed, Failed, "new"),
        // Uses too much only with the fix, or without it too.
        ([[ok, greedy], [ok, ok]], Failed, Failed, "more than 20 processes"),
        ([[greedy, greedy], [ok, ok]], Skipped, Skipped, "more than 20 processes"),
        ([[slow, greedy], [ok, ok]], Skipped, Skipped, "more than 20 processes"),
        ([[greedy, new], [ok, ok]], Skipped, Skipped, "without the fix, the run was stopped, as it had more than 20 processes"),
        // Only at the first run with the fix, as a build does.
        ([[ok, cold], [ok, ok]], Passed, Passed, ""),
        ([[ok, killed], [ok, ok]], Skipped, Skipped, "killed by signal 9"),
        ([[killed, new], [ok, ok]], Skipped, Skipped, "without the fix, the run was killed by signal 9"),
    ] {
        let scratch = tempfile::tempdir().unwrap();
        let head = scratch.path().join("head");
        let mut patch = String::new();
        for (name, [old, new]) in ["a", "b"].iter().zip(projects) {
            std::fs::create_dir_all(head.join(name)).unwrap();
            std::fs::write(head.join(name).join("package.json"), "{}").unwrap();
            std::fs::write(head.join(name).join("x.ts"), format!("// {old}\n")).unwrap();
            // With a second line, so that there is a change in every case.
            patch += &format!("--- a/{name}/x.ts\n+++ b/{name}/x.ts\n@@ -1 +1,2 @@\n-// {old}\n+// {new}\n+// fixed\n");
        }
        git(&head, &["init", "-q"]);
        // On macOS it takes a second or two to see what a run uses.
        let is_greedy = projects.concat().iter().any(|line| [greedy, cold].contains(line));
        let mut config = ExecutionConfig { run_timeout_sec: if is_greedy { 8 } else { 1 }, ..Default::default() };
        config.limits.processes = Some(20);
        let command = "line=$(head -n 1 x.ts); line=${line#// }; status=${line##* }; [ $status = 9 ] && sleep 30; [ $status = 7 ] && { status=0; [ -e ../warm ] || { status=8; touch ../warm; }; }; [ $status = 8 ] && { for i in $(seq 30); do sleep 30 & done; wait; }; echo \"$line\"; [ $status = 0 ] && echo 1 passed; exit $status";
        config.fix.build_commands.insert("typescript".into(), command.into());
        config.fix.test_commands.insert("typescript".into(), command.into());
        let env = ExecutionEnv {
            base: head.clone(),
            head: head.clone(),
            cache: scratch.path().join("cache"),
            sandbox: SandboxKind::None,
            config,
            copies: Default::default(),
            without_submodules: None,
            packages: Default::default(),
            python: None,
        };
        let patch_file = scratch.path().join("fix.patch");
        std::fs::write(&patch_file, &patch).unwrap();
        let (result, paths) = apply(&head, &patch_file);
        let paths = paths.unwrap_or_else(|| panic!("{result:?}"));
        let built = super::build(&env, &patch_file, &paths);
        assert_eq!(built.status, build, "{projects:?}: {}", built.detail);
        assert!(built.detail.contains(detail), "{projects:?}: {}", built.detail);
        let tested = existing_tests(&env, &patch_file, &paths);
        assert_eq!(tested.status, tests, "{projects:?}: {}", tested.detail);
        let left = std::fs::read_to_string(head.join("a/x.ts")).unwrap();
        assert!(left.ends_with("// fixed\n"), "the fix stays applied");
    }
}

/// The check runs without the fix too, and Python must not go on with what
/// that compiled: the file has the same size, often in the same second.
#[test]
fn python_imports_the_fixed_code_after_the_check() {
    let run = |dir: &Path, args: &[&str]| Command::new("python").current_dir(dir).args(args).output();
    if !run(Path::new("/"), &["--version"]).is_ok_and(|output| output.status.success()) {
        return;
    }
    let Some((scratch, env)) = go_env(&[]) else {
        return;
    };
    let head = &env.head;
    std::fs::write(head.join("legacy.py"), "print \"x\"\n").unwrap();
    std::fs::write(head.join("calc.py"), "value = 1 - 2\n").unwrap();
    let patch_file = scratch.path().join("fix.patch");
    std::fs::write(&patch_file, "--- a/calc.py\n+++ b/calc.py\n@@ -1 +1 @@\n-value = 1 - 2\n+value = 1 + 2\n").unwrap();
    let (_, paths) = apply(head, &patch_file);
    // As if the first run had taken a while.
    let earlier = std::time::SystemTime::now() - std::time::Duration::from_secs(60);
    std::fs::File::options().append(true).open(head.join("calc.py")).unwrap().set_modified(earlier).unwrap();
    let built = super::build(&env, &patch_file, &paths.unwrap());
    assert!(built.status == FixCheckStatus::Skipped && built.detail.starts_with("already failing"), "{built:?}");
    let output = run(head, &["-c", "import calc; print(calc.value)"]).unwrap();
    assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "3");
}

#[test]
fn code_that_no_command_compiles_is_not_said_to_build() {
    let Some((scratch, env)) = go_env(&[("web/app.js", "let a = 1\n"), ("NOTES.md", "old\n")]) else {
        return;
    };
    let patch_file = scratch.path().join("fix.patch");
    std::fs::write(&patch_file, patch_for(FIXED)).unwrap();
    let build = |paths: &[&str]| super::build(&env, &patch_file, &paths.iter().map(|path| path.to_string()).collect::<Vec<_>>());
    assert_eq!(build(&["clamp.go", "NOTES.md"]).status, FixCheckStatus::Passed);
    assert_eq!(build(&["clamp.go", "[id]/x.go"]).status, FixCheckStatus::Passed, "only the shell can't take it");
    let mixed = build(&["clamp.go", "web/app.js"]);
    assert!(mixed.status == FixCheckStatus::Skipped && mixed.detail.contains("web/app.js"), "{mixed:?}");
}

/// The later checks would otherwise run without the fix.
#[test]
fn a_command_that_changes_the_fixed_file_does_not_undo_the_fix() {
    let Some((_scratch, mut env)) = go_env(&[]) else {
        return;
    };
    // Fails, and changes the file only when it runs without the fix.
    let command = "grep -q 'v >= hi' clamp.go && echo '// generated' > clamp.go; exit 1";
    env.config.fix.build_commands.insert("go".into(), command.into());
    let verification = check_fix(&env, &finding(true), &patch_for(FIXED), 1, &mut gone).unwrap();
    let failure = verification.failure().unwrap();
    assert_eq!(failure.kind, FixCheckKind::Builds);
    assert!(failure.detail.contains("could not be put back"), "{}", failure.detail);
}

#[test]
fn a_command_that_fails_without_submodules_runs_with_them() {
    let Some((_scratch, mut env)) = go_env(&[("sub/ok", "")]) else { return };
    let Some((_other, without)) = go_env(&[]) else { return };
    env.without_submodules = Some(Box::new(without));
    let fixed = "! grep -q 'v > hi' clamp.go";
    for (command, status, detail) in [
        ("test ! -e sub/ok".to_string(), FixCheckStatus::Passed, ""),
        ("test -e sub/ok".to_string(), FixCheckStatus::Passed, ""),
        ("test -e sub/ok || exit 127".to_string(), FixCheckStatus::Passed, ""),
        (format!("test -e sub/ok && {fixed}"), FixCheckStatus::Failed, ""),
        (fixed.to_string(), FixCheckStatus::Failed, ""),
        ("test -z \"$(git status --porcelain)\"".to_string(), FixCheckStatus::Passed, ""),
        ("test -e sub/ok && test -z \"$(git status --porcelain)\"".to_string(), FixCheckStatus::Passed, ""),
        ("false".to_string(), FixCheckStatus::Skipped, "already failing without the fix: false"),
    ] {
        env.config.fix.build_commands.insert("go".into(), command.clone());
        env.without_submodules.as_mut().unwrap().config = env.config.clone();
        let patch = patch_for(FIXED);
        let mut committed = |checkout: &Path, paths: &[String]| {
            commit_all(checkout).unwrap();
            gone(checkout, paths)
        };
        let verification = check_fix(&env, &finding(false), &patch, 1, &mut committed).unwrap();
        let built = verification.checks.iter().find(|check| check.kind == FixCheckKind::Builds).unwrap();
        assert_eq!((built.status, built.detail.as_str()), (status, detail), "{command}");
        crate::execution::fixer::reset(&env, "HEAD~1").unwrap();
        for env in [&env, env.without_submodules.as_ref().unwrap()] {
            assert_eq!(std::fs::read_to_string(env.head.join("clamp.go")).unwrap(), HEAD);
        }
    }
}

/// A pass where the finding was not reproduced would show nothing.
#[test]
fn a_reproduced_test_runs_with_submodules_after_the_build() {
    for (build, test, status) in [
        ("touch made", "test -e made && echo '--- PASS'", FixCheckStatus::Passed),
        ("test -e sub/ok && touch made", "test -e made && echo '--- PASS'", FixCheckStatus::Passed),
        ("true", "test -e sub/ok && echo '--- PASS'", FixCheckStatus::Passed),
        ("true", "test ! -e sub/ok && echo '--- PASS'", FixCheckStatus::Failed),
    ] {
        let Some((_scratch, mut env)) = go_env(&[("sub/ok", "")]) else { return };
        let Some((_other, mut without)) = go_env(&[]) else { return };
        env.config.fix.build_commands.insert("go".into(), build.into());
        env.config.commands.insert("go".into(), test.into());
        without.config = env.config.clone();
        env.without_submodules = Some(Box::new(without));
        let verification = check_fix(&env, &finding(true), &patch_for(FIXED), 1, &mut gone).unwrap();
        let tested = verification.checks.iter().find(|check| check.kind == FixCheckKind::ReproTest).unwrap();
        assert_eq!(tested.status, status, "{build}, {test}: {}", tested.detail);
    }
}

#[test]
fn a_new_package_is_not_excused_by_failing_where_it_does_not_exist() {
    // Neither directory is a package without the fix.
    for others in [&[][..], &[("inner/deep/x.go", "package deep\n")], &[("inner/x_test.go", "package inner\n")]] {
        let Some((_scratch, env)) = go_env(others) else {
            return;
        };
        let patch = "--- /dev/null\n+++ b/inner/new.go\n@@ -0,0 +1,3 @@\n+package inner\n+\n+var X = missing\n";
        let verification = check_fix(&env, &finding(false), patch, 1, &mut gone).unwrap();
        let failure = verification.failure().unwrap();
        assert!(failure.kind == FixCheckKind::Builds && failure.detail.contains("undefined: missing"), "{failure:?}");
    }
}

#[test]
fn an_old_vet_warning_does_not_hide_a_compile_error() {
    let old = "package demo\n\nimport \"fmt\"\n\nfunc warn() { fmt.Printf(\"%d\\n\", \"s\") }\n";
    for (body, status, detail) in [
        (FIXED.to_string(), FixCheckStatus::Skipped, "already failing without the fix: go vet ."),
        (FIXED.replace("return v\n", "return nope\n"), FixCheckStatus::Failed, "undefined: nope"),
    ] {
        let Some((scratch, env)) = go_env(&[("old.go", old)]) else {
            return;
        };
        let patch_file = scratch.path().join("fix.patch");
        std::fs::write(&patch_file, patch_for(&body)).unwrap();
        let (_, paths) = apply(&env.head, &patch_file);
        let built = super::build(&env, &patch_file, &paths.unwrap());
        assert!(built.status == status && built.detail.contains(detail), "{built:?}");
    }
}

/// `go build` asks git about a program's commit, which fails in the sandbox
/// when the repository is in the home directory. The binary stays out too.
#[test]
fn a_go_program_builds_where_git_does_not_work() {
    let Some((scratch, env)) = go_env(&[("cmd/tool/main.go", "package main\n\nfunc main() {}\n")]) else {
        return;
    };
    let patch_file = scratch.path().join("fix.patch");
    std::fs::write(&patch_file, "--- a/cmd/tool/main.go\n+++ b/cmd/tool/main.go\n@@ -1,3 +1,3 @@\n package main\n \n-func main() {}\n+func main() { println() }\n").unwrap();
    let (_, paths) = apply(&env.head, &patch_file);
    std::fs::write(env.head.join(".git/HEAD"), "ref: refs/heads/gone\n").unwrap();
    std::fs::write(env.head.join(".git/index"), "broken").unwrap();
    let built = super::build(&env, &patch_file, &paths.unwrap());
    assert_eq!(built.status, FixCheckStatus::Passed, "{}", built.detail);
    assert!(!env.head.join("tool").exists());
}

/// Each command fails, and leaves files where the fix adds something.
#[test]
fn only_code_that_exists_without_the_fix_excuses_it() {
    use FixCheckStatus::{Failed, Skipped};
    let file = |path: &str| {
        let line = if path.ends_with(".rs") || path.ends_with(".go") { "// new" } else { "# new" };
        format!("--- /dev/null\n+++ b/{path}\n@@ -0,0 +1 @@\n+{line}\n")
    };
    let left = "mkdir -p tool/target; touch tool/target/x.rs tool/Cargo.lock Cargo.lock; exit 1";
    for (language, command, files, status) in [
        ("go", "exit 1; : {dir}", vec!["tests/new_test.go"], Failed),
        ("go", "exit 1; : {dir}", vec!["old/new_test.go"], Skipped),
        ("go", "exit 1; : {dir}", vec!["only/new_test.go"], Skipped),
        ("go", "exit 1; : {dir}", vec!["only/new.go"], Failed),
        ("go", "exit 1; : ./...", vec!["tests/new.go"], Skipped),
        ("rust", "touch Cargo.lock; mkdir -p target; touch target/x.rs; exit 1", vec!["tool/Cargo.toml", "tool/src/lib.rs"], Failed),
        ("rust", left, vec!["old/Cargo.toml", "old/src/new.rs"], Skipped),
        ("rust", left, vec!["src/new/mod.rs"], Skipped),
        ("python", "cd {dir}; mkdir -p __pycache__; touch __pycache__/x.pyc; exit 1", vec!["new/a.py"], Failed),
        ("python", "exit 1", vec!["new/a.py"], Skipped),
        ("python", "exit 1; : {dir}", vec!["src/new.py"], Skipped),
    ] {
        let others = [("old/x.go", "package old\n"), ("only/x_test.go", "package only\n"), ("old/src/lib.rs", ""), ("src/deep/x.py", "")];
        let Some((scratch, mut env)) = go_env(&others) else {
            return;
        };
        env.config.fix.build_commands.insert(language.into(), command.into());
        let patch_file = scratch.path().join("fix.patch");
        std::fs::write(&patch_file, files.iter().map(|path| file(path)).collect::<String>()).unwrap();
        let (applies, paths) = apply(&env.head, &patch_file);
        let paths = paths.unwrap_or_else(|| panic!("{applies:?}"));
        let built = super::build(&env, &patch_file, &paths);
        assert_eq!(built.status, status, "{command} {files:?}: {}", built.detail);
    }
}

/// Every way that tests can end with the fix and without it.
#[test]
fn existing_tests_are_compared_with_a_run_without_the_fix() {
    use FixCheckStatus::{Failed, Passed, Skipped};
    let none = "echo 'no tests ran in 0.01s'; exit 5";
    let crash = "echo INTERNALERROR; echo 'no tests ran in 0.01s'; exit 3";
    let already = "already failing without the fix";
    for (path, fixed, unfixed, status, detail) in [
        ("new/a.py", "exit 0", "exit 1", Passed, ""),
        ("new/a.py", "exit 1", "exit 0", Failed, ""),
        ("new/a.py", "exit 1", "exit 1", Skipped, already),
        ("new/a.py", "exit 1", none, Skipped, already),
        ("new/a.py", none, "exit 0", Failed, "no tests ran in"),
        ("new/a.py", none, none, Skipped, already),
        ("new/a.py", crash, "exit 0", Failed, "INTERNALERROR"),
        ("new/a.py", "echo no tests ran", "exit 0", Skipped, "no tests ran"),
        ("new/a.py", "exit 1", "echo no tests ran", Failed, ""),
        ("new/a.py", "exit 1; : {dir}", "exit 1", Skipped, already),
        ("new/a.js", "exit 1; : {dir}", "exit 1", Skipped, already),
        ("new/a.js", "exit 1", "echo 1 passed", Failed, ""),
    ] {
        let Some((scratch, mut env)) = go_env(&[("a.py", ""), ("a.js", "")]) else {
            return;
        };
        let command = format!("if test -e {path}; then {fixed}; else {unfixed}; fi");
        for language in ["python", "javascript"] {
            env.config.fix.test_commands.insert(language.into(), command.clone());
        }
        let patch_file = scratch.path().join("fix.patch");
        std::fs::write(&patch_file, format!("--- /dev/null\n+++ b/{path}\n@@ -0,0 +1 @@\n+x\n")).unwrap();
        let (_, paths) = apply(&env.head, &patch_file);
        let tested = existing_tests(&env, &patch_file, &paths.unwrap());
        assert_eq!(tested.status, status, "{command}: {}", tested.detail);
        assert!(tested.detail.contains(detail), "{command}: {}", tested.detail);
    }
}

#[test]
fn a_new_file_in_a_package_that_already_fails_is_excused() {
    let Some((_scratch, env)) = go_env(&[("inner/old.go", "package inner\n\nvar Y = gone\n")]) else {
        return;
    };
    let patch = "--- /dev/null\n+++ b/inner/new.go\n@@ -0,0 +1,3 @@\n+package inner\n+\n+var X = 1\n";
    let verification = check_fix(&env, &finding(false), patch, 1, &mut gone).unwrap();
    assert_eq!(verification.label, FixLabel::Unchecked, "{verification:#?}");
}

#[test]
fn exit_codes_and_signals_decide_about_a_build() {
    for (command, status) in [
        ("echo 'sh: x: command not found'; exit 0", FixCheckStatus::Passed),
        ("echo 1 passed; exit 3", FixCheckStatus::Skipped),
        ("kill -9 $$", FixCheckStatus::Skipped),
    ] {
        let Some((scratch, mut env)) = go_env(&[]) else {
            return;
        };
        env.config.fix.build_commands.insert("go".into(), command.into());
        let patch_file = scratch.path().join("fix.patch");
        std::fs::write(&patch_file, patch_for(FIXED)).unwrap();
        let (_, paths) = apply(&env.head, &patch_file);
        let built = super::build(&env, &patch_file, &paths.unwrap());
        assert_eq!(built.status, status, "{command}: {}", built.detail);
    }
}

#[test]
fn a_fix_that_breaks_a_passing_test_is_rejected() {
    let Some((_scratch, env)) = go_env(&[]) else {
        return;
    };
    let verification = check_fix(&env, &finding(true), &patch_for(GAMED), 1, &mut gone).unwrap();
    assert_eq!(verification.label, FixLabel::Rejected, "{verification:#?}");
    assert_eq!(
        verification.failure().unwrap().kind,
        FixCheckKind::ExistingTests
    );
    assert!(
        verification
            .failure()
            .unwrap()
            .detail
            .contains("TestClampBelow")
    );
}

#[test]
fn tests_that_already_fail_without_the_fix_are_not_held_against_it() {
    let broken = "package demo\n\nimport \"testing\"\n\nfunc TestAlwaysFails(t *testing.T) {\n\tt.Fatal(\"broken before the fix\")\n}\n";
    let Some((_scratch, env)) = go_env(&[("broken_test.go", broken)]) else {
        return;
    };
    let verification = check_fix(&env, &finding(false), &patch_for(FIXED), 1, &mut gone).unwrap();
    assert_eq!(verification.label, FixLabel::Builds, "{verification:#?}");
    let tests = verification.checks.last().unwrap();
    assert_eq!(
        (tests.kind, tests.status),
        (FixCheckKind::ExistingTests, FixCheckStatus::Skipped)
    );
    assert!(
        tests.detail.contains("already failing without the fix"),
        "{}",
        tests.detail
    );
    assert_eq!(
        std::fs::read_to_string(env.head.join("clamp.go")).unwrap(),
        FIXED,
        "the fix stays applied"
    );
}

#[test]
fn a_patch_that_does_not_apply_stops_at_the_first_check() {
    let Some((_scratch, env)) = go_env(&[]) else {
        return;
    };
    let stale = patch_for(FIXED).replace("-\tif v >= hi {", "-\tif v >= limit {");
    let verification = check_fix(&env, &finding(true), &stale, 1, &mut gone).unwrap();
    assert_eq!(verification.label, FixLabel::Rejected);
    assert_eq!(
        statuses(&verification),
        vec![(FixCheckKind::Applies, FixCheckStatus::Failed)]
    );
}

#[test]
fn the_finding_still_firing_stops_the_ladder() {
    let Some((_scratch, env)) = go_env(&[]) else {
        return;
    };
    let mut still_there = |_: &Path, paths: &[String]| {
        assert_eq!(paths, ["clamp.go"]);
        check(
            FixCheckKind::FindingGone,
            FixCheckStatus::Failed,
            None,
            "rule still fires",
        )
    };
    let verification =
        check_fix(&env, &finding(true), &patch_for(FIXED), 1, &mut still_there).unwrap();
    assert_eq!(verification.label, FixLabel::Rejected);
    assert_eq!(verification.checks.len(), 2);
}

#[test]
fn output_tail_keeps_the_end() {
    let long = format!("{}error: here", "x".repeat(5000));
    let tail = output_tail(&long);
    assert!(tail.starts_with("...") && tail.ends_with("error: here"));
    assert!(tail.len() <= DETAIL_BYTES + 3);
}

/// Without a test that showed the bug, passing tests only say that nothing
/// else broke. A tool's fix needs no more than that.
#[test]
fn a_models_patch_is_not_verified_by_existing_tests_alone() {
    let Some((_scratch, env)) = go_env(&[]) else {
        return;
    };
    let mut finding = finding(false);
    let by_model = check_fix(&env, &finding, &patch_for(FIXED), 1, &mut gone).unwrap();
    assert_eq!(by_model.label, FixLabel::Builds, "{by_model:#?}");
    assert!(by_model.passed(FixCheckKind::ExistingTests) && by_model.by_model);
    git(&env.head, &["checkout", "-q", "."]);
    finding.source.kind = FindingSourceKind::Analyzer;
    let verification = check_fix(&env, &finding, &patch_for(FIXED), 1, &mut gone).unwrap();
    assert_eq!(verification.label, FixLabel::Verified, "{verification:#?}");
    assert!(!verification.by_model);
    // A model wrote a fix for what the tool found.
    git(&env.head, &["checkout", "-q", "."]);
    by_model.attach(&mut finding);
    let again = check_fix(&env, &finding, &patch_for(FIXED), 1, &mut gone).unwrap();
    assert_eq!(again, by_model);
}

/// Such a patch could make any test pass, whatever the code does. That it
/// builds is still true.
#[test]
fn a_models_patch_that_reaches_the_tests_proves_nothing() {
    let Some((_scratch, env)) = go_env(&[]) else {
        return;
    };
    let patch = patch_for(FIXED) + "--- /dev/null\n+++ b/more_test.go\n@@ -0,0 +1 @@\n+package demo\n";
    let verification = check_fix(&env, &finding(true), &patch, 1, &mut gone).unwrap();
    assert_eq!(verification.label, FixLabel::Builds, "{verification:#?}");
    assert!(verification.passed(FixCheckKind::ReproTest));
    assert!(verification.checks[0].detail.contains("it changes more_test.go, not only clamp.go"), "{verification:#?}");
    assert!(verification.summary().contains("could decide their result"));
    assert_eq!(check_fix(&env, &finding(true), "@@ nonsense", 1, &mut gone).unwrap().label, FixLabel::Rejected);
}

#[test]
fn tests_only_prove_edits_of_the_findings_file() {
    let dir = tempfile::tempdir().unwrap();
    git(dir.path(), &["init", "-q"]);
    let rename = |from: &str, to: &str| {
        format!("diff --git a/{from} b/{to}\nsimilarity index 100%\nrename from {from}\nrename to {to}\n")
    };
    let edit = |path: &str| format!("--- a/{path}\n+++ b/{path}\n@@ -1 +1 @@\n-a\n+b\n");
    let create = |path: &str| format!("--- /dev/null\n+++ b/{path}\n@@ -0,0 +1 @@\n+b\n");
    let remove = |path: &str| format!("diff --git a/{path} b/{path}\ndeleted file mode 100644\n--- a/{path}\n+++ /dev/null\n@@ -1 +0,0 @@\n-a\n");
    let link = |path: &str| format!("diff --git a/{path} b/{path}\nnew file mode 120000\n--- /dev/null\n+++ b/{path}\n@@ -0,0 +1 @@\n+/elsewhere\n\\ No newline at end of file\n");
    let mode = |path: &str| format!("diff --git a/{path} b/{path}\nold mode 100644\nnew mode 100755\n");
    std::fs::create_dir_all(dir.path().join("src/app/[id]")).unwrap();
    // Once below a directory, and once beside the project's settings.
    for path in ["src/clamp.py", "clamp.py", "src/app/[id]/a b.js"] {
        std::fs::write(dir.path().join(path), "a\n").unwrap();
        git(dir.path(), &["add", "."]);
        let named = |name: &str| Path::new(path).with_file_name(name).to_str().unwrap().to_string();
        // Git ends a name with a space in it with a tab.
        let own = edit(path).replace("b.js\n", "b.js\t\n");
        let cases = [
            (own.clone(), true),
            ("@@ nonsense".into(), true), // Can't be read, so it can't apply either.
            (own.clone() + &edit(&named("testutil.py")), false),
            (own.clone() + &edit(&named("pyproject.toml")), false),
            (own.clone() + &create(&named("pytest.py")), false),
            (edit(&named("limit.py")), false),
            (own.clone() + &mode(path), false),
            (own.clone() + &own, false),
            (remove(path), false),
            (create(path), false),
            (remove(path) + &link(path), false),
            (rename(path, &named("other.py")), false),
            (rename(&named("test_clamp.py"), path), false),
            (rename("../clamp.py", path), false),
            (rename(path, "../clamp.py"), true), // As for nonsense.
        ];
        for (patch, proves) in cases {
            let outside = outside_scope(dir.path(), path, &patch).unwrap();
            assert_eq!(outside.is_none(), proves, "{outside:?}: {patch}");
        }
    }
    // The finding's own file proves nothing if it isn't code.
    for path in ["pyproject.toml", "conftest.py", "clamp_test.go"] {
        std::fs::write(dir.path().join(path), "a\n").unwrap();
        assert!(outside_scope(dir.path(), path, &edit(path)).unwrap().is_some(), "{path}");
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("clamp.py", dir.path().join("link.py")).unwrap();
        git(dir.path(), &["add", "."]);
        assert!(outside_scope(dir.path(), "link.py", &edit("link.py")).unwrap().is_some());
    }
}

#[test]
fn a_test_file_is_known_by_the_names_of_its_language() {
    for path in ["a/test_clamp.py", "test_clamp.py", "conftest.py", "a/clamp_test.go", "test_clamp_test.go", "tests.rs", "tests/test_x.rs", "src/__tests__/test_x.js", "spec/models/user_spec.rb", "e2e/login.cy.ts", "vitest.setup.ts", "src/setupTests.js", "a/testdata/b.go"] {
        assert!(is_test_file(path), "{path}");
    }
    for path in ["test_clamp.go", "src/test_state.rs", "src/test_x.ts", "contest.py", "a/clamp.go", "src/setup.ts", "src/app.setup.ts"] {
        assert!(!is_test_file(path), "{path}");
    }
}

/// Compilers accept more than the parser knows.
#[test]
fn a_file_that_the_parser_rejects_can_be_fixed() {
    let odd = "package demo\n\nfunc Odd() *map[string]int { return new(map[string]int{\"a\": 1}) }\n\nfunc Value() int { return 1 }\n";
    let Some((_scratch, mut env)) = go_env(&[("odd.go", odd)]) else {
        return;
    };
    assert_eq!(crate::patch_check::parses_cleanly(Path::new("odd.go"), odd), Some(false), "take another example");
    // As if the project could be built with an old Go.
    env.config.fix.build_commands = [("go".to_string(), "! grep -n BROKEN odd.go".to_string())].into();
    env.config.fix.test_commands = [("go".to_string(), "echo ok".to_string())].into();
    let patch = |new: &str| crate::text_edits::unified_diff("odd.go", odd, &odd.replace("return 1 ", new)).unwrap();
    let label = |patch: &str| {
        git(&env.head, &["checkout", "-q", "."]);
        check_fix(&env, &finding(false), patch, 1, &mut gone).unwrap()
    };
    let fixed = label(&patch("return 2 "));
    assert_eq!(fixed.label, FixLabel::Builds);
    assert!(fixed.checks[0].detail.contains("rejects odd.go, as it did before"), "{fixed:#?}");
    for (broken, by) in [("return BROKEN ", FixCheckKind::Builds), ("return ((( ", FixCheckKind::Applies)] {
        let broken = label(&patch(broken));
        assert_eq!(broken.failure().unwrap().kind, by, "{broken:#?}");
    }
    // A tool's patch is verified by other tests, but they may not load a file
    // that nothing could read.
    for (build, expected) in [("true", FixLabel::Verified), ("false", FixLabel::Unchecked)] {
        env.config.fix.build_commands.insert("go".into(), build.into());
        git(&env.head, &["checkout", "-q", "."]);
        let mut by_tool = finding(false);
        by_tool.source.kind = FindingSourceKind::Analyzer;
        let checked = check_fix(&env, &by_tool, &patch("return 2 "), 1, &mut gone).unwrap();
        assert_eq!(checked.label, expected, "{checked:#?}");
    }
}

/// A test that failed before the fix and uses too much with it is no pass. One
/// that the system killed says nothing.
#[test]
fn a_reproduced_test_must_not_use_too_much_with_the_fix() {
    let greedy = "for i in $(seq 30); do sleep 30 & done; wait";
    for (command, status, detail) in [
        (greedy, FixCheckStatus::Failed, "more than 20 processes"),
        ("exit 137", FixCheckStatus::Skipped, "killed by signal 9"),
        (&format!("[ -e warm ] && exit 0; touch warm; {greedy}"), FixCheckStatus::Passed, "passed 1 time(s)"),
    ] {
        let Some((_scratch, mut env)) = go_env(&[]) else { return };
        env.config.limits.processes = Some(20);
        env.config.commands.insert("go".into(), command.into());
        let check = repro_test(&env, &env.head, &finding(true));
        assert_eq!(check.status, status, "{}", check.detail);
        assert!(check.detail.contains(detail), "{}", check.detail);
    }
}
