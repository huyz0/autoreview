use std::path::Path;

use autoreview_schema::ExecutionConfig;

use super::*;
use crate::execution::repro::{run_on_base, ReproTest};
use crate::execution::SandboxKind;
use crate::execution::workspace::PlaceMode;

fn env(scratch: &Path, commands: &[(&str, &str)]) -> ExecutionEnv {
    let env = ExecutionEnv {
        base: scratch.join("base"),
        head: scratch.join("head"),
        cache: scratch.join("cache"),
        sandbox: SandboxKind::None,
        config: ExecutionConfig {
            run_timeout_sec: 1,
            setup_timeout_sec: 1,
            commands: commands.iter().map(|(language, command)| (language.to_string(), command.to_string())).collect(),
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
    env
}

#[test]
fn the_path_is_one_of_a_test() {
    for (file, expected) in [
        ("a/lib.rs", "a/autoreview_setup_check.rs"),
        ("main.go", "autoreview_setup_check_test.go"),
        ("a/b/x.py", "a/b/test_autoreview_setup_check.py"),
        ("x.tsx", "autoreview_setup_check.test.tsx"),
        ("a/x.mjs", "a/autoreview_setup_check.test.mjs"),
        ("a/X.java", "a/AutoreviewSetupCheckTest.java"),
        ("X.kt", "AutoreviewSetupCheckTest.kt"),
    ] {
        assert_eq!(beside(file, language_for_path(file).unwrap()), expected);
    }
}

#[test]
fn a_project_where_no_test_can_run_has_a_problem() {
    let scratch = tempfile::tempdir().unwrap();
    for (file, command, expected) in [
        ("x.go", "no-such-program {name}", Some("program is not installed: sh: ")),
        ("x.py", "no-such-program {file}", Some("program is not installed: sh: ")),
        ("x.go", "sleep 9 # {name}", Some("first build took more than 1 s; raise execution.setupTimeoutSec")),
        // Says nothing about the test that a model would write.
        ("x.py", "./{file}", None),
        ("x.py", "sh ./{file}", None),
        ("x.go", "echo 'No such file or directory (os error 2)'; exit 1 # {file}", None),
        ("x.py", "sleep 9 # {name}", None),
        ("x.go", "echo '[build failed]'; exit 1 # {name}", None),
        ("x.rs", "echo 'error: could not compile'; exit 1 # {name}", None),
        ("x.py", "echo no tests ran # {stem}", None),
        // Would run all tests.
        ("x.py", "no-such-program", None),
        ("README.md", "no-such-program", None),
    ] {
        let env = env(scratch.path(), &[("go", command), ("python", command), ("rust", command)]);
        let problem = Setups::default().problem(&env, file);
        let is_right = expected.map_or(problem.is_none(), |text| problem.as_ref().is_some_and(|problem| problem.contains(text)));
        assert!(is_right, "{file} {command}: {problem:?}");
    }
    let problem = Setups::default().problem(&env(scratch.path(), &[]), "x.java");
    assert_eq!(problem.unwrap(), "no test command for java; set execution.commands.java");
}

#[test]
fn each_project_is_checked_once() {
    let scratch = tempfile::tempdir().unwrap();
    let log = scratch.path().join("log");
    let env = env(scratch.path(), &[("go", &format!("pwd >> {}; no-such-program {{name}}", log.display()))]);
    std::fs::create_dir(env.head.join("sub")).unwrap();
    std::fs::write(env.head.join("sub/go.mod"), "").unwrap();
    let mut setups = Setups::default();
    for file in ["a.go", "b/c.go", "sub/d.go", "a.go", "sub/e/f.go"] {
        assert!(setups.problem(&env, file).is_some());
    }
    assert_eq!(std::fs::read_to_string(log).unwrap().lines().count(), 2);
}

/// The first run on the base takes longer than a test may, as in a cold
/// build. Then the build gets its own time, and the test runs.
#[test]
fn a_slow_build_of_the_base_does_not_use_up_the_time_of_the_test() {
    let scratch = tempfile::tempdir().unwrap();
    let command = "case {name} in autoreview_setup_check) sleep 2; touch built;; *) [ -e built ] || sleep 9; echo ok;; esac";
    let mut env = env(scratch.path(), &[("go", command), ("python", command)]);
    env.config.setup_timeout_sec = 9;
    let mut test = ReproTest {
        file: "x_test.go".into(),
        name: "TestX".into(),
        mode: PlaceMode::Create,
        code: String::new(),
        command: String::new(),
        race: false,
    };
    assert_eq!(run_on_base(&env, &test).unwrap().unwrap().outcome, TestOutcome::Passed);
    std::fs::remove_file(env.base.join("built")).unwrap();
    test.file = "test_x.py".into();
    assert_eq!(run_on_base(&env, &test).unwrap().unwrap().outcome, TestOutcome::TimedOut);
}

/// The build is there for the tests that follow.
#[test]
fn a_rust_project_is_built_with_more_time_than_a_test() {
    let scratch = tempfile::tempdir().unwrap();
    let mut env = env(scratch.path(), &[]);
    env.config.setup_timeout_sec = 100;
    env.sandbox = crate::execution::detect_sandbox();
    std::fs::create_dir(env.head.join("src")).unwrap();
    std::fs::write(env.head.join("Cargo.toml"), "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n").unwrap();
    std::fs::write(env.head.join("build.rs"), "fn main() { std::thread::sleep(std::time::Duration::from_secs(2)) }").unwrap();
    std::fs::write(env.head.join("src/lib.rs"), "#[test]\nfn other() { panic!() }\n").unwrap();
    let problem = Setups::default().problem(&env, "src/lib.rs");
    if problem.as_ref().is_some_and(|problem| problem.contains("not installed")) {
        return;
    }
    assert_eq!(problem, None);
    assert!(env.cache.join("cargo-target-head/debug").is_dir());
    std::fs::write(env.head.join("src/lib.rs"), "fn broken( {}\n").unwrap();
    let problem = Setups::default().problem(&env, "src/lib.rs").unwrap();
    assert!(problem.starts_with("the project doesn't build: error"), "{problem}");
}
