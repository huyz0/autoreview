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

fn tool(name: &str) -> bool {
    std::process::Command::new(name).arg("version").output().is_ok()
}

fn rust_package(dir: &Path) {
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::write(dir.join("Cargo.toml"), "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n").unwrap();
    std::fs::write(dir.join("src/lib.rs"), "pub const A: u32 = 1;\n").unwrap();
}

#[test]
fn a_language_without_a_command_has_a_problem() {
    let scratch = tempfile::tempdir().unwrap();
    let none = env(scratch.path(), &[]);
    let problem = |env: &ExecutionEnv, file| Setups::new(env).problem(env, file);
    assert_eq!(problem(&none, "x.java").unwrap(), "no test command for java; set execution.commands.java");
    assert_eq!(problem(&none, "x.kt").unwrap(), "no test command for kotlin; set execution.commands.kotlin");
    assert_eq!(problem(&none, "README.md"), None);
    // The tests of Java code can be in Kotlin.
    assert_eq!(problem(&env(scratch.path(), &[("kotlin", "x")]), "x.java"), None);
}

#[test]
fn an_own_command_is_not_run() {
    let scratch = tempfile::tempdir().unwrap();
    let log = scratch.path().join("log");
    let command = format!("echo x >> {}; no-such-program {{file}} {{name}}", log.display());
    for (language, file) in [("rust", "x.rs"), ("go", "x.go"), ("java", "x.java"), ("java", "x.kt")] {
        let env = env(scratch.path(), &[(language, &command)]);
        assert_eq!(Setups::new(&env).problem(&env, file), None, "{language} {file}");
    }
    assert!(!log.exists());
}

/// Whether they have a test runner depends on the directory of the test.
#[test]
fn python_and_javascript_are_not_checked() {
    let scratch = tempfile::tempdir().unwrap();
    let env = env(scratch.path(), &[]);
    let mut setups = Setups::new(&env);
    for file in ["x.py", "x.js", "x.tsx"] {
        assert_eq!(setups.problem(&env, file), None);
    }
    assert!(setups.known.is_empty());
}

/// Those who raised it for a slow build keep what they have.
#[test]
fn a_build_gets_no_less_time_than_a_test() {
    let scratch = tempfile::tempdir().unwrap();
    let mut env = env(scratch.path(), &[]);
    env.config.run_timeout_sec = 3000;
    assert_eq!(limit(&env), Duration::from_secs(3000));
    env.config.setup_timeout_sec = 5000;
    assert_eq!(limit(&env), Duration::from_secs(5000));
}

/// Neither its tests nor its `TestMain` run, which can wait for something.
#[test]
fn a_go_package_is_built_and_not_run() {
    if !tool("go") {
        return;
    }
    let scratch = tempfile::tempdir().unwrap();
    let mut env = env(scratch.path(), &[]);
    env.config.setup_timeout_sec = 100;
    let ran = scratch.path().join("ran");
    std::fs::write(env.head.join("go.mod"), "module demo\n\ngo 1.21\n").unwrap();
    std::fs::write(env.head.join("x.go"), "package demo\n").unwrap();
    let main = format!("package demo\n\nimport (\n\t\"os\"\n\t\"testing\"\n)\n\nfunc TestMain(m *testing.M) {{ os.WriteFile({:?}, nil, 0o600) }}\n", ran.display().to_string());
    std::fs::write(env.head.join("x_test.go"), main).unwrap();
    let mut setups = Setups::new(&env);
    assert_eq!(setups.problem(&env, "x.go"), None);
    assert!(setups.left < Duration::from_secs(100) && !setups.left.is_zero());
    assert!(!ran.exists());
    // Only this package's tests fail to build, and a new test may not need them.
    std::fs::write(env.head.join("x_test.go"), "broken(").unwrap();
    assert_eq!(Setups::new(&env).problem(&env, "x.go"), None);
}

/// A directory can hold a project of each.
#[test]
fn a_rust_problem_says_nothing_about_go() {
    if !tool("cargo") || !tool("go") {
        return;
    }
    let scratch = tempfile::tempdir().unwrap();
    let mut env = env(scratch.path(), &[]);
    env.config.setup_timeout_sec = 100;
    rust_package(&env.head);
    std::fs::write(env.head.join("src/lib.rs"), "broken(").unwrap();
    std::fs::write(env.head.join("go.mod"), "module demo\n\ngo 1.21\n").unwrap();
    std::fs::write(env.head.join("x.go"), "package demo\n").unwrap();
    let mut setups = Setups::new(&env);
    assert!(setups.problem(&env, "src/lib.rs").is_some());
    assert_eq!(setups.problem(&env, "x.go"), None);
}

#[test]
fn projects_share_the_time_for_builds() {
    let scratch = tempfile::tempdir().unwrap();
    let env = env(scratch.path(), &[]);
    for name in ["a", "b"] {
        rust_package(&env.head.join(name));
        std::fs::write(env.head.join(name).join("build.rs"), "fn main() { std::thread::sleep(std::time::Duration::from_secs(9)) }").unwrap();
    }
    if !tool("cargo") {
        return;
    }
    let mut setups = Setups::new(&env);
    // The tests can go on from what is built.
    assert_eq!(setups.problem(&env, "a/src/lib.rs"), None);
    assert!(setups.left.is_zero());
    // Nothing is known about it, as it had no time.
    assert_eq!(setups.problem(&env, "b/src/lib.rs"), None);
}

/// On the base, a test in a cold project times out. Then the build gets its
/// own time, and the test runs.
#[test]
fn a_slow_build_of_the_base_does_not_use_up_the_time_of_the_test() {
    if !tool("cargo") {
        return;
    }
    let scratch = tempfile::tempdir().unwrap();
    let mut env = env(scratch.path(), &[]);
    env.config.run_timeout_sec = 8;
    env.config.setup_timeout_sec = 100;
    rust_package(&env.base);
    std::fs::write(env.base.join("build.rs"), "fn main() { println!(\"cargo:rerun-if-changed=build.rs\"); std::thread::sleep(std::time::Duration::from_secs(9)) }").unwrap();
    let test = ReproTest {
        file: "tests/x.rs".into(),
        name: "one".into(),
        mode: PlaceMode::Create,
        code: "#[test]\nfn one() { assert_eq!(demo::A, 1) }\n".into(),
        command: String::new(),
        race: false,
    };
    assert_eq!(run_on_base(&env, &test).unwrap().unwrap().outcome, TestOutcome::Passed);
}

/// The package that has it as a module may be fine, whatever is above it.
#[test]
fn a_rust_file_outside_a_package_is_not_checked() {
    let scratch = tempfile::tempdir().unwrap();
    let env = env(scratch.path(), &[]);
    let mut setups = Setups::new(&env);
    assert_eq!(setups.problem(&env, "src/lib.rs"), None);
    std::fs::write(env.head.join("Cargo.toml"), "[workspace]\nmembers = [\"none\"]\n").unwrap();
    assert_eq!(setups.problem(&env, "shared/x.rs"), None);
    assert!(setups.known.is_empty());
}

#[test]
fn a_program_that_is_not_installed_is_a_problem() {
    let scratch = tempfile::tempdir().unwrap();
    let env = env(scratch.path(), &[]);
    let mut command = project_command(&env.head, "x.go", ProjectCommand::Setup { race: false }, &BTreeMap::new()).unwrap().unwrap();
    command.shell = command.shell.replace("go ", "no-such-go ");
    let problem = Setups::new(&env).check(&env, &command, true).unwrap();
    assert!(problem.starts_with("the test command's program is not installed: ") && problem.contains("no-such-go"), "{problem}");
}

#[test]
fn a_build_that_fails_only_once_is_no_problem() {
    if !tool("cargo") {
        return;
    }
    let scratch = tempfile::tempdir().unwrap();
    let mut env = env(scratch.path(), &[]);
    env.config.setup_timeout_sec = 100;
    rust_package(&env.head);
    let mark = scratch.path().join("mark");
    let build = format!("fn main() {{ let mark = {:?}; if !std::path::Path::new(mark).exists() {{ std::fs::write(mark, \"\").unwrap(); panic!() }} }}", mark.display().to_string());
    std::fs::write(env.head.join("build.rs"), build).unwrap();
    assert_eq!(Setups::new(&env).problem(&env, "src/lib.rs"), None);
    assert!(mark.exists());
}

#[test]
fn a_build_that_is_killed_twice_says_nothing() {
    let scratch = tempfile::tempdir().unwrap();
    let env = env(scratch.path(), &[]);
    let command = TestCommand { language: TestLanguage::Rust, shell: "exit 137".into(), cwd: env.head.clone(), dirs: Vec::new(), from_above: None, tells_skips: None };
    let mut setups = Setups::new(&env);
    assert!(setups.check(&env, &command, true).unwrap().contains("signal 9"), "it is tried again");
    assert_eq!(setups.check(&env, &command, false), None);
}

/// The build is there for the tests that follow, and no test runs: one that
/// is a program of its own can fail in any way.
#[test]
fn a_rust_project_has_to_build() {
    if !tool("cargo") {
        return;
    }
    let scratch = tempfile::tempdir().unwrap();
    let mut env = env(scratch.path(), &[]);
    env.config.setup_timeout_sec = 100;
    env.sandbox = crate::execution::detect_sandbox();
    let manifest = |more: &str| {
        rust_package(&env.head);
        let manifest = std::fs::read_to_string(env.head.join("Cargo.toml")).unwrap();
        std::fs::write(env.head.join("Cargo.toml"), manifest + more).unwrap();
    };
    manifest("[[test]]\nname = \"own\"\nharness = false\n");
    std::fs::create_dir(env.head.join("tests")).unwrap();
    std::fs::write(env.head.join("tests/own.rs"), "fn main() { eprintln!(\"No such file or directory (os error 2)\"); std::process::exit(1) }").unwrap();
    assert_eq!(Setups::new(&env).problem(&env, "src/lib.rs"), None);
    assert!(env.cache.join("cargo-target-head/debug").is_dir());
    std::fs::write(env.head.join("tests/own.rs"), "fn broken( {}\n").unwrap();
    let problem = Setups::new(&env).problem(&env, "src/lib.rs").unwrap();
    assert!(problem.starts_with("the project doesn't build: error"), "{problem}");
    manifest("[dependencies]\nsibling = { path = \"../sibling\" }\n");
    let problem = Setups::new(&env).problem(&env, "src/lib.rs").unwrap();
    // Cargo's words differ by version. Some name the directory.
    assert!(problem.starts_with("the project doesn't build: error: "), "{problem}");
    assert!(!problem.contains(&env.head.display().to_string()), "{problem}");
}
