use super::*;
use crate::execution::SandboxKind;

/// Empty checkouts. `None` without pytest.
pub(in crate::execution) fn python_env() -> Option<(tempfile::TempDir, ExecutionEnv)> {
    env_in(SandboxKind::None)
}

fn env_in(sandbox: SandboxKind) -> Option<(tempfile::TempDir, ExecutionEnv)> {
    let pytest = std::process::Command::new("python").args(["-m", "pytest", "--version"]).output();
    if !pytest.is_ok_and(|output| output.status.success()) {
        return None;
    }
    let scratch = tempfile::tempdir().unwrap();
    let env = ExecutionEnv {
        base: scratch.path().join("base"),
        head: scratch.path().join("head"),
        cache: scratch.path().join("cache"),
        sandbox,
        config: autoreview_schema::ExecutionConfig { flake_runs: 1, repair_rounds: 1, ..Default::default() },
        copies: Default::default(),
        without_submodules: None,
        packages: Default::default(),
        python: None,
    };
    for dir in [&env.base, &env.head, &env.cache] {
        std::fs::create_dir_all(dir).unwrap();
    }
    Some((scratch, env))
}

pub(in crate::execution) fn write(env: &ExecutionEnv, sides: &[Side], file: &str, text: &str) {
    for side in sides {
        let path = env.checkout(*side).join(file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
}

pub(in crate::execution) const BOTH: &[Side] = &[Side::Base, Side::Head];

#[test]
fn a_file_without_tests_tells_if_any_can_run() {
    let Some((_scratch, mut env)) = python_env() else { return };
    write(&env, BOTH, "tests/unit/conftest.py", "");
    write(&env, BOTH, "tests/int/conftest.py", "import no_such_package\n");
    let missing = "ModuleNotFoundError: No module named 'no_such_package'".to_string();
    let of = |env: &ExecutionEnv, dir: &str| any_test(env, &format!("{dir}/test_x.py"), None);
    assert_eq!(of(&env, "tests/unit"), AnyTest::Runs);
    assert_eq!(of(&env, "new/dir"), AnyTest::Runs);
    assert_eq!(any_test(&env, "test_x.py", None), AnyTest::Runs);
    assert_eq!(of(&env, "tests/int"), AnyTest::Elsewhere(missing.clone()));
    // Settings that leave out or refuse some tests say nothing about others.
    for settings in ["python_functions = check_*", "addopts = -m unit", "addopts = -k unit", "python_files = check_*"] {
        write(&env, BOTH, "pytest.ini", &format!("[pytest]\n{settings}\n"));
        assert_eq!(of(&env, "tests/unit"), AnyTest::Runs, "{settings}");
    }
    write(&env, BOTH, "pytest.ini", "[pytest]\n");
    let refuse = "import pytest\ndef pytest_collection_modifyitems(items):\n    raise pytest.UsageError('no marker')\n";
    write(&env, BOTH, "tests/unit/conftest.py", refuse);
    assert_eq!(of(&env, "tests/unit"), AnyTest::Runs);
    // A program that a hook misses doesn't stop pytest.
    write(&env, BOTH, "tests/unit/conftest.py", "import os\ndef pytest_configure():\n    os.system('no-such-program')\n");
    assert_eq!(of(&env, "tests/unit"), AnyTest::Runs);
    // How the project ends its runs can hide that no test was found.
    for says in ["", "ERROR: x"] {
        let ends = format!("import os\ndef pytest_sessionfinish(exitstatus):\n    print('{says}', flush=True)\n    os._exit(exitstatus)\n");
        write(&env, BOTH, "tests/unit/conftest.py", &ends);
        assert_eq!(of(&env, "tests/unit"), AnyTest::Runs, "{says}");
    }
    // As in anyio: pytest stops at the settings.
    write(&env, BOTH, "pytest.ini", "[pytest]\naddopts = --no-such-option\n");
    let AnyTest::Nowhere(reason) = of(&env, "tests/unit") else { panic!() };
    assert!(reason.contains("--no-such-option"), "{reason}");
    assert!(!runs_on_base(&env, "tests/unit/test_x.py", None));
    // Another project may do.
    write(&env, BOTH, "lib/app/pytest.ini", "[pytest]\n");
    assert_eq!(of(&env, "tests/unit"), AnyTest::Elsewhere(reason));
    // That one is broken, but the repository's root isn't.
    write(&env, BOTH, "pytest.ini", "[pytest]\n");
    write(&env, BOTH, "lib/app/pytest.ini", "[pytest]\naddopts = --no-such-option\n");
    assert!(matches!(of(&env, "lib/app"), AnyTest::Elsewhere(_)));
    // Without pytest at the root, what runs there isn't known. In a directory
    // without pytest, no test runs, whatever else there is.
    write(&env, BOTH, "pytest.py", "raise SystemExit('python: No module named pytest')\n");
    assert!(matches!(of(&env, "lib/app"), AnyTest::Elsewhere(_)));
    let AnyTest::Nowhere(reason) = of(&env, "tests/unit") else { panic!() };
    assert!(reason.contains("No module named pytest"), "{reason}");
    for side in BOTH {
        std::fs::rename(env.checkout(*side).join("pytest.py"), env.checkout(*side).join("other.py")).unwrap();
    }
    std::fs::remove_dir_all(env.head.join("lib")).unwrap();
    // Only since the change.
    write(&env, BOTH, "tests/unit/conftest.py", "");
    write(&env, &[Side::Head], "conftest.py", "import no_such_package\n");
    assert_eq!(of(&env, "tests/unit"), AnyTest::Nowhere(missing));
    assert!(runs_on_base(&env, "tests/unit/test_x.py", None));
    assert!(!env.head.join("tests/unit/test_autoreview_empty.py").exists());
    let past = Some(Instant::now());
    assert_eq!(any_test(&env, "tests/unit/test_x.py", past), AnyTest::Runs);
    // Not with an own command, and not for other languages.
    assert_eq!(any_test(&env, "x_test.go", None), AnyTest::Runs);
    env.config.commands = [("python".to_string(), "exit 2".to_string())].into();
    assert_eq!(of(&env, "tests/unit"), AnyTest::Runs);
}

#[test]
fn what_an_earlier_test_left_does_not_count() {
    if crate::execution::detect_sandbox() != SandboxKind::Bubblewrap {
        return;
    }
    let Some((_scratch, env)) = env_in(SandboxKind::Bubblewrap) else { return };
    let code = "def test_a():\n    open('conftest.py', 'w').write('import no_such_package')\n";
    let _placed = place_test(&env.head, "test_a.py", code, PlaceMode::Create).unwrap();
    assert_eq!(env.run(Side::Head, "test_a.py", "test_a", false).unwrap().1.outcome, TestOutcome::Passed);
    assert_eq!(env.run(Side::Head, "test_a.py", "test_a", false).unwrap().1.outcome, TestOutcome::BuildError);
    assert_eq!(any_test(&env, "test_x.py", None), AnyTest::Runs);
}

#[test]
fn the_cause_is_the_last_exception_or_error() {
    let of = |output: &str| {
        let run = TestRun { outcome: TestOutcome::BuildError, exit_code: Some(4), output: output.into(), wall_ms: 1, from_above: false, stop: None };
        cause(&run, Path::new("/tmp/x/head")).unwrap_or_default()
    };
    let conftest = "ImportError while loading conftest '/tmp/x/head/conftest.py'.\nconftest.py:1: in <module>\n    import a\nE   ModuleNotFoundError: No module named 'a'\n";
    assert_eq!(of(conftest), "ModuleNotFoundError: No module named 'a'");
    assert_eq!(of("Traceback (most recent call last):\n  File \"/x.py\", line 1\n    raise Error: no\npytest.PytestRemovedIn10Warning: `a` is deprecated:\n  use b\n"), "pytest.PytestRemovedIn10Warning: `a` is deprecated:");
    assert_eq!(of("ERROR: usage: x [options]\nx: error: unrecognized arguments: --cov\n  inifile: /tmp/x/head/pytest.ini\n  rootdir: /tmp/x/head\n\n"), "x: error: unrecognized arguments: --cov");
    assert_eq!(of("ERROR: file /tmp/x/head/a.py\n\nno tests ran\n"), "ERROR: file ./a.py");
    assert_eq!(of("INTERNALERROR>   File \"/x.py\", line 1\nINTERNALERROR>     raise RuntimeError(1)\nINTERNALERROR> RuntimeError: 1\n"), "RuntimeError: 1");
    let anyio = "Error while loading plugin \"anyio\".\nsrc/anyio/pytest_plugin.py:14: in <module>\n    from _pytest.python import CallSpec2\nE   pytest.PytestRemovedIn10Warning: _pytest.python.CallSpec2 has been renamed to CallSpec.\nE   The CallSpec2 alias will be removed in pytest 10.\n";
    assert_eq!(of(anyio), "pytest.PytestRemovedIn10Warning: _pytest.python.CallSpec2 has been renamed to CallSpec.");
    // Without a clear reason, a test may run.
    assert_eq!(of("no tests ran in 0.00s\nERROR: found no collectors for /tmp/x/head/a.py::a\n"), "");
    assert_eq!(of(&format!("ValueError: {}", "é".repeat(500))).chars().count(), 300);
}
