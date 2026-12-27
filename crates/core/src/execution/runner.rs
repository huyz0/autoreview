//! Runs one test command with a time limit and sorts the result into
//! passed, failed, did-not-build or did-not-run. Only a real assertion
//! failure is evidence; a build error or an empty test filter says nothing
//! about the code under review.

use std::io::Read;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use super::command::TestLanguage;

/// Kept from a run's combined output: the head and the tail, where build
/// errors and assertion messages land.
const OUTPUT_HEAD: usize = 16 * 1024;
const OUTPUT_TAIL: usize = 48 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TestOutcome {
    Passed,
    /// The test ran and an assertion (or panic) failed.
    Failed,
    /// The test or the code under it did not compile, import or load.
    BuildError,
    /// The command succeeded, but no test has the name, or it was skipped.
    NotRun,
    /// The test command's program is not installed (for example `npx` or
    /// `go`), so no test could run on either side.
    MissingTool,
    TimedOut,
}

#[derive(Debug, Clone)]
pub struct TestRun {
    pub outcome: TestOutcome,
    pub exit_code: Option<i32>,
    pub output: String,
    pub wall_ms: u64,
    /// The run is that of `TestCommand::from_above`.
    pub from_above: bool,
}

fn drain<R: Read + Send + 'static>(source: Option<R>) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut buffer = Vec::new();
        if let Some(mut source) = source {
            let _ = source.read_to_end(&mut buffer);
        }
        buffer
    })
}

#[cfg(unix)]
fn start(command: &mut Command) -> std::io::Result<Child> {
    use std::os::unix::process::CommandExt;
    // Its own process group, so a timeout can stop the build tools the
    // shell started, not just the shell.
    command.process_group(0).spawn()
}

#[cfg(not(unix))]
fn start(command: &mut Command) -> std::io::Result<Child> {
    command.spawn()
}

fn stop(child: &mut Child) {
    #[cfg(unix)]
    {
        let _ = Command::new("kill")
            .args(["-s", "KILL", "--", &format!("-{}", child.id())])
            .stderr(Stdio::null())
            .status();
    }
    let _ = child.kill();
    let _ = child.wait();
}

const OMITTED: &str = "bytes omitted ...]";

fn trim_output(text: String) -> String {
    if text.len() <= OUTPUT_HEAD + OUTPUT_TAIL {
        return text;
    }
    let mut head_end = OUTPUT_HEAD;
    while !text.is_char_boundary(head_end) {
        head_end -= 1;
    }
    let mut tail_start = text.len() - OUTPUT_TAIL;
    while !text.is_char_boundary(tail_start) {
        tail_start += 1;
    }
    format!(
        "{}\n[... {} {OMITTED}\n{}",
        &text[..head_end],
        tail_start - head_end,
        &text[tail_start..]
    )
}

/// Runs `command` (already sandboxed) until it exits or `timeout` passes.
/// `redact` gets the whole output, before the middle of a long one is cut.
pub fn run_test(
    mut command: Command,
    language: TestLanguage,
    timeout: Duration,
    redact: impl FnOnce(&str) -> String,
) -> anyhow::Result<TestRun> {
    let started = Instant::now();
    command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = start(&mut command)?;
    let stdout = drain(child.stdout.take());
    let stderr = drain(child.stderr.take());
    let deadline = started + timeout;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break Some(status);
        }
        if Instant::now() >= deadline {
            stop(&mut child);
            break None;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let mut combined = stdout.join().unwrap_or_default();
    combined.extend(stderr.join().unwrap_or_default());
    let output = trim_output(redact(&String::from_utf8_lossy(&combined)));
    let wall_ms = started.elapsed().as_millis() as u64;
    let Some(status) = status else {
        return Ok(TestRun { outcome: TestOutcome::TimedOut, exit_code: None, output, wall_ms, from_above: false });
    };
    let exit_code = status.code();
    let outcome = classify(language, exit_code, &output);
    Ok(TestRun { outcome, exit_code, output, wall_ms, from_above: false })
}

/// Sorts a finished run. Build and collection errors are told apart from
/// assertion failures by each test runner's own markers.
pub fn classify(language: TestLanguage, exit_code: Option<i32>, output: &str) -> TestOutcome {
    let has = |needles: &[&str]| needles.iter().any(|needle| output.contains(needle));
    if missing_tool(exit_code, output) {
        return TestOutcome::MissingTool;
    }
    if exit_code == Some(0) {
        let none_ran = match language {
            TestLanguage::Rust => !rust_ran_some(output),
            TestLanguage::Go => has(&["no tests to run", "[no test files]"]),
            TestLanguage::Python => has(&["no tests ran", "collected 0 items"]),
            TestLanguage::JavaScript | TestLanguage::TypeScript => {
                has(&["No test files found", "No tests found"]) || !has(&[" passed"])
            }
            TestLanguage::Java | TestLanguage::Kotlin => has(&["No tests found", "No tests were executed"]),
        };
        return if none_ran { TestOutcome::NotRun } else { TestOutcome::Passed };
    }
    let build_error = match language {
        TestLanguage::Rust => has(&["error[E", "error: could not compile", "error: no matching package", "error: failed to"]),
        TestLanguage::Go => has(&["[build failed]", "[setup failed]", "build failed", "cannot find package"]),
        TestLanguage::Python => {
            matches!(exit_code, Some(2..=5))
                || has(&["ERROR collecting", "ImportError", "ModuleNotFoundError", "PackageNotFoundError: "])
        }
        TestLanguage::JavaScript | TestLanguage::TypeScript => has(&[
            "Failed to load",
            "Cannot find module",
            "Cannot find package",
            "does not provide an export named",
            "Transform failed",
            "Test suite failed to run",
            "No test files found",
            "No projects were found",
            "No tests found, exiting with code 1",
            // Jest, also in a test that loads a file itself.
            "Jest encountered an unexpected token",
        ])
            // A test can also fail with one, for example from `JSON.parse`.
            || has(&["SyntaxError"]) && !js_test_failed(output),
        TestLanguage::Java | TestLanguage::Kotlin => has(&["COMPILATION ERROR", "Compilation failed", "error: cannot find symbol"]),
    };
    if build_error {
        TestOutcome::BuildError
    } else {
        TestOutcome::Failed
    }
}

/// Whether the last line of pytest counts a test that passed. It wasn't skipped
/// then, though all its subtests can be: pytest counts it as passed all the
/// same. Go counts none.
pub(super) fn counts_passed(language: TestLanguage, output: &str) -> bool {
    language == TestLanguage::Python && output.lines().any(|line| pytest_count(line, &["passed"]))
}

/// Whether `output` of a command that succeeded tells that the test did
/// nothing: it, or every part of it, was skipped or expected to fail.
pub(super) fn was_skipped(language: TestLanguage, output: &str) -> bool {
    match language {
        // The parts of a test have lines of their own, and may be cut out.
        TestLanguage::Go => !output.contains(OMITTED) && go_skipped_all(output),
        TestLanguage::Python => {
            let any = |starts: &[&str], counts: &[&str]| {
                output.lines().any(|line| starts.iter().any(|start| without_colors(line).starts_with(start)) || pytest_count(line, counts))
            };
            any(&["SKIPPED ", "XFAIL ", "XPASS "], &["skipped", "xfailed", "xpassed"]) && !any(&["PASSED "], &["passed"])
        }
        _ => false,
    }
}

/// Whether `line` is as `=== 1 skipped, 2 passed in 0.01s ===`, with one of
/// `results`. Plugins can leave out the end.
fn pytest_count(line: &str, results: &[&str]) -> bool {
    let line = without_colors(line);
    let counts: Vec<&str> = line.trim_matches(['=', ' ']).split(", ").collect();
    counts.iter().all(|count| count.split_once(' ').is_some_and(|(number, _)| number.parse::<u32>().is_ok()))
        && counts.iter().any(|count| count.split(' ').nth(1).is_some_and(|result| results.contains(&result)))
}

/// Whether `go test -v` tells of tests that were skipped, and of none that did
/// something: a test passes if all tests in it are skipped.
fn go_skipped_all(output: &str) -> bool {
    let named = |mark: &str| -> Vec<&str> {
        output.lines().filter_map(|line| line.split_once(mark)?.1.split_once(" (")).map(|(name, _)| name).collect()
    };
    let (passed, skipped) = (named("--- PASS: "), named("--- SKIP: "));
    let has_part = |name: &str| passed.iter().chain(&skipped).any(|part| part.strip_prefix(name).is_some_and(|rest| rest.starts_with('/')));
    !skipped.is_empty() && passed.iter().all(|name| has_part(name))
}

/// The shell's "not found" for the command's program: exit status 127, or
/// a `sh:`/`bash:` line saying so, or the spawn error for a missing binary.
fn missing_tool(exit_code: Option<i32>, output: &str) -> bool {
    exit_code == Some(127)
        || output.contains("command not found")
        || output.contains("could not determine executable")
        // npx, for a package that is not installed.
        || output.contains("code ENOTCACHED")
        || output.contains("npx canceled due to missing packages")
        // npx, if the project's `devEngines` asks for another Node or package manager.
        || output.contains("code EBADDEVENGINES")
        // Cargo, but not rustc for the file of an `include_str!`.
        || output.lines().any(|line| line.contains("No such file or directory (os error 2)") && !line.contains("couldn't read"))
        // `python -m pytest` without pytest.
        || output.lines().any(|line| line.trim_end().ends_with(": No module named pytest"))
        || output.lines().any(|line| {
            let line = line.trim_start();
            (line.starts_with("sh:") || line.starts_with("/bin/sh:") || line.starts_with("bash:"))
                && line.ends_with("not found")
        })
}

/// Whether the summary of Vitest (`Tests  1 failed | 18 skipped`) or Jest
/// (`Tests:       1 failed, 1 total`) counts a test that ran and failed. A file
/// that can't be loaded isn't in there.
fn js_test_failed(output: &str) -> bool {
    output.lines().any(|line| {
        let plain = without_colors(line);
        let words: Vec<&str> = plain.split_whitespace().take(3).collect();
        matches!(words[..], ["Tests" | "Tests:", count, "failed" | "failed,"] if count.parse::<u32>().is_ok_and(|count| count > 0))
    })
}

/// `line` without its `ESC [ … m`.
fn without_colors(line: &str) -> String {
    let mut parts = line.split('\u{1b}');
    let first = parts.next().unwrap_or_default();
    let rest = parts.map(|part| part.split_once('m').map_or(part, |(_, text)| text));
    std::iter::once(first).chain(rest).collect()
}

/// `cargo test` prints a `test result` line per test binary; any binary
/// with a passed test means the filter matched.
fn rust_ran_some(output: &str) -> bool {
    output.lines().any(|line| {
            line.contains("test result:")
                && line
                    .split(';')
                    .next()
                    .and_then(|part| part.split_whitespace().rev().nth(1))
                    .and_then(|count| count.parse::<u32>().ok())
                    .is_some_and(|passed| passed > 0)
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rust_assertion_failure_is_a_failure() {
        let output = "running 1 test\ntest repro ... FAILED\n\nthread 'repro' panicked at src/lib.rs:9:5:\nassertion `left == right` failed\ntest result: FAILED. 0 passed; 1 failed;";
        assert_eq!(classify(TestLanguage::Rust, Some(101), output), TestOutcome::Failed);
    }

    #[test]
    fn rust_compile_error_is_a_build_error() {
        let output = "error[E0425]: cannot find function `parse` in this scope\nerror: could not compile `demo`";
        assert_eq!(classify(TestLanguage::Rust, Some(101), output), TestOutcome::BuildError);
    }

    #[test]
    fn rust_filter_that_matched_nothing_did_not_run() {
        let output = "running 0 tests\n\ntest result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 12 filtered out";
        assert_eq!(classify(TestLanguage::Rust, Some(0), output), TestOutcome::NotRun);
        let ran = "running 1 test\ntest repro ... ok\n\ntest result: ok. 1 passed; 0 failed; 0 ignored";
        assert_eq!(classify(TestLanguage::Rust, Some(0), ran), TestOutcome::Passed);
    }

    #[test]
    fn go_outcomes() {
        assert_eq!(classify(TestLanguage::Go, Some(0), "ok  \tsvc/cache\t0.01s [no tests to run]"), TestOutcome::NotRun);
        assert_eq!(classify(TestLanguage::Go, Some(0), "ok  \tsvc/cache\t0.01s"), TestOutcome::Passed);
        assert_eq!(
            classify(TestLanguage::Go, Some(1), "--- FAIL: TestX (0.00s)\n    x_test.go:9: got 1, want 2\nFAIL"),
            TestOutcome::Failed
        );
        assert_eq!(
            classify(TestLanguage::Go, Some(1), "# svc/cache\n./x_test.go:9:2: undefined: Foo\nFAIL\tsvc/cache [build failed]"),
            TestOutcome::BuildError
        );
    }

    #[test]
    fn go_tells_if_a_test_was_skipped() {
        let line = |mark: &str, name: &str| format!("=== RUN   {name}\n--- {mark}: {name} (0.00s)\n");
        for (output, skipped) in [
            (line("SKIP", "TestX"), true),
            // What a test prints can stand before it.
            ("no newline--- SKIP: TestX (0.00s)\n".into(), true),
            (line("PASS", "TestX"), false),
            (line("PASS", "TestX") + "    --- SKIP: TestX/a (0.00s)\n    --- PASS: TestX/b (0.00s)\n", false),
            (line("PASS", "TestX") + "    --- SKIP: TestX/a (0.00s)\n    --- SKIP: TestX/b (0.00s)\n", true),
            (line("PASS", "TestX") + "    --- SKIP: TestX/a (0.00s)\n\n[... 9 bytes omitted ...]\n", false),
            (line("SKIP", "TestX") + &line("PASS", "TestXY"), false),
            (String::new(), false),
        ] {
            assert_eq!(was_skipped(TestLanguage::Go, &output), skipped, "{output}");
        }
    }

    #[test]
    fn pytest_tells_if_a_test_was_skipped() {
        for (output, skipped) in [
            ("s [100%]\n==== short test summary info ====\nSKIPPED [1] test_x.py:3: 1 passed in 2", true),
            ("\u{1b}[33mSKIPPED\u{1b}[0m [1] test_x.py:3: no", true),
            ("XFAIL test_x.py::test_a", true),
            ("XPASS test_x.py::test_a", true),
            ("======= 1 skipped in 0.01s =======", true),
            ("PASSED test_x.py::test_a[1]\nSKIPPED [1] test_x.py:3: no", false),
            ("SKIPPED [1] test_x.py:3: no\n==== 1 passed, 1 skipped in 0.01s ====", false),
            ("3 skipped rows, as they are empty\n1 passed in 0.01s", false),
            // Plugins with a summary of their own.
            ("Results (0.01s):\n        1 passed", false),
            ("Results (0.01s):", false),
            ("", false),
        ] {
            assert_eq!(was_skipped(TestLanguage::Python, output), skipped, "{output}");
        }
    }

    #[test]
    fn pytest_counts_passed_tests() {
        for (line, counts) in [
            ("1 passed in 0.01s", true),
            ("\u{1b}[32m==== \u{1b}[32m\u{1b}[1m1 passed\u{1b}[0m, \u{1b}[33m1 warning\u{1b}[0m\u{1b}[32m in 0.01s ====\u{1b}[0m", true),
            ("1 skipped in 0.01s", false),
            ("SKIPPED [1] test_x.py:3: 1 passed in 2", false),
            ("passed", false),
        ] {
            assert_eq!(counts_passed(TestLanguage::Python, line), counts, "{line}");
        }
    }

    #[test]
    fn pytest_collection_errors_are_build_errors() {
        assert_eq!(classify(TestLanguage::Python, Some(2), "ERROR collecting test_x.py"), TestOutcome::BuildError);
    }

    #[test]
    fn a_test_can_fail_with_a_syntax_error() {
        let vitest = "\u{1b}[2m      Tests \u{1b}[22m \u{1b}[1m\u{1b}[31m1 failed\u{1b}[39m\u{1b}[22m\u{1b}[2m | \u{1b}[22m18 skipped";
        let jest = "Test Suites: 1 failed, 1 total\nTests:       1 failed, 3 skipped, 4 total";
        for ran in [vitest, jest] {
            let output = |error: &str| classify(TestLanguage::TypeScript, Some(1), &format!("{error}\n{ran}"));
            assert_eq!(output("SyntaxError: Unexpected end of JSON input"), TestOutcome::Failed);
            assert_eq!(output("SyntaxError: The requested module './a' does not provide an export named 'b'"), TestOutcome::BuildError);
        }
        for none in ["Test Files  1 failed (1)\n      Tests  no tests", "Test Suites: 1 failed, 1 total\nTests:       0 total"] {
            let output = format!("SyntaxError: Unexpected token '}}'\n{none}");
            assert_eq!(classify(TestLanguage::TypeScript, Some(1), &output), TestOutcome::BuildError);
        }
        // pytest ends with 2 if it can't load the file of the test.
        let jest = "Jest encountered an unexpected token\nSyntaxError: Unexpected token 'export'\nTests:       1 failed, 1 total";
        assert_eq!(classify(TestLanguage::JavaScript, Some(1), jest), TestOutcome::BuildError);
        let none = "No tests found, exiting with code 1";
        assert_eq!(classify(TestLanguage::JavaScript, Some(1), none), TestOutcome::BuildError);
        // The change itself can make a file throw when it is loaded.
        let throws = "ReferenceError: a is not defined\n Test Files  1 failed (1)\n      Tests  no tests";
        assert_eq!(classify(TestLanguage::TypeScript, Some(1), throws), TestOutcome::Failed);
        let python = |code| classify(TestLanguage::Python, Some(code), "E   jinja2.exceptions.TemplateSyntaxError: unexpected '}'");
        assert_eq!([python(1), python(2)], [TestOutcome::Failed, TestOutcome::BuildError]);
    }

    #[test]
    fn a_missing_program_is_its_own_outcome() {
        assert_eq!(classify(TestLanguage::TypeScript, Some(127), "sh: 1: npx: not found"), TestOutcome::MissingTool);
        assert_eq!(classify(TestLanguage::Go, Some(1), "sh: 1: go: not found"), TestOutcome::MissingTool);
        assert_eq!(classify(TestLanguage::Python, Some(1), "bash: pytest: command not found"), TestOutcome::MissingTool);
        assert_eq!(classify(TestLanguage::JavaScript, Some(1), "npm error code ENOTCACHED"), TestOutcome::MissingTool);
        assert_eq!(classify(TestLanguage::JavaScript, Some(1), "npm error code EBADDEVENGINES"), TestOutcome::MissingTool);
        assert_eq!(classify(TestLanguage::Python, Some(1), "/usr/bin/python: No module named pytest"), TestOutcome::MissingTool);
        let missing = "E   ModuleNotFoundError: No module named pytest_mock";
        assert_eq!(classify(TestLanguage::Python, Some(1), missing), TestOutcome::BuildError);
        let missing = "E   importlib.metadata.PackageNotFoundError: No package metadata was found for demo";
        assert_eq!(classify(TestLanguage::Python, Some(1), missing), TestOutcome::BuildError);
        let include = "error: couldn't read `src/x.txt`: No such file or directory (os error 2)\nerror: could not compile `x` (lib)";
        assert_eq!(classify(TestLanguage::Rust, Some(101), include), TestOutcome::BuildError);
        // An assertion message that happens to say "not found" is still a failure.
        assert_eq!(
            classify(TestLanguage::Go, Some(1), "--- FAIL: TestX\n    x_test.go:9: key: not found\nFAIL"),
            TestOutcome::Failed
        );
        assert_eq!(classify(TestLanguage::Python, Some(1), "E   assert 1 == 2\n1 failed"), TestOutcome::Failed);
        assert_eq!(classify(TestLanguage::Python, Some(0), "1 passed in 0.01s"), TestOutcome::Passed);
    }

    #[cfg(unix)]
    #[test]
    fn a_hung_test_is_stopped_with_its_children() {
        let mut command = Command::new("sh");
        command.args(["-c", "sleep 30 & sleep 30"]);
        let started = Instant::now();
        let run = run_test(command, TestLanguage::Go, Duration::from_millis(300), str::to_string).unwrap();
        assert_eq!(run.outcome, TestOutcome::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn long_output_keeps_head_and_tail() {
        let text = format!("start{}end", "x".repeat(200_000));
        let trimmed = trim_output(text.clone());
        assert!(trimmed.starts_with("start") && trimmed.ends_with("end"));
        assert!(trimmed.len() < 70_000);
    }
}
