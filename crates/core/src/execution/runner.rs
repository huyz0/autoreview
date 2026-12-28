//! Runs one test command within limits and sorts the result into
//! passed, failed, did-not-build or did-not-run. Only a real assertion
//! failure is evidence; a build error or an empty test filter says nothing
//! about the code under review.

use std::io::Read;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{mpsc, Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use super::command::TestLanguage;
use super::watch::{Limits, Stop, Watch};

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
    /// Stopped for what it used, or killed by the system. As little evidence
    /// as a timeout.
    Killed,
}

impl TestOutcome {
    /// Whether the run was ended before it could show anything.
    pub fn was_stopped(self) -> bool {
        matches!(self, Self::TimedOut | Self::Killed)
    }
}

#[derive(Debug, Clone)]
pub struct TestRun {
    pub outcome: TestOutcome,
    pub exit_code: Option<i32>,
    pub output: String,
    pub wall_ms: u64,
    /// The run is that of `TestCommand::from_above`.
    pub from_above: bool,
    /// Why it was `Killed`.
    pub stop: Option<Stop>,
}

impl TestRun {
    /// Such as "the run was cut short, as the disk was running full".
    pub fn why_killed(&self) -> Option<String> {
        self.stop.map(|stop| format!("the run was {stop}"))
    }
}

/// Kept of each end of a stream. Far more than is shown, so that a secret that
/// is cut in two here is never in what is shown.
const STREAM_END: usize = 512 * 1024;

/// What a run printed, without the middle if that is long: a test that prints
/// without an end must not fill autoreview's own memory.
#[derive(Default)]
struct Printed {
    head: Vec<u8>,
    tail: Vec<u8>,
    omitted: usize,
}

impl Printed {
    fn add(&mut self, mut bytes: &[u8]) {
        let room = STREAM_END - self.head.len();
        let (first, rest) = bytes.split_at(room.min(bytes.len()));
        self.head.extend(first);
        bytes = rest;
        self.tail.extend(bytes);
        if self.tail.len() > 2 * STREAM_END {
            self.omitted += self.tail.len() - STREAM_END;
            self.tail.drain(..self.tail.len() - STREAM_END);
        }
    }
}

/// A stream that a thread of its own reads.
struct Reader {
    printed: Arc<Mutex<Printed>>,
    is_done: mpsc::Receiver<()>,
}

impl Reader {
    fn new<R: Read + Send + 'static>(source: Option<R>) -> Self {
        let printed = Arc::new(Mutex::new(Printed::default()));
        let (done, is_done) = mpsc::channel();
        let shared = Arc::clone(&printed);
        std::thread::spawn(move || {
            // Dropped at the end, which tells that it is done.
            let _done = done;
            let Some(mut source) = source else { return };
            let mut buffer = vec![0; 64 * 1024];
            loop {
                match source.read(&mut buffer) {
                    Ok(0) => return,
                    Ok(count) => shared.lock().unwrap_or_else(PoisonError::into_inner).add(&buffer[..count]),
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(_) => return,
                }
            }
        });
        Self { printed, is_done }
    }

    /// What was printed until the stream ends, or until `deadline`: a process
    /// that got away can hold it open.
    fn finish(self, deadline: Instant) -> Printed {
        let _ = self.is_done.recv_timeout(deadline.saturating_duration_since(Instant::now()));
        std::mem::take(&mut *self.printed.lock().unwrap_or_else(PoisonError::into_inner))
    }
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

const OMITTED: &str = "bytes omitted ...]";

/// `omitted` is how much was left out of `text` before.
fn trim_output(text: String, omitted: usize) -> String {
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
        tail_start - head_end + omitted,
        &text[tail_start..]
    )
}

enum End {
    Exit(ExitStatus),
    TimedOut,
    Stopped(Stop),
}

/// How long the output is waited for once a run has ended.
const OUTPUT_WAIT: Duration = Duration::from_secs(5);

/// Runs `command` (already sandboxed) until it exits, `timeout` passes or it
/// uses more than `limits` allow. Nothing that it started goes on after that.
/// `redact` gets the output before the middle of a long one is cut.
pub fn run_test(
    mut command: Command,
    language: TestLanguage,
    timeout: Duration,
    limits: &Limits,
    redact: impl FnOnce(&str) -> String,
) -> anyhow::Result<TestRun> {
    let started = Instant::now();
    command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = start(&mut command)?;
    let stdout = Reader::new(child.stdout.take());
    let stderr = Reader::new(child.stderr.take());
    let mut watch = limits.watch(child.id());
    let deadline = started + timeout;
    let end = loop {
        if let Some(status) = child.try_wait()? {
            break End::Exit(status);
        }
        if let Some(stop) = watch.look() {
            break End::Stopped(stop);
        }
        if Instant::now() >= deadline {
            break End::TimedOut;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    watch.end();
    if !matches!(end, End::Exit(_)) {
        let _ = child.kill();
        let _ = child.wait();
    }
    let wait = Instant::now() + OUTPUT_WAIT;
    let (stdout, stderr) = (stdout.finish(wait), stderr.finish(wait));
    let omitted = stdout.omitted + stderr.omitted;
    let combined = [stdout.head, stdout.tail, stderr.head, stderr.tail].concat();
    let mut output = trim_output(redact(&String::from_utf8_lossy(&combined)), omitted);
    let exit_code = if let End::Exit(status) = &end { status.code() } else { None };
    let stop = match end {
        End::Stopped(stop) => Some(stop),
        End::Exit(status) => cut_short(status, language, &output, &watch),
        End::TimedOut => None,
    };
    let outcome = match (&stop, &end) {
        (Some(_), _) => TestOutcome::Killed,
        (None, End::TimedOut) => TestOutcome::TimedOut,
        (None, _) => classify(language, exit_code, &output),
    };
    if let Some(stop) = &stop {
        // Else the output looks as if the test just ended, or says only `Killed`.
        output.push_str(&format!("\n[autoreview: the run was {stop}]"));
    }
    Ok(TestRun { outcome, exit_code, output, wall_ms: started.elapsed().as_millis() as u64, from_above: false, stop })
}

/// Why a run that ended by itself shows nothing all the same, if it doesn't.
fn cut_short(status: ExitStatus, language: TestLanguage, output: &str, watch: &Watch<'_>) -> Option<Stop> {
    if status.success() {
        return None;
    }
    if let Some(cause) = watch.outer_cause() {
        return Some(cause);
    }
    #[cfg(unix)]
    let signal = std::os::unix::process::ExitStatusExt::signal(&status);
    #[cfg(not(unix))]
    let signal = None;
    // Shells and bwrap give 128 and the signal of what they ran.
    (signal == Some(9) || status.code() == Some(137) || tells_of_kill(language, output)).then_some(Stop::System { is_oom: false })
}

/// Whether the test runner says that the program with the test, or a compiler,
/// was ended by signal 9. It then fails with a status of its own. A test can
/// print the same about a program that it ended itself, so for Go the result of
/// the package must come next, without that of a test between them.
fn tells_of_kill(language: TestLanguage, output: &str) -> bool {
    let next = output.lines().skip(1).chain([""]);
    output.lines().zip(next).any(|(line, next)| match language {
        TestLanguage::Rust => line.contains("process didn't exit successfully: ") && line.contains("(signal: 9, SIGKILL"),
        // What the test printed last can be on the same line.
        TestLanguage::Go => line.ends_with("signal: killed") && (next.starts_with("FAIL\t") || line.contains("/tool/")),
        TestLanguage::JavaScript | TestLanguage::TypeScript => {
            line.contains("was terminated by another process: signal=SIGKILL") || line.contains("Worker exited unexpectedly with signal SIGKILL")
        }
        // Gradle, and Surefire of Maven.
        TestLanguage::Java | TestLanguage::Kotlin => {
            line.ends_with("finished with non-zero exit value 137") || line == "[ERROR] Process Exit Code: 137"
        }
        // pytest ends with 137 itself. If it has workers, it doesn't say how one ended.
        TestLanguage::Python => false,
    })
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
        let run = run_test(command, TestLanguage::Go, Duration::from_millis(300), &Limits::default(), str::to_string).unwrap();
        assert_eq!(run.outcome, TestOutcome::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[cfg(unix)]
    fn run_shell(script: &str, seconds: u64, config: &autoreview_schema::LimitsConfig) -> TestRun {
        let mut command = Command::new("sh");
        command.args(["-c", script]);
        run_test(command, TestLanguage::Go, Duration::from_secs(seconds), &crate::execution::Limits::new(config, Vec::new()), str::to_string).unwrap()
    }

    #[cfg(unix)]
    #[test]
    fn a_run_that_uses_too_much_is_stopped() {
        let config = autoreview_schema::LimitsConfig { memory_mb: Some(200), processes: Some(20) };
        let started = Instant::now();
        let run = run_shell("for i in $(seq 40); do sleep 30 & done; wait", 20, &config);
        assert_eq!((run.outcome, run.stop, run.exit_code), (TestOutcome::Killed, Some(Stop::Processes(20)), None));
        assert!(run.output.ends_with("[autoreview: the run was stopped, as it had more than 20 processes (execution.limits.processes)]"), "{}", run.output);
        // In a process of its own, and in several that need less each.
        let grow = |mb: u32| format!("tail -c {mb}000000 /dev/zero | tail -c {mb}000000 | sleep 20");
        let one = run_shell(&format!("({})", grow(400)), 20, &config);
        let several = run_shell(&format!("{0} & {0} & {0} & wait", grow(90)), 20, &config);
        for run in [one, several] {
            assert_eq!((run.outcome, run.stop), (TestOutcome::Killed, Some(Stop::Memory(200 << 20))), "{}", run.output);
        }
        assert!(started.elapsed() < Duration::from_secs(20));
        let unlimited = autoreview_schema::LimitsConfig { memory_mb: Some(0), processes: Some(0) };
        assert_eq!(run_shell("for i in $(seq 40); do sleep 1 & done; wait", 20, &unlimited).outcome, TestOutcome::Passed);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_name_that_is_no_text_hides_nothing() {
        let config = autoreview_schema::LimitsConfig { memory_mb: Some(100), processes: None };
        let script = "open('/proc/self/comm', 'wb').write(b'\\xd1\\x82) \\xd1')\nimport time\nfilled = b'x' * 200_000_000\ntime.sleep(20)";
        let run = run_shell(&format!("python3 -c \"{script}\""), 10, &config);
        // Where there is no Python, it fails.
        assert!(run.stop == Some(Stop::Memory(100 << 20)) || run.outcome == TestOutcome::MissingTool, "{}", run.output);
    }

    #[cfg(unix)]
    #[test]
    fn a_run_that_the_system_kills_shows_nothing() {
        for script in ["kill -9 $$", "sh -c 'kill -9 $$'; exit $?"] {
            let run = run_shell(script, 20, &Default::default());
            assert_eq!((run.outcome, run.stop), (TestOutcome::Killed, Some(Stop::System { is_oom: false })));
        }
        assert_eq!(run_shell("sh -c 'kill -9 $$'; exit 0", 20, &Default::default()).outcome, TestOutcome::Passed);
        assert_eq!(run_shell("kill -15 $$", 20, &Default::default()).outcome, TestOutcome::Failed);
    }

    #[test]
    fn test_runners_tell_of_a_kill() {
        use TestLanguage::{Go, Java, JavaScript, Kotlin, Python, Rust};
        for (language, output, tells) in [
            (Go, "=== RUN   TestX\nsignal: killed\nFAIL\tdemo\t0.1s\nFAIL", true),
            (Go, "loading...signal: killed\nFAIL\tdemo\t0.1s\nFAIL", true),
            (Go, "signal: killed\n--- FAIL: TestX (0.05s)\n    x_test.go:3: got false\nFAIL\nFAIL\tdemo\t0.1s\nFAIL", false),
            (Go, "signal: killed\nexit status 1\nFAIL\tdemo\t0.1s\nFAIL", false),
            (Go, "demo/big: /usr/lib/go/pkg/tool/linux_amd64/compile: signal: killed", true),
            (Go, "--- FAIL: TestX (0.00s)\n    x_test.go:9: signal: killed\nFAIL", false),
            (Go, "    x_test.go:9: got \"\", want \"signal: killed\"", false),
            (Rust, "error: test failed, to rerun pass `--lib`\n\nCaused by:\n  process didn't exit successfully: `/t/deps/demo-1 x` (signal: 9, SIGKILL: kill)", true),
            (Rust, "assertion failed: signal: 9 (SIGKILL)", false),
            (Rust, "  process didn't exit successfully: `/t/deps/demo-1 x` (signal: 6, SIGABRT: process abort signal)", false),
            (JavaScript, "    A jest worker process (pid=7) was terminated by another process: signal=SIGKILL, exitCode=null. Operating system logs may contain more information on why this occurred.", true),
            (JavaScript, "Caused by: Error: Worker exited unexpectedly with signal SIGKILL during started state while running test file /t/a.test.mjs", true),
            (JavaScript, "Caused by: Error: Worker exited unexpectedly with signal SIGSEGV during started state", false),
            (Java, "[ERROR] Error occurred in starting fork, check output in log\n[ERROR] Process Exit Code: 137\n[ERROR] Crashed tests:", true),
            (Java, "[ERROR] Process Exit Code: 1", false),
            (Kotlin, "> Process 'Gradle Test Executor 1' finished with non-zero exit value 137", true),
            (Kotlin, "> Process 'Gradle Test Executor 1' finished with non-zero exit value 134", false),
            (Python, "signal: killed", false),
        ] {
            assert_eq!(tells_of_kill(language, output), tells, "{output}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn nothing_goes_on_after_a_run() {
        let started = Instant::now();
        // Unlike one of an earlier test run.
        let seconds = 100_000 + std::process::id();
        // Also a process that left the group, once it was seen.
        let leave = "import os, time\nif os.fork() == 0:\n    os.setsid()\n    time.sleep(3)\n    if os.fork() == 0: time.sleep(SECONDS)\n    os._exit(0)\ntime.sleep(4)".replace("SECONDS", &seconds.to_string());
        let run = run_shell(&format!("echo before; sleep {seconds} & python3 -c '{leave}' 2>/dev/null; echo ok"), 20, &Default::default());
        assert_eq!((run.outcome, run.output.as_str()), (TestOutcome::Passed, "before\nok\n"));
        assert!(started.elapsed() < Duration::from_secs(15));
        let all = Command::new("ps").args(["-axo", "pid=,args="]).output().unwrap();
        let all = String::from_utf8_lossy(&all.stdout);
        let left: Vec<_> = all.lines().filter(|line| line.contains(&seconds.to_string())).collect();
        assert!(left.is_empty(), "{left:?}");
    }

    #[cfg(unix)]
    #[test]
    fn endless_output_is_not_kept() {
        let run = run_shell("echo first; yes | head -c 300000000; echo last", 60, &Default::default());
        assert_eq!(run.outcome, TestOutcome::Passed);
        assert!(run.output.starts_with("first\ny\n") && run.output.ends_with("y\nlast\n"));
        assert!(run.output.len() < 70_000);
        let omitted = 300_000_011 - OUTPUT_HEAD - OUTPUT_TAIL;
        assert!(run.output.contains(&format!("[... {omitted} bytes omitted ...]")));
    }

    #[test]
    fn printed_keeps_both_ends() {
        for (size, chunk) in [(0, 1), (10, 3), (STREAM_END, 1000), (STREAM_END + 1, 65536), (3 * STREAM_END, 65536), (3 * STREAM_END + 1, 65536), (9 * STREAM_END + 77, 4097)] {
            let text: Vec<u8> = (0..size).map(|at| (at % 251) as u8).collect();
            let mut printed = Printed::default();
            text.chunks(chunk).for_each(|bytes| printed.add(bytes));
            assert_eq!(printed.head.len() + printed.tail.len() + printed.omitted, size);
            assert!(text.starts_with(&printed.head) && text.ends_with(&printed.tail));
            assert!(printed.omitted == 0 || printed.head.len() == STREAM_END && printed.tail.len() >= STREAM_END);
        }
    }

    #[test]
    fn long_output_keeps_head_and_tail() {
        let text = format!("start{}end", "x".repeat(200_000));
        let trimmed = trim_output(text.clone(), 0);
        assert!(trimmed.starts_with("start") && trimmed.ends_with("end"));
        assert!(trimmed.len() < 70_000);
    }
}
