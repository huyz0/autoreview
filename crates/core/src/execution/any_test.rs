//! Whether any Python test can run in a directory, found out after a test there
//! didn't load. If not, for example because pytest itself stops at a setting or
//! a plugin of the project, no rewrite of the test helps.
//!
//! Only if pytest stops for a clear reason at two different files is the answer
//! no. In any doubt it is yes, and the test is repaired as usual.
//!
//! Only for Python. In Go, whether a package builds says little about a test
//! in it: it can have only tests, or files behind build tags. In JavaScript,
//! what a test imports depends on the project. For Rust, see `setup`.

use std::path::Path;
use std::time::Instant;

use super::command::{language_for_path, TestLanguage};
use super::repro::missing_tool;
use super::runner::{TestOutcome, TestRun};
use super::workspace::{place_test, PlaceMode};
use super::{ExecutionEnv, Side};

const NAME: &str = "test_autoreview_empty";
/// A project can leave out or refuse a test, for example for a missing marker,
/// but not one that isn't there.
const NO_TEST: &str = "# No tests.\n";
/// But what it does at the end of a run can hide that no test was found.
const PASSES: &str = "def test_autoreview_empty():\n    pass\n";
/// How deep to look for other Python projects.
const PROJECT_DEPTH: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum AnyTest {
    /// Or it isn't known.
    Runs,
    /// None in the directory, for this reason, but maybe in another one.
    Elsewhere(String),
    Nowhere(String),
}

/// What pytest does with a file.
enum Pytest {
    /// It comes as far as looking for the test in it.
    Loads,
    Stops(String),
    /// It isn't installed.
    Missing(String),
    Unknown,
}

/// Whether any test runs on the head in the directory of `file`. Nothing is
/// started after the deadline.
pub(super) fn any_test(env: &ExecutionEnv, file: &str, deadline: Option<Instant>) -> AnyTest {
    let Some(language) = language_for_path(file) else { return AnyTest::Runs };
    // A command of the user's own may not run a single test at all.
    if language != TestLanguage::Python || env.config.commands.contains_key(language.key()) {
        return AnyTest::Runs;
    }
    let dir = Path::new(file).parent().unwrap_or(Path::new(""));
    let pytest = |dir: &Path| pytest(env, Side::Head, dir, deadline);
    let reason = match pytest(dir) {
        Pytest::Loads | Pytest::Unknown => return AnyTest::Runs,
        Pytest::Missing(reason) => return AnyTest::Nowhere(reason),
        Pytest::Stops(reason) => reason,
    };
    let elsewhere = has_other_project(&env.head, Path::new(""), dir, language, PROJECT_DEPTH)
        || dir.ancestors().skip(1).any(|above| !matches!(pytest(above), Pytest::Stops(_)));
    if elsewhere { AnyTest::Elsewhere(reason) } else { AnyTest::Nowhere(reason) }
}

/// Whether a test can run in the directory of `file` before the change.
pub(super) fn runs_on_base(env: &ExecutionEnv, file: &str, deadline: Option<Instant>) -> bool {
    let dir = Path::new(file).parent().unwrap_or(Path::new(""));
    env.base != env.head && matches!(pytest(env, Side::Base, dir, deadline), Pytest::Loads)
}

/// Whether a directory below `dir`, but none that `file_dir` is in, holds a
/// project of the language.
fn has_other_project(checkout: &Path, dir: &Path, file_dir: &Path, language: TestLanguage, depth: usize) -> bool {
    let Ok(entries) = std::fs::read_dir(checkout.join(dir)) else { return false };
    entries.flatten().filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir())).any(|entry| {
        let name = entry.file_name();
        if name.to_string_lossy().starts_with('.') || name == "node_modules" {
            return false;
        }
        let below = dir.join(name);
        let is_project = !file_dir.starts_with(&below) && language.manifests().iter().any(|manifest| checkout.join(&below).join(manifest).is_file());
        is_project || depth > 1 && has_other_project(checkout, &below, file_dir, language, depth - 1)
    })
}

/// If pytest stops at a file without tests, it gets another one with a test,
/// under bubblewrap in a fresh copy: an earlier test can have left something
/// behind.
fn pytest(env: &ExecutionEnv, side: Side, dir: &Path, deadline: Option<Instant>) -> Pytest {
    let first = pytest_once(env, side, dir, NO_TEST, deadline);
    if !matches!(first, Pytest::Stops(_)) {
        return first;
    }
    let checkout = env.checkout(side);
    match env.copies.reset(checkout, &env.build_state(checkout)) {
        Ok(_) => pytest_once(env, side, dir, PASSES, deadline),
        Err(_) => Pytest::Unknown,
    }
}

fn pytest_once(env: &ExecutionEnv, side: Side, dir: &Path, code: &str, deadline: Option<Instant>) -> Pytest {
    if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
        return Pytest::Unknown;
    }
    let run = || {
        let file = dir.join(format!("{NAME}.py"));
        let file = file.to_str()?;
        let _placed = place_test(env.checkout(side), file, code, PlaceMode::Create).ok()?;
        Some(env.run(side, file, NAME, false).ok()?.1)
    };
    let Some(run) = run() else { return Pytest::Unknown };
    // 5: no test found. Mostly it is 4, and pytest says so.
    if matches!(run.exit_code, Some(0 | 5)) || run.output.contains("ERROR: not found: ") {
        return Pytest::Loads;
    }
    match run.outcome {
        TestOutcome::MissingTool if run.exit_code == Some(127) || run.output.contains("No module named pytest") => Pytest::Missing(missing_tool(&run)),
        TestOutcome::MissingTool | TestOutcome::BuildError => cause(&run, env.checkout(side)).map_or(Pytest::Unknown, Pytest::Stops),
        _ => Pytest::Unknown,
    }
}

/// The line that says why pytest stopped: the last exception, or else the last
/// error. `None` if there is neither.
fn cause(run: &TestRun, checkout: &Path) -> Option<String> {
    let lines = || run.output.lines().rev().map(|line| line.strip_prefix("INTERNALERROR> ").unwrap_or(line).trim_end());
    // As pytest shows it, or Python: `E   ModuleNotFoundError: …`, `pkg.SomeError: …`.
    let raised = |line: &&str| {
        let name = line.strip_prefix("E ").unwrap_or(line).trim_start().split(':').next().unwrap_or("");
        let is_name = !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_'));
        is_name && !line.starts_with(' ') && ["Error", "Exception", "Warning"].iter().any(|end| name.ends_with(end))
    };
    // Its usage starts with `ERROR: ` too. The last one only follows from others.
    let error = |line: &&str| line.starts_with("ERROR: ") && !line.starts_with("ERROR: found no collectors");
    let told = || lines().find(|line| line.contains(": error: ")).or_else(|| lines().find(error));
    let line = lines().find(raised).or_else(told)?;
    let line = line.strip_prefix("E ").unwrap_or(line).trim();
    // The checkout's name is another one each time.
    Some(line.replace(&checkout.display().to_string(), ".").chars().take(300).collect())
}

#[cfg(all(test, unix))]
pub(super) mod tests;
