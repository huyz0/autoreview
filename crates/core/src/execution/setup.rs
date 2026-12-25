//! Whether tests can run at all in the project of a file, found out before a
//! model is asked to write any. Finding it out also builds the project, with
//! more time than a test gets. This runs no test and no own command.
//!
//! Only for languages where the answer is the same for all tests of a package.
//! In Python and JavaScript, each directory can have its own environment or
//! packages, and the model chooses the one of the test.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use super::command::{language_for_path, no_command, project_command, ProjectCommand};
use super::repro::missing_tool;
use super::{ExecutionEnv, TestCommand, TestLanguage, TestOutcome, TestRun};

/// Why no test can run in a project, by its directory. `None` for one where
/// tests may run. Of a Go module, the package of the first file is built.
pub struct Setups {
    known: HashMap<PathBuf, Option<String>>,
    /// The time left for builds, of all projects together.
    left: Duration,
}

impl Setups {
    pub fn new(env: &ExecutionEnv) -> Self {
        Self { known: HashMap::new(), left: limit(env) }
    }

    /// Why no test for the code in `file` can run on the head, or `None` if
    /// it may. In doubt, the answer is that it may.
    pub fn problem(&mut self, env: &ExecutionEnv, file: &str) -> Option<String> {
        let language = language_for_path(file)?;
        if matches!(language, TestLanguage::Java | TestLanguage::Kotlin) {
            // The tests of one can be written in the other.
            let has_command = ["java", "kotlin"].iter().any(|key| env.config.commands.contains_key(*key));
            return (!has_command).then(|| no_command(language));
        }
        if env.config.commands.contains_key(language.key()) {
            return None;
        }
        let setup = ProjectCommand::Setup { race: false };
        let command = project_command(&env.head, file, setup, &BTreeMap::new()).ok()??;
        if language == TestLanguage::Rust && !is_package(&command.cwd) {
            // Another package has the file as a module, and its tests.
            return None;
        }
        if let Some(known) = self.known.get(&command.cwd) {
            return known.clone();
        }
        let mut problem = self.check(env, &command);
        if problem.is_some() && !self.left.is_zero() {
            // A build can fail once, for example for lack of memory. The next
            // one goes on from what is there.
            problem = self.check(env, &command);
        }
        self.known.insert(command.cwd, problem.clone());
        problem
    }

    fn check(&mut self, env: &ExecutionEnv, command: &TestCommand) -> Option<String> {
        if self.left.is_zero() {
            return None;
        }
        let full = limit(env);
        let had_all = self.left == full;
        let started = Instant::now();
        let run = env.run_command_for(&env.head, command, self.left).ok()?;
        self.left = self.left.saturating_sub(started.elapsed());
        match (run.outcome, run.exit_code) {
            (TestOutcome::TimedOut, _) => had_all
                .then(|| format!("the project's build took more than {} s; raise execution.setupTimeoutSec", full.as_secs())),
            (_, Some(127)) => Some(missing_tool(&run)),
            (_, Some(code)) if code != 0 && command.language == TestLanguage::Rust => Some(build_error(env, &run)),
            // Go's can be about one package only.
            _ => None,
        }
    }
}

/// A test's own limit includes its build, so the build never gets less.
fn limit(env: &ExecutionEnv) -> Duration {
    Duration::from_secs(env.config.setup_timeout_sec.max(env.config.run_timeout_sec))
}

/// Not for a workspace without a package of its own.
fn is_package(dir: &Path) -> bool {
    std::fs::read_to_string(dir.join("Cargo.toml")).is_ok_and(|manifest| manifest.lines().any(|line| line.trim() == "[package]"))
}

fn build_error(env: &ExecutionEnv, run: &TestRun) -> String {
    let line = run.output.lines().map(str::trim).find(|line| line.starts_with("error")).unwrap_or("cargo test --no-run failed");
    // The checkout's name is another one each time.
    format!("the project doesn't build: {}", line.replace(&env.head.display().to_string(), "."))
}

/// Builds the base for the test in `file`, with more time than a test gets.
/// It is only built if a test on it needs that.
pub(super) fn build_base(env: &ExecutionEnv, file: &str, race: bool) {
    let Ok(Some(command)) = project_command(&env.base, file, ProjectCommand::Setup { race }, &BTreeMap::new()) else {
        return;
    };
    if !env.config.commands.contains_key(command.language.key()) {
        // If this fails, the test shows it.
        let _ = env.run_command_for(&env.base, &command, limit(env));
    }
}

#[cfg(all(test, unix))]
mod tests;
