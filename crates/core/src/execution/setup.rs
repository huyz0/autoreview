//! Whether tests can run at all in the project of a file, found out before a
//! model is asked to write any. Finding it out also builds the project, with
//! more time than a test gets. This runs no test and no own command.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use super::command::{language_for_path, project_command, ProjectCommand};
use super::repro::missing_tool;
use super::{CommandError, ExecutionEnv, TestCommand, TestLanguage, TestOutcome, TestRun};

/// Why no test can run in a project, by the command that showed it. `None`
/// for one where tests may run.
pub struct Setups {
    known: HashMap<(PathBuf, String), Option<String>>,
    /// The time left for builds, of all projects together.
    left: Duration,
}

impl Setups {
    pub fn new(env: &ExecutionEnv) -> Self {
        Self { known: HashMap::new(), left: Duration::from_secs(env.config.setup_timeout_sec) }
    }

    /// Why no test for the code in `file` can run on the head, or `None` if
    /// it may. In doubt, the answer is that it may.
    pub fn problem(&mut self, env: &ExecutionEnv, file: &str) -> Option<String> {
        let language = language_for_path(file)?;
        if language.of_tests().iter().any(|language| env.config.commands.contains_key(language.key())) {
            return None;
        }
        if matches!(language, TestLanguage::Java | TestLanguage::Kotlin) {
            return Some(CommandError::NoCommand(language.key()).to_string());
        }
        let setup = ProjectCommand::Setup { race: false };
        let command = project_command(&env.head, file, setup, &BTreeMap::new()).ok()??;
        let key = (command.cwd.clone(), command.shell.clone());
        if let Some(known) = self.known.get(&key) {
            return known.clone();
        }
        let problem = self.check(env, &command);
        self.known.insert(key, problem.clone());
        problem
    }

    fn check(&mut self, env: &ExecutionEnv, command: &TestCommand) -> Option<String> {
        if !matches!(command.language, TestLanguage::Rust | TestLanguage::Go) {
            let run = env.run_command(&env.head, command).ok()?;
            return (run.outcome == TestOutcome::MissingTool).then(|| missing_tool(&run));
        }
        let full = env.config.setup_timeout_sec;
        let had_all = self.left == Duration::from_secs(full);
        if self.left.is_zero() {
            return None;
        }
        let started = Instant::now();
        let run = env.run_command_for(&env.head, command, self.left).ok()?;
        self.left = self.left.saturating_sub(started.elapsed());
        match (run.outcome, run.exit_code) {
            (TestOutcome::TimedOut, _) => had_all
                .then(|| format!("the project's build took more than {full} s; raise execution.setupTimeoutSec")),
            (_, Some(127)) => Some(missing_tool(&run)),
            (_, Some(code)) if code != 0 && command.language == TestLanguage::Rust => Some(build_error(&run)),
            // Go's can be about one package only.
            _ => None,
        }
    }
}

fn build_error(run: &TestRun) -> String {
    let line = run.output.lines().map(str::trim).find(|line| line.starts_with("error")).unwrap_or("cargo test --no-run failed");
    format!("the project doesn't build: {line}")
}

/// Builds the base for the test in `file`, with more time than a test gets.
/// It is only built if a test on it needs that.
pub(super) fn build_base(env: &ExecutionEnv, file: &str, race: bool) {
    let Ok(Some(command)) = project_command(&env.base, file, ProjectCommand::Setup { race }, &BTreeMap::new()) else {
        return;
    };
    let builds = matches!(command.language, TestLanguage::Rust | TestLanguage::Go);
    if builds && !env.config.commands.contains_key(command.language.key()) {
        // If this fails, the test shows it.
        let _ = env.run_command_for(&env.base, &command, Duration::from_secs(env.config.setup_timeout_sec));
    }
}

#[cfg(all(test, unix))]
mod tests;
