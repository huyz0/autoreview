//! Whether tests can run at all in the project of a file, found out before a
//! model is asked to write any. The run that finds it out also builds the
//! project, with more time than a test gets.

use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;

use super::command::language_for_path;
use super::{CommandError, ExecutionEnv, Side, TestCommand, TestLanguage, TestOutcome, TestRun};

/// No test has this name, so the run builds a project and does no more.
const NAME: &str = "autoreview_setup_check";
/// As `NAME`, for a file named after its class.
const CLASS: &str = "AutoreviewSetupCheckTest";

/// Why no test can run in a project, by the command that showed it. `None`
/// for one where tests may run.
#[derive(Default)]
pub struct Setups(HashMap<(PathBuf, String), Option<String>>);

impl Setups {
    /// Why no test for the code in `file` can run on the head, or `None` if
    /// it may. In doubt, the answer is that it may.
    pub fn problem(&mut self, env: &ExecutionEnv, file: &str) -> Option<String> {
        let language = language_for_path(file)?;
        let command = match env.command(Side::Head, &beside(file, language), NAME, false) {
            Ok(command) => command,
            Err(error @ CommandError::NoCommand(_)) => return Some(error.to_string()),
            // A test can have a better path than the file.
            Err(_) => return None,
        };
        let own = env.config.commands.get(language.key());
        // This would run all the tests there are.
        if own.is_some_and(|own| !["{file}", "{name}", "{stem}"].iter().any(|placeholder| own.contains(placeholder))) {
            return None;
        }
        let key = (command.cwd.clone(), command.shell.clone());
        if let Some(known) = self.0.get(&key) {
            return known.clone();
        }
        let problem = check(env, &command, own.is_none());
        self.0.insert(key, problem.clone());
        problem
    }
}

/// A path for a new test beside `file`, with a name that each test runner
/// takes for a test.
fn beside(file: &str, language: TestLanguage) -> String {
    let (dir, name) = file.rsplit_once('/').map_or(("", file), |(dir, name)| (dir, name));
    let extension = name.rsplit_once('.').map_or("", |(_, extension)| extension);
    let name = match language {
        TestLanguage::Rust => format!("{NAME}.rs"),
        TestLanguage::Go => format!("{NAME}_test.go"),
        TestLanguage::Python => format!("test_{NAME}.py"),
        TestLanguage::JavaScript | TestLanguage::TypeScript => format!("{NAME}.test.{extension}"),
        TestLanguage::Java | TestLanguage::Kotlin => format!("{CLASS}.{extension}"),
    };
    if dir.is_empty() { name } else { format!("{dir}/{name}") }
}

fn builds(language: TestLanguage) -> bool {
    !matches!(language, TestLanguage::Python | TestLanguage::JavaScript | TestLanguage::TypeScript)
}

/// Builds the base for the test in `file`, with more time than a test gets.
/// It is only built if a test on it needs that.
pub(super) fn build_base(env: &ExecutionEnv, file: &str) {
    let limit = Duration::from_secs(env.config.run_timeout_sec.max(env.config.setup_timeout_sec));
    if let Ok(command) = env.command(Side::Base, file, NAME, false) {
        let names_test = env.config.commands.get(command.language.key()).is_none_or(|own| own.contains("{name}"));
        if builds(command.language) && names_test {
            // If this fails, the test shows it.
            let _ = env.run_command_for(&env.base, &command, limit);
        }
    }
}

fn check(env: &ExecutionEnv, command: &TestCommand, is_built_in: bool) -> Option<String> {
    let builds = builds(command.language);
    let limit = env.config.run_timeout_sec;
    let limit = if builds { limit.max(env.config.setup_timeout_sec) } else { limit };
    let run = env.run_command_for(&env.head, command, Duration::from_secs(limit)).ok()?;
    match run.outcome {
        TestOutcome::MissingTool if is_built_in || lacks_program(&run) => Some(missing_tool(&run)),
        TestOutcome::TimedOut if builds => {
            Some(format!("the project's first build took more than {limit} s; raise execution.setupTimeoutSec"))
        }
        // The same command, but for the name, runs every test of a package.
        TestOutcome::BuildError if is_built_in && command.language == TestLanguage::Rust => {
            let line = run.output.lines().find(|line| line.starts_with("error")).unwrap_or("").trim();
            Some(format!("the project doesn't build: {line}"))
        }
        _ => None,
    }
}

/// Whether a run of an own command lacked a program, and not the test's file,
/// which such a command may run as a program or hand to one.
fn lacks_program(run: &TestRun) -> bool {
    !missing_line(run).is_empty() && !run.output.contains(NAME) && !run.output.contains(CLASS)
}

/// Says which program a run lacked.
pub(super) fn missing_tool(run: &TestRun) -> String {
    format!("the test command's program is not installed: {}", missing_line(run))
}

fn missing_line(run: &TestRun) -> &str {
    // What a shell says, npx without and with a network, and Python.
    let marks = ["not found", "only-if-cached", "npx canceled", "No module named pytest"];
    run.output.lines().find(|line| marks.iter().any(|mark| line.contains(mark))).unwrap_or("").trim()
}

#[cfg(all(test, unix))]
mod tests;
