//! Checked fixes: a suggested patch is applied to a scratch checkout of the
//! reviewed head and run before it is offered. The checks run in order and
//! stop at the first failure:
//!
//! 1. applies — the patch applies and every changed file still parses;
//! 2. finding gone — supplied by the caller, which can re-run the review;
//! 3. builds — a compile check of each touched project;
//! 4. repro test — the test that reproduced the finding now passes;
//! 5. existing tests — the touched packages' tests still pass (a package
//!    whose tests also fail without the fix is skipped, not held against it).
//!
//! The commands come from trusted config or the built-in defaults, as for
//! `--execute`; the patch only decides which files and directories they
//! run on, and those paths are checked before they reach a shell.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

use autoreview_schema::{
    Finding, FindingSourceKind, FixCheck, FixCheckKind, FixCheckStatus, FixLabel, FixTestScope, FixVerification,
};

use super::command::{CommandError, ProjectCommand, TestCommand, TestLanguage, check_relative_path, language_for_path, project_command};
use super::repro::{ReproStatus, Reproduction};
use super::runner::{TestOutcome, TestRun};
use super::watch::Stop;
use super::workspace::{elsewhere, place_test};
use super::{ExecutionEnv, Side};
use crate::patch_check::{breaks_syntax, parses_cleanly};
use crate::triage::signals::{is_source_path, is_test_path, is_test_source};

/// Output kept in a check's detail: the end, where errors land.
const DETAIL_BYTES: usize = 2000;

/// The end of a command's output, for a failed check's detail.
pub fn output_tail(output: &str) -> String {
    let trimmed = output.trim_end();
    if trimmed.len() <= DETAIL_BYTES {
        return trimmed.to_string();
    }
    let mut start = trimmed.len() - DETAIL_BYTES;
    while !trimmed.is_char_boundary(start) {
        start += 1;
    }
    format!("...{}", &trimmed[start..])
}

fn check(
    kind: FixCheckKind,
    status: FixCheckStatus,
    command: Option<String>,
    detail: impl Into<String>,
) -> FixCheck {
    FixCheck {
        kind,
        status,
        command,
        detail: detail.into(),
    }
}

fn git(checkout: &Path, args: &[&str]) -> anyhow::Result<std::process::Output> {
    Ok(elsewhere(Command::new("git"))
        .current_dir(checkout)
        .args(["-c", "core.autocrlf=false"])
        .args(args)
        .output()?)
}

/// The paths a patch writes, relative to the checkout (new paths for
/// renames). Refuses absolute paths and `..`.
pub fn patched_paths(checkout: &Path, patch_file: &Path) -> anyhow::Result<Vec<String>> {
    let patch_file = patch_file.to_string_lossy();
    let output = git(checkout, &["apply", "--numstat", "-z", &patch_file])?;
    anyhow::ensure!(
        output.status.success(),
        "cannot read the patch: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    );
    let mut paths = Vec::new();
    // `-z` numstat: "added\tdeleted\tpath\0", or for a rename
    // "added\tdeleted\t\0old\0new\0".
    let text = String::from_utf8(output.stdout)?;
    let mut records = text.split('\0').filter(|record| !record.is_empty());
    while let Some(record) = records.next() {
        let path = match record.splitn(3, '\t').nth(2) {
            Some("") => {
                let _old = records.next();
                records.next().unwrap_or_default().to_string()
            }
            Some(path) => path.to_string(),
            None => anyhow::bail!("unexpected numstat record '{record}'"),
        };
        anyhow::ensure!(
            !path.is_empty()
                && Path::new(&path)
                    .components()
                    .all(|part| matches!(part, std::path::Component::Normal(_))),
            "patch path '{path}' leaves the checkout"
        );
        paths.push(path);
    }
    Ok(paths)
}

/// Why passing tests don't show that a model's `patch` fixes a finding in
/// `finding_path`. Only edits of that file can count, as any other file could
/// decide the result of the tests: their helpers, their settings, or a new
/// file that hides a module. `None` for a patch that can't be read.
fn outside_scope(checkout: &Path, finding_path: &str, patch: &str) -> anyhow::Result<Option<String>> {
    if let Some(why) = unproven_file(checkout, finding_path) {
        return Ok(Some(why));
    }
    let scratch = tempfile::tempdir()?;
    let patch_file = scratch.path().join("suggestion.patch");
    std::fs::write(&patch_file, patch)?;
    let Ok(paths) = patched_paths(checkout, &patch_file) else {
        return Ok(None);
    };
    if let Some(other) = paths.iter().find(|path| *path != finding_path) {
        return Ok(Some(format!("it changes {other}, not only {finding_path}")));
    }
    if paths.len() > 1 {
        return Ok(Some(format!("it names {finding_path} more than once")));
    }
    // Names files that are created, deleted, renamed or get another mode.
    let summary = git(checkout, &["apply", "--summary", &patch_file.to_string_lossy()])?;
    if !summary.status.success() || !summary.stdout.is_empty() {
        return Ok(Some(format!("it does more to {finding_path} than edit it")));
    }
    Ok(None)
}

/// Why no edit of `path` can be proven by tests, if so.
pub(super) fn unproven_file(checkout: &Path, path: &str) -> Option<String> {
    if !is_source_path(path) || is_test_file(path) {
        return Some(format!("{path} is not program code that tests check"));
    }
    (!is_committed_file(checkout, path)).then(|| format!("{path} is not a committed file"))
}

/// Whether `path`, which a model can have written, is a file of the project.
/// Git knows no absolute path, and none that goes through a symbolic link.
pub(super) fn is_committed_file(checkout: &Path, path: &str) -> bool {
    Path::new(path).components().all(|part| matches!(part, std::path::Component::Normal(_)))
        && std::fs::symlink_metadata(checkout.join(path)).is_ok_and(|file| file.is_file())
        && git(checkout, &["ls-files", "--error-unmatch", "--", &format!(":(literal){path}")]).is_ok_and(|listed| listed.status.success())
}

/// Whether `path` is a test's, by its name. A model never changes those.
pub fn is_test_file(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or_default();
    // Python and Ruby look for tests by this start of a name. Elsewhere it
    // means nothing.
    let plain = match name.strip_prefix("test_") {
        Some(rest) if !name.ends_with(".py") && !name.ends_with(".rb") => format!("{}{rest}", &path[..path.len() - name.len()]),
        _ => path.to_string(),
    };
    // Cypress tests, and what Jest and Vitest load before the tests.
    let web = is_source_path(path) && (name.contains(".cy.") || ["jest.setup.", "vitest.setup.", "setupTests."].iter().any(|start| name.starts_with(start)));
    let go = path.split('/').any(|part| part == "testdata");
    is_test_path(path) || is_test_source(&plain) || name == "conftest.py" || name.ends_with("_spec.rb") || web || go
}

/// A patch applied to the scratch checkout, which can be taken back out
/// to compare against the unfixed code.
struct Applied<'a> {
    checkout: &'a Path,
    patch_file: &'a Path,
}

impl Applied<'_> {
    /// Does `work` with the patch taken out. Fails if it can't be put back.
    fn without<T>(&self, work: impl FnOnce() -> anyhow::Result<T>) -> anyhow::Result<anyhow::Result<T>> {
        let result = self.set(false).and_then(|()| work());
        self.set(true)?;
        Ok(result)
    }

    fn set(&self, applied: bool) -> anyhow::Result<()> {
        let patch = self.patch_file.to_string_lossy();
        let args: Vec<&str> = if applied {
            vec!["apply", &patch]
        } else {
            vec!["apply", "-R", &patch]
        };
        let output = git(self.checkout, &args)?;
        anyhow::ensure!(
            output.status.success(),
            "git apply{} failed: {}",
            if applied { "" } else { " -R" },
            String::from_utf8_lossy(&output.stderr).trim()
        );
        Ok(())
    }
}

/// Check 1. Applies the patch to `checkout` and re-parses what it changed. A
/// syntax error that was there before doesn't count.
/// On success the patch stays applied and the changed paths are returned.
fn apply(checkout: &Path, patch_file: &Path) -> (FixCheck, Option<Vec<String>>) {
    let failed = |detail: String| {
        (
            check(FixCheckKind::Applies, FixCheckStatus::Failed, None, detail),
            None,
        )
    };
    let paths = match patched_paths(checkout, patch_file) {
        Ok(paths) if !paths.is_empty() => paths,
        Ok(_) => return failed("the patch changes no file".into()),
        Err(err) => return failed(format!("{err:#}")),
    };
    match git(
        checkout,
        &["apply", "--check", &patch_file.to_string_lossy()],
    ) {
        Ok(output) if output.status.success() => {}
        Ok(output) => return failed(output_tail(&String::from_utf8_lossy(&output.stderr))),
        Err(err) => return failed(format!("{err:#}")),
    }
    let before: Vec<Option<String>> = paths.iter().map(|path| std::fs::read_to_string(checkout.join(path)).ok()).collect();
    if let Err(err) = (Applied {
        checkout,
        patch_file,
    })
    .set(true)
    {
        return failed(format!("{err:#}"));
    }
    for (path, before) in paths.iter().zip(before) {
        let file = checkout.join(path);
        let Ok(content) = std::fs::read_to_string(&file) else {
            continue;
        };
        if breaks_syntax(&file, before.as_deref(), &content) {
            return failed(format!("{path} has a new syntax error"));
        }
    }
    let detail = format!("changes {}", paths.join(", "));
    (
        check(FixCheckKind::Applies, FixCheckStatus::Passed, None, detail),
        Some(paths),
    )
}

/// One command per distinct (directory, command), for the changed paths a
/// command exists for. Paths the shell can't take are skipped.
fn project_commands(
    checkout: &Path,
    paths: &[String],
    kind: ProjectCommand,
    overrides: &std::collections::BTreeMap<String, String>,
) -> Vec<TestCommand> {
    let mut seen = BTreeSet::new();
    let mut commands = Vec::new();
    for path in paths {
        if check_relative_path(path).is_err() {
            continue;
        }
        let Ok(Some(command)) = project_command(checkout, path, kind, overrides) else {
            continue;
        };
        if seen.insert((command.cwd.clone(), command.shell.clone())) {
            commands.push(command);
        }
    }
    commands
}

/// Check 3. Every touched project must compile. One that doesn't compile
/// without the fix either says nothing about it: which errors a compiler
/// reports then, and how many, can change without a new mistake.
fn build(env: &ExecutionEnv, patch_file: &Path, paths: &[String]) -> FixCheck {
    let own = &env.config.fix.build_commands;
    let checkout = first(env).checkout(Side::Head);
    let mut commands = project_commands(checkout, paths, ProjectCommand::Build, own);
    // A command from the config replaces both checks.
    let vet = project_commands(checkout, paths, ProjectCommand::Vet, &Default::default());
    commands.extend(vet.into_iter().filter(|command| !own.contains_key(command.language.key())));
    if commands.is_empty() {
        let detail = "no compile check for these files; set execution.fix.buildCommands";
        return check(FixCheckKind::Builds, FixCheckStatus::Skipped, None, detail);
    }
    let mut built = projects(env, patch_file, &commands, FixCheckKind::Builds);
    // The code of a language without a check could still be broken.
    let lacks_check = |path: &String| matches!(project_command(checkout, path, ProjectCommand::Build, own), Ok(None) | Err(CommandError::UnknownLanguage(_)));
    let unchecked: Vec<&str> = paths.iter().filter(|path| is_source_path(path) && lacks_check(path)).map(String::as_str).collect();
    if built.status == FixCheckStatus::Passed && !unchecked.is_empty() {
        built.status = FixCheckStatus::Skipped;
        built.detail = format!("no compile check for {}", unchecked.join(", "));
    }
    if env.without_submodules.is_some() {
        // The next checks there can need what a command of the project writes.
        let checkout = env.checkout(Side::Head);
        let mut commands = project_commands(checkout, paths, ProjectCommand::Build, own);
        commands.retain(|command| own.contains_key(command.language.key()));
        for command in commands {
            let _ = env.run_command(checkout, &command);
        }
    }
    built
}

/// Where the commands for whole projects run first. With submodules they
/// would also run the tests of those, which can need what isn't installed.
fn first(env: &ExecutionEnv) -> &ExecutionEnv {
    env.without_submodules.as_deref().unwrap_or(env)
}

/// Runs a command of each touched project, which one failure decides. The
/// commands are for the checkout of `first`.
fn projects(env: &ExecutionEnv, patch_file: &Path, commands: &[TestCommand], kind: FixCheckKind) -> FixCheck {
    let (mut passed, mut already_failing, mut unknown) = (Vec::new(), Vec::new(), Vec::new());
    for command in commands {
        let text = command.shown(first(env).checkout(Side::Head));
        match project(env, patch_file, command, kind) {
            Ok(Project::Passed) => passed.push(text),
            Ok(Project::NothingRan) => {}
            Ok(Project::AlreadyFailing) => already_failing.push(text),
            Ok(Project::Failed(output)) => return check(kind, FixCheckStatus::Failed, Some(text), output_tail(&output)),
            Ok(Project::Unknown(why)) => unknown.push(format!("{why}: {text}")),
            Err(err) => unknown.push(format!("could not run: {text}: {err:#}")),
        }
    }
    // Tests of one project show something without those of another. That the
    // code compiles is only true of all.
    let counts = unknown.is_empty() && !passed.is_empty() && (kind != FixCheckKind::Builds || already_failing.is_empty());
    let mut details = unknown;
    if !already_failing.is_empty() {
        let skipped = if counts { "skipped, " } else { "" };
        details.push(format!("{skipped}already failing without the fix: {}", already_failing.join("; ")));
    }
    if passed.is_empty() && details.is_empty() {
        details.push("no tests ran".into());
    }
    let status = if counts { FixCheckStatus::Passed } else { FixCheckStatus::Skipped };
    check(kind, status, (!passed.is_empty()).then(|| passed.join("; ")), details.join("; "))
}

/// What the command of one project showed.
enum Project {
    Passed,
    NothingRan,
    /// It doesn't show whether the fix breaks more.
    AlreadyFailing,
    Failed(String),
    Unknown(String),
}

/// If that shows nothing, it may need the submodules. Cargo's error about a
/// missing file there reads as one about a missing program.
fn project(env: &ExecutionEnv, patch_file: &Path, command: &TestCommand, kind: FixCheckKind) -> anyhow::Result<Project> {
    let result = project_in(first(env), patch_file, command, kind)?;
    if env.without_submodules.is_none() || !matches!(result, Project::AlreadyFailing | Project::Unknown(_)) {
        return Ok(result);
    }
    let project = command.cwd.strip_prefix(first(env).checkout(Side::Head))?;
    let command = TestCommand { cwd: env.checkout(Side::Head).join(project), ..command.clone() };
    let again = project_in(env, patch_file, &command, kind);
    Ok(again.ok().filter(|again| matches!(again, Project::Passed | Project::Failed(_))).unwrap_or(result))
}

/// Runs `command` once more if it was stopped for what it used: the first build
/// can need more than all later ones, and the fix isn't to blame for that. The
/// second run goes on from what is built.
fn run_with_fix(env: &ExecutionEnv, checkout: &Path, command: &TestCommand) -> anyhow::Result<TestRun> {
    let run = env.run_command(checkout, command)?;
    if run.stop.is_some_and(Stop::is_own_use) { env.run_command(checkout, command) } else { Ok(run) }
}

fn project_in(env: &ExecutionEnv, patch_file: &Path, command: &TestCommand, kind: FixCheckKind) -> anyhow::Result<Project> {
    let applied = Applied { checkout: env.checkout(Side::Head), patch_file };
    let fixed = run_with_fix(env, applied.checkout, command)?;
    match fixed.outcome {
        // A build has no tests whose number could matter.
        _ if kind == FixCheckKind::Builds && fixed.exit_code == Some(0) => return Ok(Project::Passed),
        TestOutcome::TimedOut => return Ok(Project::Unknown("timed out; raise execution.runTimeoutSec".into())),
        TestOutcome::MissingTool => return Ok(Project::Unknown("the command's program is not installed".into())),
        // The fix can be the reason. A run without it tells.
        TestOutcome::Killed if fixed.stop.is_none_or(|stop| !stop.is_own_use()) => return Ok(Project::Unknown(fixed.why_killed().unwrap_or_default())),
        TestOutcome::NotRun if kind != FixCheckKind::Builds => return Ok(Project::NothingRan),
        TestOutcome::Passed => return Ok(Project::Passed),
        TestOutcome::NotRun | TestOutcome::Failed | TestOutcome::BuildError | TestOutcome::Killed => {}
    }
    let with_fix = code(command);
    let unfixed = applied.without(|| {
        // The fix can add the package. A command for it then fails without
        // the fix, which doesn't excuse that it fails with it.
        let added = code(command).into_iter().zip(with_fix).any(|(before, after)| before < after);
        anyhow::ensure!(kind != FixCheckKind::Builds || !added, "the fix adds what the command is for");
        env.run_command(applied.checkout, command)
    });
    Ok(match unfixed {
        // The checks after this one would run without the fix.
        Err(err) => Project::Failed(format!("the command changes files of the fix, which could not be put back after a run without it: {err:#}")),
        Ok(Ok(unfixed)) if fails(&unfixed, kind) => Project::AlreadyFailing,
        Ok(Ok(unfixed)) if unfixed.outcome == TestOutcome::Killed => Project::Unknown(format!("without the fix, {}", unfixed.why_killed().unwrap_or_default())),
        Ok(Ok(unfixed)) if fixed.outcome == TestOutcome::Killed && unfixed.outcome == TestOutcome::TimedOut => {
            Project::Unknown(fixed.why_killed().unwrap_or_default())
        }
        Ok(_) => Project::Failed(fixed.output),
    })
}

fn fails(run: &TestRun, kind: FixCheckKind) -> bool {
    match run.outcome {
        TestOutcome::Failed | TestOutcome::BuildError => true,
        TestOutcome::TimedOut | TestOutcome::Killed | TestOutcome::MissingTool => false,
        TestOutcome::Passed | TestOutcome::NotRun => kind == FixCheckKind::Builds && run.exit_code != Some(0),
    }
}

/// What code there is now, in the order it matters to a command.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Code {
    Missing,
    /// Go doesn't build a package that only has tests.
    OnlyTests,
    Present,
}

/// The code in the project of `command` and in each directory it names.
fn code(command: &TestCommand) -> Vec<Code> {
    // `{dir}` is `.` or starts with `./`, and has only these characters.
    let words = command.shell.split(|c: char| !(c.is_ascii_alphanumeric() || "_-./".contains(c)));
    let named = words.filter(|word| *word == "." || word.starts_with("./")).map(|word| command.cwd.join(word));
    if command.language == TestLanguage::Go {
        return named.map(|place| go_package(&place)).collect();
    }
    let places = named.chain([command.cwd.clone()]);
    places.map(|place| if holds_code(&place) { Code::Present } else { Code::Missing }).collect()
}

/// A directory without a Go file of its own is no package, whatever is
/// further down.
fn go_package(place: &Path) -> Code {
    if place.is_file() {
        return Code::Present;
    }
    let names = entries(place).into_iter().filter(|path| path.is_file()).map(|path| path.to_string_lossy().into_owned());
    let (tests, others): (Vec<_>, Vec<_>) = names.filter(|name| name.ends_with(".go")).partition(|name| name.ends_with("_test.go"));
    match (tests.is_empty(), others.is_empty()) {
        (_, false) => Code::Present,
        (false, true) => Code::OnlyTests,
        (true, true) => Code::Missing,
    }
}

/// A file, or a directory with a source file somewhere in it. What a run
/// leaves behind, such as `Cargo.lock` or `__pycache__`, is none.
fn holds_code(place: &Path) -> bool {
    if place.is_file() {
        return true;
    }
    let output = ["node_modules", "target"].map(|name| place.join(name));
    entries(place).iter().filter(|path| !output.contains(path)).any(|path| {
        // Not through a link, which can lead back up.
        path.is_dir() && !path.is_symlink() && holds_code(path) || path.is_file() && language_for_path(&path.to_string_lossy()).is_some()
    })
}

fn entries(place: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(place) else {
        return Vec::new();
    };
    entries.flatten().map(|entry| entry.path()).collect()
}

/// Check 4. The reproduced test must now pass on every run.
fn repro_test(env: &ExecutionEnv, checkout: &Path, finding: &Finding) -> FixCheck {
    let skipped = |detail: &str| {
        check(
            FixCheckKind::ReproTest,
            FixCheckStatus::Skipped,
            None,
            detail,
        )
    };
    let Some(reproduction) = Reproduction::of(finding) else {
        return skipped("the finding has no reproduced test");
    };
    let Some(test) = reproduction
        .test
        .filter(|_| reproduction.status == ReproStatus::Reproduced)
    else {
        return skipped("the finding's test did not reproduce it");
    };
    let _placed = match place_test(checkout, &test.file, &test.code, test.mode) {
        Ok(placed) => placed,
        Err(err) => return skipped(&format!("could not place the test: {err:#}")),
    };
    let runs = env.config.flake_runs.max(1);
    let mut command = None;
    for _ in 0..runs {
        let result = env
            .command(Side::Head, &test.file, &test.name, test.race)
            .map_err(anyhow::Error::from)
            .and_then(|command| {
                let run = run_with_fix(env, checkout, &command)?;
                Ok((command, run))
            });
        let (test_command, run): (TestCommand, TestRun) = match result {
            Ok(pair) => pair,
            Err(err) => return skipped(&format!("could not run the test: {err:#}")),
        };
        let text = test_command.that_ran(&run).shown(checkout);
        match run.outcome {
            TestOutcome::Passed => command = Some(text),
            TestOutcome::Failed | TestOutcome::BuildError => {
                return check(
                    FixCheckKind::ReproTest,
                    FixCheckStatus::Failed,
                    Some(text),
                    output_tail(&run.output),
                );
            }
            TestOutcome::NotRun => {
                return check(
                    FixCheckKind::ReproTest,
                    FixCheckStatus::Skipped,
                    Some(text),
                    "the test did not run, or was skipped",
                );
            }
            TestOutcome::MissingTool => {
                return check(
                    FixCheckKind::ReproTest,
                    FixCheckStatus::Skipped,
                    Some(text),
                    "the test command's program is not installed",
                );
            }
            TestOutcome::TimedOut => {
                return check(
                    FixCheckKind::ReproTest,
                    FixCheckStatus::Skipped,
                    Some(text),
                    "timed out",
                );
            }
            TestOutcome::Killed => {
                // Without the fix, it came to its assertion.
                let is_fault = run.stop.is_some_and(Stop::is_own_use);
                let status = if is_fault { FixCheckStatus::Failed } else { FixCheckStatus::Skipped };
                return check(FixCheckKind::ReproTest, status, Some(text), run.why_killed().unwrap_or_default());
            }
        }
    }
    check(
        FixCheckKind::ReproTest,
        FixCheckStatus::Passed,
        command,
        format!("{} passed {runs} time(s)", test.name),
    )
}

/// Check 5. Each touched package's tests must pass with the fix, unless
/// they also fail without it.
fn existing_tests(env: &ExecutionEnv, patch_file: &Path, paths: &[String]) -> FixCheck {
    let skipped = |detail: &str| check(FixCheckKind::ExistingTests, FixCheckStatus::Skipped, None, detail);
    if env.config.fix.test_scope == FixTestScope::None {
        return skipped("execution.fix.testScope is none");
    }
    let checkout = first(env).checkout(Side::Head);
    let commands = project_commands(checkout, paths, ProjectCommand::PackageTests, &env.config.fix.test_commands);
    if commands.is_empty() {
        return skipped("no test command for these files; set execution.fix.testCommands");
    }
    projects(env, patch_file, &commands, FixCheckKind::ExistingTests)
}

/// A model's fix counts as verified only when the test that reproduced
/// the finding passes, and nothing but the fix can be the reason. Passing
/// existing tests show nothing broke, not that the bug is gone. Otherwise the
/// fix reaches `builds` at most, and only if the compile check passed: some
/// test runners don't check types.
fn cap_untested(verification: &mut FixVerification, in_scope: bool) {
    let passed = |kind| verification.passed(kind);
    if verification.label == FixLabel::Verified && !(in_scope && passed(FixCheckKind::ReproTest)) {
        verification.label = if passed(FixCheckKind::Builds) { FixLabel::Builds } else { FixLabel::Unchecked };
    }
}

/// Commits everything in a scratch checkout.
pub fn commit_all(checkout: &Path) -> anyhow::Result<()> {
    let own = ["-c", "user.name=autoreview", "-c", "user.email=autoreview@localhost", "-c", "commit.gpgsign=false"];
    // It would go on changing `.git` in the background.
    let quiet = ["-c", "maintenance.auto=false", "commit", "-q", "--no-verify", "-m", "autoreview fix check"];
    for args in [vec!["add", "-A"], [&own[..], &quiet[..]].concat()] {
        let output = git(checkout, &args)?;
        anyhow::ensure!(output.status.success(), "git {} failed: {}", args.join(" "), String::from_utf8_lossy(&output.stderr).trim());
    }
    Ok(())
}

/// Runs the check ladder for the `patch` that `finding` came with, on `env`'s
/// head checkout, and the one without submodules, which it leaves patched.
/// `finding_gone` is check 2: it gets a patched checkout and the changed paths.
pub fn check_fix(
    env: &ExecutionEnv,
    finding: &Finding,
    patch: &str,
    rounds: u32,
    finding_gone: &mut dyn FnMut(&Path, &[String]) -> FixCheck,
) -> anyhow::Result<FixVerification> {
    // The patch of a model's finding is the model's too.
    if finding.source.kind == FindingSourceKind::Agent || FixVerification::of(finding).is_some_and(|earlier| earlier.by_model) {
        return check_model_fix(env, finding, patch, rounds, finding_gone);
    }
    run_ladder(env, finding, patch, rounds, None, finding_gone)
}

/// `check_fix` for a patch that a model wrote, whoever found the bug. Tests
/// that pass count for less (`cap_untested`), above all if it is
/// `outside_scope`.
pub(super) fn check_model_fix(
    env: &ExecutionEnv,
    finding: &Finding,
    patch: &str,
    rounds: u32,
    finding_gone: &mut dyn FnMut(&Path, &[String]) -> FixCheck,
) -> anyhow::Result<FixVerification> {
    let outside = outside_scope(env.checkout(Side::Head), &finding.location.path, patch)?;
    let mut verification = run_ladder(env, finding, patch, rounds, outside.as_deref(), finding_gone)?;
    cap_untested(&mut verification, outside.is_none());
    verification.by_model = true;
    Ok(verification)
}

fn run_ladder(
    env: &ExecutionEnv,
    finding: &Finding,
    patch: &str,
    rounds: u32,
    outside: Option<&str>,
    finding_gone: &mut dyn FnMut(&Path, &[String]) -> FixCheck,
) -> anyhow::Result<FixVerification> {
    let scratch = tempfile::tempdir()?;
    let patch_file = scratch.path().join("fix.patch");
    std::fs::write(&patch_file, patch)?;
    let mut checks = Vec::new();
    let finish = |checks: Vec<FixCheck>| Ok(FixVerification::from_checks(checks, rounds));

    let (mut applied, mut paths) = apply(first(env).checkout(Side::Head), &patch_file);
    if paths.is_some() && env.without_submodules.is_some() {
        (applied, paths) = apply(env.checkout(Side::Head), &patch_file);
    }
    if let Some(why) = outside.filter(|_| paths.is_some()) {
        applied.detail += &format!("; passing tests don't count for this patch: {why}");
    }
    let checkout = env.checkout(Side::Head);
    let unparsed = paths.iter().flatten().find(|path| {
        let file = checkout.join(path);
        std::fs::read_to_string(&file).is_ok_and(|content| parses_cleanly(&file, &content) == Some(false))
    });
    let unparsed = unparsed.is_some_and(|path| {
        applied.detail += &format!("; autoreview's parser rejects {path}, as it did before the patch");
        true
    });
    checks.push(applied);
    let Some(paths) = paths else {
        return finish(checks);
    };
    // A fix elsewhere can break the code with the finding, which uses it.
    let mut covered = paths.clone();
    let own = &finding.location.path;
    if !covered.contains(own) && is_committed_file(checkout, own) {
        covered.push(own.clone());
    }

    let first = first(env);
    let head = || git(first.checkout(Side::Head), &["rev-parse", "HEAD"]).map(|output| output.stdout);
    let reviewed = head()?;
    let gone = finding_gone(first.checkout(Side::Head), &paths);
    if env.without_submodules.is_some() && head()? != reviewed {
        // It committed the fix. Tests can ask git what isn't committed.
        let _ = commit_all(env.checkout(Side::Head));
    }
    let stop = gone.status == FixCheckStatus::Failed;
    checks.push(gone);
    if stop {
        return finish(checks);
    }

    let built = build(env, &patch_file, &covered);
    let stop = built.status == FixCheckStatus::Failed;
    checks.push(built);
    if stop {
        return finish(checks);
    }

    let repro = repro_test(env, env.checkout(Side::Head), finding);
    let stop = repro.status == FixCheckStatus::Failed;
    checks.push(repro);
    if stop {
        return finish(checks);
    }

    checks.push(existing_tests(env, &patch_file, &covered));
    let mut verification = FixVerification::from_checks(checks, rounds);
    // Other tests may not load the file, so nothing shows that it is valid.
    if unparsed && verification.label == FixLabel::Verified && ![FixCheckKind::Builds, FixCheckKind::ReproTest].iter().any(|kind| verification.passed(*kind)) {
        verification.label = FixLabel::Unchecked;
    }
    Ok(verification)
}

#[cfg(test)]
mod tests;
