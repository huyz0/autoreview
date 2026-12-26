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

use super::command::{ProjectCommand, TestCommand, TestLanguage, check_relative_path, language_for_path, project_command};
use super::repro::{ReproStatus, Reproduction};
use super::runner::{TestOutcome, TestRun};
use super::workspace::{elsewhere, place_test};
use super::{ExecutionEnv, Side};
use crate::patch_check::parses_cleanly;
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
    numstat_paths(checkout, patch_file, &[])
}

/// Why passing tests don't show that a model's `patch` fixes a finding in
/// `finding_path`: it changes files that could decide the result of tests.
/// `None` for one that keeps to `allowed_files`, or that can't be read.
pub fn outside_scope(checkout: &Path, finding_path: &str, patch: &str) -> anyhow::Result<Option<String>> {
    if !is_plain_code(finding_path) {
        return Ok(Some(format!("{finding_path} is not program code that tests check")));
    }
    let scratch = tempfile::tempdir()?;
    let patch_file = scratch.path().join("suggestion.patch");
    std::fs::write(&patch_file, patch)?;
    let Ok(mut paths) = patched_paths(checkout, &patch_file) else {
        return Ok(None);
    };
    // Git names a renamed file only by its new name, which in reverse is the old one.
    match numstat_paths(checkout, &patch_file, &["--reverse"]) {
        Ok(old) => paths.extend(old),
        Err(err) => return Ok(Some(format!("which files it changes is unclear: {err:#}"))),
    }
    let paths: BTreeSet<&str> = paths.iter().map(String::as_str).collect();
    Ok(allowed_files(checkout, finding_path, paths.into_iter()).err())
}

/// What a model may change: the finding's file, plus at most one more that is
/// committed beside it and holds plain code. The settings of a test runner, or a
/// new file that hides a module, could make any test pass. The error is told
/// to the model.
pub(super) fn allowed_files<'a>(checkout: &Path, finding_path: &str, files: impl Iterator<Item = &'a str>) -> Result<(), String> {
    let directory = Path::new(finding_path).parent();
    let mut others = 0;
    for path in files {
        if is_test_file(path) {
            return Err(format!("{path} is a test file; fix the code, not the tests"));
        }
        if path == finding_path && Path::new(path).components().all(|part| matches!(part, std::path::Component::Normal(_))) {
            continue;
        }
        check_relative_path(path).map_err(|err| format!("{path}: {err}"))?;
        if Path::new(path).parent() != directory {
            return Err(format!("{path} is outside {finding_path}'s directory"));
        }
        if !is_plain_code(path) || named_like_test(path) || !is_committed(checkout, path) {
            return Err(format!("{path} is not an existing file with only program code, by its name"));
        }
        others += 1;
        if others > 1 {
            return Err("only one file besides the finding's file may change".into());
        }
    }
    Ok(())
}

/// Whether `path` is a test's, by its name. A model never changes those.
pub(super) fn is_test_file(path: &str) -> bool {
    is_test_path(path) || is_test_source(path) || path.rsplit('/').next() == Some("conftest.py")
}

/// Reset only brings back what is committed.
fn is_committed(checkout: &Path, path: &str) -> bool {
    git(checkout, &["ls-files", "--error-unmatch", "--", &format!(":(literal){path}")]).is_ok_and(|output| output.status.success())
}

/// Whether a word of the file name says that it is for tests, such as
/// `test.js` or `ClampSpec.scala`. Some program code is named so too, thus
/// this only decides about a file that no finding is in.
fn named_like_test(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or_default();
    let mut words = String::new();
    let mut last = '.';
    for c in name.chars() {
        if !c.is_alphanumeric() || (c.is_uppercase() && last.is_lowercase()) {
            words.push(' ');
        }
        words.push(if c.is_alphanumeric() { c.to_ascii_lowercase() } else { ' ' });
        last = c;
    }
    let script = matches!(language_for_path(path), Some(TestLanguage::JavaScript | TestLanguage::TypeScript));
    if script && name.split('.').next() == Some("setup") {
        return true;
    }
    words.split_whitespace().any(|word| {
        matches!(word, "test" | "tests" | "spec" | "specs" | "e2e" | "cy" | "mock" | "mocks" | "pytest")
            || script && matches!(word, "jest" | "vitest" | "mocha" | "karma" | "jasmine" | "cypress" | "playwright")
    })
}

/// Whether `path` holds code that tests check, by its name, and not also
/// code that sets up a build or the tests.
fn is_plain_code(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or_default().to_lowercase();
    let sets_up = matches!(name.as_str(), "build.rs" | "setup.py" | "noxfile.py" | "sitecustomize.py" | "usercustomize.py")
        || [".config.", ".conf.", ".setup.", ".workspace."].iter().any(|part| name.contains(part))
        || ["setuptests.", "setup-tests.", "globalsetup.", "global-setup."].iter().any(|start| name.starts_with(start))
        || [".kts", ".sbt", ".gemspec", ".rake", ".exs"].iter().any(|end| name.ends_with(end))
        || name.starts_with('.');
    is_source_path(path) && !is_test_file(path) && !sets_up
}

fn numstat_paths(checkout: &Path, patch_file: &Path, options: &[&str]) -> anyhow::Result<Vec<String>> {
    let patch_file = patch_file.to_string_lossy();
    let output = git(checkout, &[&["apply", "--numstat", "-z"], options, &[&patch_file]].concat())?;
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

/// Check 1. Applies the patch to `checkout` and re-parses what it changed.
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
    if let Err(err) = (Applied {
        checkout,
        patch_file,
    })
    .set(true)
    {
        return failed(format!("{err:#}"));
    }
    for path in &paths {
        let file = checkout.join(path);
        let Ok(content) = std::fs::read_to_string(&file) else {
            continue;
        };
        if parses_cleanly(&file, &content) == Some(false) {
            return failed(format!("{path} no longer parses"));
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
    let built = projects(env, patch_file, &commands, FixCheckKind::Builds);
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
    Unknown(&'static str),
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

fn project_in(env: &ExecutionEnv, patch_file: &Path, command: &TestCommand, kind: FixCheckKind) -> anyhow::Result<Project> {
    let applied = Applied { checkout: env.checkout(Side::Head), patch_file };
    let fixed = env.run_command(applied.checkout, command)?;
    match fixed.outcome {
        // A build has no tests whose number could matter.
        _ if kind == FixCheckKind::Builds && fixed.exit_code == Some(0) => return Ok(Project::Passed),
        TestOutcome::TimedOut => return Ok(Project::Unknown("timed out; raise execution.runTimeoutSec")),
        TestOutcome::MissingTool => return Ok(Project::Unknown("the command's program is not installed")),
        TestOutcome::NotRun if kind != FixCheckKind::Builds => return Ok(Project::NothingRan),
        TestOutcome::Passed => return Ok(Project::Passed),
        TestOutcome::NotRun | TestOutcome::Failed | TestOutcome::BuildError => {}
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
        Ok(_) => Project::Failed(fixed.output),
    })
}

fn fails(run: &TestRun, kind: FixCheckKind) -> bool {
    match run.outcome {
        TestOutcome::Failed | TestOutcome::BuildError => true,
        TestOutcome::TimedOut | TestOutcome::MissingTool => false,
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
                let run = env.run_command(checkout, &command)?;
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
                    "the test filter matched no test",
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
/// the finding passes: passing existing tests show nothing broke, not that
/// the bug is gone. Without a repro test the fix reaches `builds` at most,
/// and only if the compile check passed: some test runners don't check types.
pub(super) fn cap_untested(mut verification: FixVerification) -> FixVerification {
    let passed = |kind| verification.passed(kind);
    if verification.label == FixLabel::Verified && !passed(FixCheckKind::ReproTest) {
        verification.label = if passed(FixCheckKind::Builds) { FixLabel::Builds } else { FixLabel::Unchecked };
    }
    verification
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

/// Runs the check ladder for `patch` on `env`'s head checkout, and the one
/// without submodules, which it leaves patched. `finding_gone` is check 2:
/// it gets a patched checkout and the changed paths. The patch of a model's
/// finding is the model's too, so `cap_untested` holds for it, and one that is
/// `outside_scope` ends as `unchecked` at best.
pub fn check_fix(
    env: &ExecutionEnv,
    finding: &Finding,
    patch: &str,
    rounds: u32,
    finding_gone: &mut dyn FnMut(&Path, &[String]) -> FixCheck,
) -> anyhow::Result<FixVerification> {
    let scratch = tempfile::tempdir()?;
    let patch_file = scratch.path().join("fix.patch");
    std::fs::write(&patch_file, patch)?;
    let mut checks = Vec::new();
    let from_model = finding.source.kind == FindingSourceKind::Agent;
    let outside = if from_model { outside_scope(env.checkout(Side::Head), &finding.location.path, patch)? } else { None };
    let finish = |checks: Vec<FixCheck>| {
        let mut verification = FixVerification::from_checks(checks, rounds);
        if from_model {
            verification = cap_untested(verification);
        }
        if outside.is_some() && verification.label != FixLabel::Rejected {
            verification.label = FixLabel::Unchecked;
        }
        Ok(verification)
    };

    let (mut applied, mut paths) = apply(first(env).checkout(Side::Head), &patch_file);
    if paths.is_some() && env.without_submodules.is_some() {
        (applied, paths) = apply(env.checkout(Side::Head), &patch_file);
    }
    if let Some(why) = outside.as_ref().filter(|_| paths.is_some()) {
        applied.detail += &format!("; passing tests don't count for this patch: {why}");
    }
    checks.push(applied);
    let Some(paths) = paths else {
        return finish(checks);
    };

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

    let built = build(env, &patch_file, &paths);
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

    checks.push(existing_tests(env, &patch_file, &paths));
    finish(checks)
}

#[cfg(test)]
mod tests;
