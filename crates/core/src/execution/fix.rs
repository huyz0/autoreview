//! Checked fixes: a suggested patch is applied to a scratch checkout of the
//! reviewed head and run before it is offered. The checks run in order and
//! stop at the first failure:
//!
//! 1. applies — the patch applies and every changed file still parses;
//! 2. finding gone — supplied by the caller, which can re-run the review;
//! 3. builds — a compile check of each touched project, skipped for one
//!    that doesn't build without the fix either;
//! 4. repro test — the test that reproduced the finding now passes;
//! 5. existing tests — the touched packages' tests still pass (a package
//!    whose tests also fail without the fix is skipped, not held against it).
//!
//! The commands come from trusted config or the built-in defaults, as for
//! `--execute`; the patch only decides which files and directories they
//! run on, and those paths are checked before they reach a shell.

use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;

use autoreview_schema::{
    Finding, FixCheck, FixCheckKind, FixCheckStatus, FixTestScope, FixVerification,
};

use super::command::{ProjectCommand, TestCommand, check_relative_path, project_command};
use super::repro::{ReproStatus, Reproduction};
use super::runner::{TestOutcome, TestRun};
use super::workspace::{elsewhere, place_test};
use super::{ExecutionEnv, Side};
use crate::patch_check::parses_cleanly;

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
    let output = git(
        checkout,
        &["apply", "--numstat", "-z", &patch_file.to_string_lossy()],
    )?;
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

fn shown(checkout: &Path, command: &TestCommand) -> String {
    let dir = command.cwd.strip_prefix(checkout).unwrap_or(&command.cwd);
    if dir.as_os_str().is_empty() {
        command.shell.clone()
    } else {
        format!("(cd {} && {})", dir.display(), command.shell)
    }
}

/// Check 3. Every touched project's compile check must exit 0, unless it
/// also fails without the fix: files that are not in git can be missing.
fn build(env: &ExecutionEnv, checkout: &Path, patch_file: &Path, paths: &[String]) -> FixCheck {
    let commands = project_commands(
        checkout,
        paths,
        ProjectCommand::Build,
        &env.config.fix.build_commands,
    );
    if commands.is_empty() {
        return check(
            FixCheckKind::Builds,
            FixCheckStatus::Skipped,
            None,
            "no compile check for these files; set execution.fix.buildCommands",
        );
    }
    let mut ran = Vec::new();
    for command in &commands {
        let text = shown(checkout, command);
        match env.run_command(checkout, command) {
            Ok(run) if run.exit_code == Some(0) => ran.push(text),
            Ok(run) if run.outcome == TestOutcome::TimedOut => {
                return check(
                    FixCheckKind::Builds,
                    FixCheckStatus::Skipped,
                    Some(text),
                    "timed out; raise execution.runTimeoutSec",
                );
            }
            Ok(run) if run.outcome == TestOutcome::MissingTool => {
                return check(
                    FixCheckKind::Builds,
                    FixCheckStatus::Skipped,
                    Some(text),
                    "the build command's program is not installed",
                );
            }
            Ok(run) => {
                let (status, detail) = match fails_without_fix(env, &Applied { checkout, patch_file }, command) {
                    Ok(true) => (FixCheckStatus::Skipped, "already failing without the fix".into()),
                    Ok(false) => (FixCheckStatus::Failed, output_tail(&run.output)),
                    Err(err) => (FixCheckStatus::Failed, format!("could not re-apply the fix: {err:#}")),
                };
                return check(FixCheckKind::Builds, status, Some(text), detail);
            }
            Err(err) => {
                return check(
                    FixCheckKind::Builds,
                    FixCheckStatus::Skipped,
                    Some(text),
                    format!("could not run: {err:#}"),
                );
            }
        }
    }
    check(
        FixCheckKind::Builds,
        FixCheckStatus::Passed,
        Some(ran.join("; ")),
        "",
    )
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
        let text = shown(checkout, &test_command);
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

/// Whether `command` also fails with the fix taken back out. The fix is
/// re-applied either way.
fn fails_without_fix(
    env: &ExecutionEnv,
    applied: &Applied<'_>,
    command: &TestCommand,
) -> anyhow::Result<bool> {
    let unfixed = applied
        .set(false)
        .and_then(|()| env.run_command(applied.checkout, command));
    applied.set(true)?;
    Ok(unfixed.is_ok_and(|run| {
        matches!(
            run.outcome,
            TestOutcome::Failed | TestOutcome::BuildError | TestOutcome::TimedOut
        )
    }))
}

/// What the package test runs showed, before they become a check.
#[derive(Default)]
struct PackageRuns {
    passed: Vec<String>,
    already_failing: Vec<String>,
}

impl PackageRuns {
    fn into_check(self) -> FixCheck {
        let already = self.already_failing.join("; ");
        if self.passed.is_empty() {
            let detail = if already.is_empty() {
                "no tests ran".to_string()
            } else {
                format!("already failing without the fix: {already}")
            };
            return check(
                FixCheckKind::ExistingTests,
                FixCheckStatus::Skipped,
                None,
                detail,
            );
        }
        let detail = if already.is_empty() {
            String::new()
        } else {
            format!("skipped, already failing without the fix: {already}")
        };
        check(
            FixCheckKind::ExistingTests,
            FixCheckStatus::Passed,
            Some(self.passed.join("; ")),
            detail,
        )
    }
}

/// Check 5. Each touched package's tests must pass with the fix, unless
/// they also fail without it.
fn existing_tests(
    env: &ExecutionEnv,
    checkout: &Path,
    patch_file: &Path,
    paths: &[String],
) -> FixCheck {
    let skipped = |command, detail: String| {
        check(
            FixCheckKind::ExistingTests,
            FixCheckStatus::Skipped,
            command,
            detail,
        )
    };
    let failed = |command, detail: String| {
        check(
            FixCheckKind::ExistingTests,
            FixCheckStatus::Failed,
            Some(command),
            detail,
        )
    };
    if env.config.fix.test_scope == FixTestScope::None {
        return skipped(None, "execution.fix.testScope is none".into());
    }
    let commands = project_commands(
        checkout,
        paths,
        ProjectCommand::PackageTests,
        &env.config.fix.test_commands,
    );
    if commands.is_empty() {
        return skipped(
            None,
            "no test command for these files; set execution.fix.testCommands".into(),
        );
    }
    let applied = Applied {
        checkout,
        patch_file,
    };
    let mut runs = PackageRuns::default();
    for command in &commands {
        let text = shown(checkout, command);
        let run = match env.run_command(checkout, command) {
            Ok(run) => run,
            Err(err) => return skipped(Some(text), format!("could not run: {err:#}")),
        };
        match run.outcome {
            TestOutcome::Passed => runs.passed.push(text),
            TestOutcome::NotRun => {}
            TestOutcome::MissingTool => {
                return skipped(Some(text), "the test command's program is not installed".into());
            }
            TestOutcome::TimedOut => {
                return skipped(
                    Some(text),
                    "timed out; raise execution.runTimeoutSec".into(),
                );
            }
            TestOutcome::Failed | TestOutcome::BuildError => {
                match fails_without_fix(env, &applied, command) {
                    Ok(true) => runs.already_failing.push(text),
                    Ok(false) => return failed(text, output_tail(&run.output)),
                    Err(err) => {
                        return failed(text, format!("could not re-apply the fix: {err:#}"));
                    }
                }
            }
        }
    }
    runs.into_check()
}

/// Runs the check ladder for `patch` on `env`'s head checkout, which it
/// leaves patched. `finding_gone` is check 2: it gets the patched checkout
/// and the changed paths.
pub fn check_fix(
    env: &ExecutionEnv,
    finding: &Finding,
    patch: &str,
    rounds: u32,
    finding_gone: &mut dyn FnMut(&Path, &[String]) -> FixCheck,
) -> anyhow::Result<FixVerification> {
    let checkout = env.checkout(Side::Head);
    let scratch = tempfile::tempdir()?;
    let patch_file = scratch.path().join("fix.patch");
    std::fs::write(&patch_file, patch)?;
    let mut checks = Vec::new();
    let finish = |checks: Vec<FixCheck>| Ok(FixVerification::from_checks(checks, rounds));

    let (applied, paths) = apply(checkout, &patch_file);
    checks.push(applied);
    let Some(paths) = paths else {
        return finish(checks);
    };

    let gone = finding_gone(checkout, &paths);
    let stop = gone.status == FixCheckStatus::Failed;
    checks.push(gone);
    if stop {
        return finish(checks);
    }

    let built = build(env, checkout, &patch_file, &paths);
    let stop = built.status == FixCheckStatus::Failed;
    checks.push(built);
    if stop {
        return finish(checks);
    }

    let repro = repro_test(env, checkout, finding);
    let stop = repro.status == FixCheckStatus::Failed;
    checks.push(repro);
    if stop {
        return finish(checks);
    }

    checks.push(existing_tests(env, checkout, &patch_file, &paths));
    finish(checks)
}

#[cfg(test)]
mod tests;
