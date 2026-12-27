//! Runs the fix check ladder (`autoreview_core::execution::fix`) for a
//! finding from a saved report: a scratch checkout of the reviewed head,
//! the trusted execution settings, and check 2, "finding gone", which
//! re-runs autoreview's static review on the patched commit.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::{Path, PathBuf};
use std::process::Command;

use autoreview_core::execution::fix::{check_fix, commit_all, output_tail};
use autoreview_core::execution::fixer::reset;
use autoreview_core::execution::packages::Packages;
use autoreview_core::execution::python::Python;
use autoreview_core::execution::repro::is_reproduced;
use autoreview_core::execution::setup::Setups;
use autoreview_core::execution::workspace::{elsewhere, submodules};
use autoreview_core::execution::{self, ExecutionEnv, SandboxKind};
use autoreview_schema::{
    ExecutionConfig, Finding, FindingSourceKind, FixCheck, FixCheckKind, FixCheckStatus, FixVerification,
    ReviewReport, ReviewTarget, SandboxMode,
};

use super::execution_settings::load_execution;
use super::revision::{checkout_snapshot, checkout_to_run, git_path_value, keep_common_submodules, merge_base, missing_submodules, Runnable};

/// Lines away from the original finding that still count as "the same
/// place" when the rule fires again after the fix moved code around.
const SAME_PLACE_LINES: u32 = 3;

/// The reviewed commits for a saved report: the merge base and head.
pub(crate) fn reviewed_commits(
    repo: &Path,
    target: &ReviewTarget,
) -> anyhow::Result<(String, String)> {
    let (base, head) = match &target.commits {
        Some(commits) => (commits.base.clone(), commits.head.clone()),
        None => (
            git_path_value(
                repo,
                &[
                    "rev-parse",
                    "--verify",
                    &format!("{}^{{commit}}", target.base_ref),
                ],
            )?,
            git_path_value(
                repo,
                &[
                    "rev-parse",
                    "--verify",
                    &format!("{}^{{commit}}", target.head_ref),
                ],
            )?,
        ),
    };
    Ok((merge_base(repo, &base, &head)?, head))
}

/// What `check` needs besides the finding and its patch.
pub(crate) struct CheckContext<'a> {
    pub repo: &'a Path,
    pub target: &'a ReviewTarget,
    /// Every finding of the report the finding came from, so the fix is
    /// not blamed for findings that were already there.
    pub report_findings: &'a [Finding],
    /// `--sandbox`, overriding `execution.sandbox`.
    pub sandbox: Option<SandboxMode>,
    pub untrusted: bool,
}

/// A scratch checkout of the reviewed head with the trusted execution
/// settings. The temp dirs go when this is dropped.
pub(crate) struct Scratch {
    pub env: ExecutionEnv,
    pub merge_base: String,
    pub head: String,
    _dirs: Vec<tempfile::TempDir>,
}

/// Makes the scratch checkout and picks the sandbox for `context`.
pub(crate) fn scratch(context: &CheckContext<'_>) -> anyhow::Result<Scratch> {
    let (merge_base, head) = reviewed_commits(context.repo, context.target)?;
    let (config, source) = load_execution(context.repo, &merge_base, &head)?;
    let wanted = context.sandbox.unwrap_or(config.sandbox);
    let sandbox = if wanted == SandboxMode::None {
        SandboxKind::None
    } else {
        execution::detect_sandbox()
    };
    anyhow::ensure!(
        sandbox != SandboxKind::None || wanted == SandboxMode::None || context.untrusted,
        "neither bwrap nor unshare works here, so the fix can't be built or tested in a sandbox. \
         Install bubblewrap, pass --untrusted, or pass --sandbox none if this already runs in a sandbox."
    );
    println!("  settings: {source}; sandbox: {}", sandbox.label());
    let Runnable { checkout, missing } = checkout_to_run(context.repo, &head)?;
    if let Some(note) = missing_submodules(&missing) {
        println!("  [note] {note}");
    }
    let cache = tempfile::tempdir()?;
    let mut env = environment(context.repo, &[checkout.path()], cache.path(), sandbox, config, &mut warn);
    let mut dirs = vec![checkout, cache];
    dirs.extend(add_without_submodules(&mut env, context.repo, &head)?);
    Ok(Scratch {
        env,
        merge_base,
        head,
        _dirs: dirs,
    })
}

/// What tests can't have as they should, and why.
pub(super) enum Lack {
    Packages(String),
    PythonImports(String),
}

pub(super) fn warn(lack: Lack) {
    match lack {
        Lack::Packages(why) => eprintln!("  [warn] npm packages are not available to tests: {why}"),
        Lack::PythonImports(why) => eprintln!("  [warn] Python tests may import from your working tree: {why}"),
    }
}

/// For running tests on the merge base and the head. What one of the two lacks,
/// such as a submodule, the other goes without too, so the head alone tells
/// more about a fix. The directories have to stay as long as the environment.
pub(super) fn both_sides(
    repo: &Path,
    [merge_base, head]: [&str; 2],
    sandbox: SandboxKind,
    config: ExecutionConfig,
    lacks: &mut dyn FnMut(Lack),
) -> anyhow::Result<(ExecutionEnv, Vec<tempfile::TempDir>)> {
    let base = checkout_to_run(repo, merge_base)?;
    let head = checkout_to_run(repo, head)?;
    keep_common_submodules(&base, &head)?;
    let missing: BTreeSet<_> = base.missing.into_iter().chain(head.missing).collect();
    if let Some(note) = missing_submodules(&Vec::from_iter(missing)) {
        println!("  [note] {note}");
    }
    let cache = tempfile::tempdir()?;
    let env = environment(repo, &[base.checkout.path(), head.checkout.path()], cache.path(), sandbox, config, lacks);
    Ok((env, vec![base.checkout, head.checkout, cache]))
}

/// Runs code of `repo` in `checkouts`: the base and the head, or one for both.
/// A lack is no reason to stop, as only some tests need what is missing.
fn environment(repo: &Path, checkouts: &[&Path], cache: &Path, sandbox: SandboxKind, config: ExecutionConfig, lacks: &mut dyn FnMut(Lack)) -> ExecutionEnv {
    let mut packages = Packages::default();
    let mut link = |checkout: &&Path| packages.link(repo, checkout, sandbox, &config);
    if let Err(err) = checkouts.iter().try_for_each(&mut link) {
        lacks(Lack::Packages(format!("{err:#}")));
    }
    let python = Python::new(repo, checkouts).map_err(|err| lacks(Lack::PythonImports(format!("{err:#}")))).ok();
    ExecutionEnv {
        base: checkouts[0].to_path_buf(),
        head: checkouts[checkouts.len() - 1].to_path_buf(),
        cache: cache.to_path_buf(),
        sandbox,
        config,
        copies: Default::default(),
        without_submodules: None,
        packages,
        python,
    }
}

/// Sets `without_submodules` of `env` if there are any, for checking fixes.
/// `head` is the commit of its head checkout. The directory that this
/// returns has to stay as long as `env`.
pub(super) fn add_without_submodules(env: &mut ExecutionEnv, repo: &Path, head: &str) -> anyhow::Result<Option<tempfile::TempDir>> {
    if !submodules(&env.head)?.iter().any(|submodule| submodule.present) {
        return Ok(None);
    }
    let checkout = checkout_snapshot(repo, head)?;
    let without = environment(repo, &[checkout.path()], &env.cache, env.sandbox, env.config.clone(), &mut warn);
    env.without_submodules = Some(Box::new(without));
    Ok(Some(checkout))
}

impl Scratch {
    /// Builds the tests of the project if one of them has to run for `finding`.
    /// The first build can take longer than a run of a test may.
    pub(crate) fn build_tests(&self, finding: &Finding) -> anyhow::Result<()> {
        if !is_reproduced(finding) {
            return Ok(());
        }
        println!("  preparing the project's tests...");
        // A problem shows again when the test runs.
        Setups::new(&self.env).problem(&self.env, &finding.location.path);
        reset(&self.env, &self.head)
    }

    /// Check 2 for `finding`: re-runs the static review on the patched
    /// checkout and compares it with `report_findings`.
    pub(crate) fn gone_check<'a>(
        &'a self,
        finding: &'a Finding,
        report_findings: &'a [Finding],
    ) -> impl FnMut(&Path, &[String]) -> FixCheck + 'a {
        move |patched: &Path, _paths: &[String]| {
            finding_gone(patched, &self.merge_base, finding, report_findings)
        }
    }
}

/// Checks `patch` for `finding` and returns what the checks showed.
pub(crate) fn check(
    context: &CheckContext<'_>,
    finding: &Finding,
    patch: &str,
    rounds: u32,
) -> anyhow::Result<FixVerification> {
    let scratch = scratch(context)?;
    scratch.build_tests(finding)?;
    let mut gone = scratch.gone_check(finding, context.report_findings);
    check_fix(&scratch.env, finding, patch, rounds, &mut gone)
}

fn failed(detail: String) -> FixCheck {
    FixCheck {
        kind: FixCheckKind::FindingGone,
        status: FixCheckStatus::Failed,
        command: None,
        detail,
    }
}

fn skipped(detail: String) -> FixCheck {
    FixCheck {
        kind: FixCheckKind::FindingGone,
        status: FixCheckStatus::Skipped,
        command: None,
        detail,
    }
}

fn snapshot_git(dir: &Path, args: &[&str]) -> anyhow::Result<String> {
    let output = elsewhere(Command::new("git"))
        .current_dir(dir)
        .args(args)
        .output()?;
    anyhow::ensure!(
        output.status.success(),
        "git {} failed: {}",
        args.join(" "),
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(String::from_utf8(output.stdout)?.trim().to_string())
}

/// The fix, which `finding_gone` committed.
fn diff_of_fix(patched: &Path) -> anyhow::Result<String> {
    snapshot_git(patched, &["diff", "-U0", "--no-color", "--no-ext-diff", "--no-textconv", "--src-prefix=a/", "--dst-prefix=b/", "HEAD~1", "HEAD"])
}

/// New-side line numbers each file gained in `HEAD~1..HEAD`.
pub(crate) fn added_lines(diff: &str) -> BTreeMap<String, BTreeSet<u32>> {
    let mut added: BTreeMap<String, BTreeSet<u32>> = BTreeMap::new();
    let mut path: Option<String> = None;
    let mut line = 0u32;
    for text in diff.lines() {
        if let Some(rest) = text.strip_prefix("+++ ") {
            // Git ends a name that has a space with a tab.
            path = rest.trim_end_matches('\t').strip_prefix("b/").map(str::to_string);
        } else if let Some(hunk) = text.strip_prefix("@@ ") {
            // @@ -a,b +c,d @@
            line = hunk
                .split_whitespace()
                .find_map(|part| part.strip_prefix('+'))
                .and_then(|range| range.split(',').next())
                .and_then(|start| start.parse().ok())
                .unwrap_or(0);
        } else if text.starts_with('+') {
            if let Some(path) = &path {
                added.entry(path.clone()).or_default().insert(line);
            }
            line += 1;
        } else if text.starts_with(' ') || text.is_empty() {
            line += 1;
        }
    }
    added
}

/// Whether `after` is the original finding firing again.
fn same_finding(original: &Finding, after: &Finding) -> bool {
    let rule = original.source.rule_id.as_deref();
    rule.is_some()
        && after.source.rule_id.as_deref() == rule
        && after.location.path == original.location.path
        && (after.fingerprints.primary == original.fingerprints.primary
            || after
                .location
                .range
                .start_line
                .abs_diff(original.location.range.start_line)
                <= SAME_PLACE_LINES)
}

fn describe(finding: &Finding) -> String {
    format!(
        "{} at {}:{}: {}",
        finding
            .source
            .rule_id
            .as_deref()
            .unwrap_or(&finding.source.tool),
        finding.location.path,
        finding.location.range.start_line,
        finding.title
    )
}

/// Compares the static review of the patched commit with the original
/// report: the finding's rule must not fire at its place again, and no
/// finding the report didn't have may sit on a line the fix wrote.
pub(crate) fn compare(
    original: &Finding,
    report_findings: &[Finding],
    after: &[Finding],
    added: &BTreeMap<String, BTreeSet<u32>>,
) -> FixCheck {
    let static_finding =
        original.source.kind != FindingSourceKind::Agent && original.source.rule_id.is_some();
    if static_finding {
        if let Some(again) = after.iter().find(|after| same_finding(original, after)) {
            return failed(format!("the rule still fires: {}", describe(again)));
        }
    }
    let known: HashSet<&str> = report_findings
        .iter()
        .map(|finding| finding.fingerprints.primary.as_str())
        .collect();
    let new: Vec<String> = after
        .iter()
        .filter(|finding| !known.contains(finding.fingerprints.primary.as_str()))
        .filter(|finding| {
            added
                .get(&finding.location.path)
                .is_some_and(|lines| lines.contains(&finding.location.range.start_line))
        })
        .take(5)
        .map(describe)
        .collect();
    if !new.is_empty() {
        return failed(format!("the fix adds static findings:\n{}", new.join("\n")));
    }
    let detail = if static_finding {
        format!(
            "{} no longer fires there; no new static findings",
            original.source.rule_id.as_deref().unwrap_or_default()
        )
    } else {
        "no new static findings (a model finding has no rule to re-run)".to_string()
    };
    FixCheck {
        kind: FixCheckKind::FindingGone,
        status: FixCheckStatus::Passed,
        command: None,
        detail,
    }
}

/// Check 2: commits the patched checkout and runs `autoreview diff
/// --static-only` on it, as a child process with its own cache directory
/// so the scratch run never lands in the repository's review history.
pub(crate) fn finding_gone(
    patched: &Path,
    merge_base: &str,
    original: &Finding,
    report_findings: &[Finding],
) -> FixCheck {
    let run = || -> anyhow::Result<FixCheck> {
        commit_all(patched)?;
        let commit = snapshot_git(patched, &["rev-parse", "HEAD"])?;
        let diff = diff_of_fix(patched)?;
        let scratch = tempfile::tempdir()?;
        let report_path: PathBuf = scratch.path().join("report.json");
        let exe = std::env::current_exe()?;
        let output = elsewhere(Command::new(exe))
            .current_dir(patched)
            .env("XDG_CACHE_HOME", scratch.path().join("cache"))
            .args([
                "diff",
                "--static-only",
                "--no-finding-details",
                "--base",
                merge_base,
                "--head",
                &commit,
                "--report-json",
            ])
            .arg(&report_path)
            .output()?;
        let Ok(bytes) = std::fs::read(&report_path) else {
            return Ok(skipped(format!(
                "the static review of the fix wrote no report: {}",
                output_tail(&String::from_utf8_lossy(&output.stderr))
            )));
        };
        let report: ReviewReport = serde_json::from_slice(&bytes)?;
        Ok(compare(
            original,
            report_findings,
            &report.findings,
            &added_lines(&diff),
        ))
    };
    match run() {
        Ok(check) => FixCheck {
            command: Some("autoreview diff --static-only".into()),
            ..check
        },
        Err(err) => skipped(format!("could not re-run the static review: {err:#}")),
    }
}

/// Prints one line per check, with a failure's detail indented under it.
pub(crate) fn print_verification(verification: &FixVerification) {
    for check in &verification.checks {
        let (mark, name) = (
            match check.status {
                FixCheckStatus::Passed => "✓",
                FixCheckStatus::Failed => "✗",
                FixCheckStatus::Skipped => "·",
            },
            check.kind.label(),
        );
        let summary = match (&check.command, check.status) {
            (_, FixCheckStatus::Skipped) => format!("skipped: {}", check.detail),
            (Some(command), _) => command.clone(),
            (None, _) => check.detail.clone(),
        };
        println!(
            "  {mark} {name:<15} {}",
            summary.lines().next().unwrap_or_default()
        );
        if check.status == FixCheckStatus::Failed {
            // Without a command, the summary already showed the first line.
            let skip = usize::from(check.command.is_none());
            for line in check.detail.lines().skip(skip).take(20) {
                println!("      {line}");
            }
        }
    }
    println!("  label: {}", verification.label.as_str());
}

#[cfg(test)]
mod tests {
    use super::*;
    use autoreview_schema::{
        FindingFingerprints, FindingSource, Location, LocationRange, Severity, Side,
    };

    fn finding(
        rule: Option<&str>,
        kind: FindingSourceKind,
        path: &str,
        line: u32,
        fingerprint: &str,
    ) -> Finding {
        Finding {
            id: fingerprint.into(),
            fingerprints: FindingFingerprints {
                primary: fingerprint.into(),
                secondary: None,
            },
            source: FindingSource {
                kind,
                tool: "ast-grep".into(),
                rule_id: rule.map(str::to_string),
                aspect: None,
                backend: None,
            },
            category: "bug".into(),
            severity: Severity::Medium,
            confidence: 1.0,
            title: "t".into(),
            message: "m".into(),
            location: Location {
                path: path.into(),
                range: LocationRange {
                    start_line: line,
                    ..Default::default()
                },
                snippet: String::new(),
                side: Side::New,
            },
            related_locations: None,
            suggestion: None,
            tags: None,
            meta: None,
        }
    }

    #[test]
    fn reads_added_lines_from_a_zero_context_diff() {
        let diff = "diff --git a/a.go b/a.go\n--- a/a.go\n+++ b/a.go\n@@ -4 +4,2 @@\n-x\n+y\n+z\n@@ -9,0 +11,3 @@\n+w\n\n+w\n";
        let added = added_lines(diff);
        assert_eq!(added["a.go"], BTreeSet::from([4, 5, 11, 13]));
    }

    /// Whatever settings the user has.
    #[test]
    fn reads_added_lines_of_any_file_name() {
        let repo = autoreview_test_support::init_repo_with_diff(&[("a b.go", "a\n"), ("ü.go", "a\n")], &[("a b.go", "a\nb\n"), ("ü.go", "a\nb\n")], "two");
        for setting in [["diff.noprefix", "true"], ["diff.external", "false"], ["core.quotePath", "true"], ["color.ui", "always"]] {
            assert!(Command::new("git").arg("config").args(setting).current_dir(repo.path()).status().unwrap().success());
        }
        let added = added_lines(&diff_of_fix(repo.path()).unwrap());
        assert_eq!(added, BTreeMap::from([("a b.go".into(), BTreeSet::from([2])), ("ü.go".into(), BTreeSet::from([2]))]));
    }

    #[test]
    fn a_static_finding_must_stop_firing_near_its_old_place() {
        let original = finding(
            Some("go-exit"),
            FindingSourceKind::Analyzer,
            "a.go",
            10,
            "fp1",
        );
        let moved = finding(
            Some("go-exit"),
            FindingSourceKind::Analyzer,
            "a.go",
            12,
            "fp2",
        );
        let elsewhere = finding(
            Some("go-exit"),
            FindingSourceKind::Analyzer,
            "a.go",
            40,
            "fp3",
        );
        let added = BTreeMap::new();
        let report = [original.clone()];
        assert_eq!(
            compare(&original, &report, &[moved], &added).status,
            FixCheckStatus::Failed
        );
        assert_eq!(
            compare(&original, &report, &[elsewhere], &added).status,
            FixCheckStatus::Passed
        );
    }

    #[test]
    fn a_new_finding_on_a_line_the_fix_wrote_fails_the_check() {
        let original = finding(None, FindingSourceKind::Agent, "a.go", 10, "fp1");
        let known = finding(Some("r1"), FindingSourceKind::Analyzer, "a.go", 10, "known");
        let fresh = finding(Some("r2"), FindingSourceKind::Analyzer, "a.go", 11, "fresh");
        let untouched = finding(Some("r3"), FindingSourceKind::Analyzer, "a.go", 30, "old");
        let added = BTreeMap::from([("a.go".to_string(), BTreeSet::from([10, 11]))]);
        let report = [original.clone(), known.clone()];
        let check = compare(
            &original,
            &report,
            &[known.clone(), untouched.clone()],
            &added,
        );
        assert_eq!(check.status, FixCheckStatus::Passed, "{}", check.detail);
        let check = compare(&original, &report, &[known, fresh, untouched], &added);
        assert_eq!(check.status, FixCheckStatus::Failed);
        assert!(check.detail.contains("r2 at a.go:11"), "{}", check.detail);
    }
}
