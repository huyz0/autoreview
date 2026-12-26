//! `--execute`: throwaway tests run on scratch checkouts of the merge base
//! and head. `repro` writes a test for each selected correctness finding
//! and only adds evidence to it; `probe` writes tests for the change's
//! intent and reports the ones that fail as new findings.

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use autoreview_core::execution::packages::Packages;
use autoreview_core::execution::python::Python;
use autoreview_core::execution::probe::{self, ProbeOutcome};
use autoreview_core::execution::repro::{self, Reproduction, ReproStatus};
use autoreview_core::execution::setup::Setups;
use autoreview_core::execution::{self, ExecutionEnv, SandboxKind};
use autoreview_core::{FileChange, Usage};
use autoreview_schema::{AnalysisCoverageIssue, Finding, SandboxMode};

use super::super::super::revision::{checkout_to_run, git_path_value, keep_common_submodules, merge_base, missing_submodules};
use super::super::super::execution_settings::load_execution;
use super::super::super::static_review::CredentialRedaction;
use super::super::super::fix_check::add_without_submodules;
use super::{build_backend, cheap_model_for, record_gap, ModelCosts, ModelRun};

mod fixes;

const STAGE: &str = "execution";
/// Turns the test writer gets to read code before answering.
const WRITER_TURNS: u32 = 12;

/// Scratch checkouts, settings and the work to do for one run of the
/// stage. The temp dirs are deleted when this is dropped.
struct Prepared {
    env: ExecutionEnv,
    source: String,
    targets: Vec<usize>,
    probe: bool,
    _dirs: Vec<tempfile::TempDir>,
}

struct Models {
    writer: String,
    judge: String,
}

pub(super) fn run_execution(
    run: &ModelRun<'_>,
    mut findings: Vec<Finding>,
    redaction: &CredentialRedaction,
    costs: &mut ModelCosts,
    coverage: &mut Vec<AnalysisCoverageIssue>,
) -> Vec<Finding> {
    let options = run.review.options;
    if !(options.execute.repro || options.execute.probe || options.execute.fix) || options.static_only {
        return findings;
    }
    let Some(prepared) = prepare(run, &findings, costs, coverage) else {
        return findings;
    };
    println!(
        "\n  execution:      sandbox: {}, settings: {}",
        prepared.env.sandbox.label(),
        prepared.source,
    );
    // Before the clock starts: the first build can take long.
    let prepared = check_setup(run, prepared, &mut findings);
    if prepared.targets.is_empty() && !prepared.probe && !options.execute.fix {
        return findings;
    }
    let config = run.review.config;
    let models = Models {
        writer: super::specialists::model_for(run.kind, config, &config.budgets.models.standard),
        judge: cheap_model_for(run.kind, config).to_string(),
    };
    // Builds take longer than model calls; this stage gets its own clock
    // so a slow specialist pass doesn't leave it no time at all.
    let env = &prepared.env;
    let per_target = env.config.run_timeout_sec * u64::from(env.config.flake_runs + env.config.repair_rounds + 2);
    let work = prepared.targets.len() + if prepared.probe { env.config.max_targets } else { 0 };
    // The base may have to be built too.
    let deadline = Instant::now() + Duration::from_secs(per_target * work as u64 + env.config.setup_timeout_sec.max(env.config.run_timeout_sec));
    let started = Instant::now();
    let mut usage = Usage::default();
    let untested = reproduce(run, &prepared, &models, deadline, &mut findings, costs, &mut usage);
    if untested > 0 {
        record_gap(
            coverage,
            STAGE,
            "budget_exhausted",
            format!("{untested} of {} selected finding(s) were not tested.", prepared.targets.len()),
        );
    }
    if prepared.probe {
        if Instant::now() >= deadline || costs.at_limit_with(options.max_usd, &usage) {
            record_gap(coverage, STAGE, "budget_exhausted", "No probe tests were run.".into());
        } else {
            findings.extend(probe_change(run, &prepared, &models, deadline, &mut usage, coverage));
        }
    }
    if options.execute.fix {
        // The checks of a suggested patch, then the fixer. Without the fixer,
        // the checks still get the time for one finding.
        let fix_deadline = Instant::now() + Duration::from_secs(per_target * env.config.fix.max_fixes.max(1) as u64 * 3);
        let before = findings.clone();
        if let Err(err) = fixes::fix_findings(run, &prepared, &models, fix_deadline, &mut findings, costs, &mut usage) {
            record_gap(coverage, STAGE, "fix_failed", format!("{err:#}"));
        }
        fixes::withhold_credentials(&before, &mut findings, |path, first, last| redaction.covers_credential(path, first, last));
    }
    costs.record(STAGE.into(), &usage, started.elapsed().as_millis() as u64);
    findings
}

/// Leaves out the targets that no test can run for, and the probes if that
/// is so for all changed files. No model is asked about these.
fn check_setup(run: &ModelRun<'_>, prepared: Prepared, findings: &mut [Finding]) -> Prepared {
    let Prepared { env, source, targets, mut probe, _dirs } = prepared;
    let mut setups = Setups::new(&env);
    if !targets.is_empty() || probe {
        println!("  setup:          checking that tests can run...");
    }
    let mut testable = Vec::new();
    for index in targets {
        let finding = &mut findings[index];
        let Some(problem) = setups.problem(&env, &finding.location.path) else {
            testable.push(index);
            continue;
        };
        println!("    ? inconclusive: {} — {problem}", finding.title);
        repro::attach(finding, &Reproduction::inconclusive(problem, 0));
    }
    if probe {
        let was_deleted = |file: &FileChange| file.additions == 0 && !env.head.join(&file.path).exists();
        let files = run.review.facts.files.iter().filter(|file| !was_deleted(file));
        // All of them, as this also builds their projects. One file without
        // a problem is enough for a probe.
        let problems: Vec<_> = files.map(|file| setups.problem(&env, &file.path)).collect();
        let problems: Option<Vec<_>> = problems.into_iter().collect();
        if let Some(problem) = problems.as_ref().and_then(|problems| problems.first()) {
            println!("    ? no probes: {problem}");
            probe = false;
        }
    }
    Prepared { env, source, targets: testable, probe, _dirs }
}

/// Loads trusted settings, decides what to run and makes the checkouts,
/// or records why the stage can't run. `None` also when there is nothing
/// to do.
fn prepare(
    run: &ModelRun<'_>,
    findings: &[Finding],
    costs: &ModelCosts,
    coverage: &mut Vec<AnalysisCoverageIssue>,
) -> Option<Prepared> {
    let review = run.review;
    let repo = &review.options.repo_root;
    let (base, head) = (&review.facts.base_ref, &review.facts.head_ref);
    let (config, source) = load_execution(repo, base, head)
        .map_err(|err| record_gap(coverage, STAGE, "config_unavailable", format!("{err:#}")))
        .ok()?;
    if review.config.execution != config && review.config.execution != Default::default() {
        println!("  [note] execution settings in the reviewed commit's config are ignored; using {source}");
    }
    let targets = if review.options.execute.repro {
        repro::select_targets(findings, config.max_targets, config.min_severity)
    } else {
        Vec::new()
    };
    let probe = review.options.execute.probe && config.probe_tiers.contains(&run.plan.tier);
    if targets.is_empty() && !probe && !review.options.execute.fix {
        return None;
    }
    let blocked = if !run.backend_available() {
        Some("backend_unavailable")
    } else if costs.at_limit(review.options.max_usd) {
        Some("budget_exhausted")
    } else {
        None
    };
    // `none` is for reviews that already run in a sandbox or container.
    let wanted = review.options.execute_sandbox.unwrap_or(config.sandbox);
    let sandbox = if wanted == SandboxMode::None { SandboxKind::None } else { execution::detect_sandbox() };
    let unsandboxed_ok = wanted == SandboxMode::None || review.options.execute_untrusted;
    let blocked = blocked.or_else(|| (sandbox == SandboxKind::None && !unsandboxed_ok).then_some("no_sandbox"));
    if blocked.is_none() && wanted == SandboxMode::None {
        println!("  [note] --execute runs tests without autoreview's sandbox (sandbox: none)");
    }
    if let Some(reason) = blocked {
        let detail = if reason == "no_sandbox" {
            "Neither bwrap nor unshare works here, so no test was run. Install bubblewrap, pass --execute-untrusted, or pass --execute-sandbox none if the review already runs inside a sandbox."
        } else {
            "No test was run."
        };
        record_gap(coverage, STAGE, reason, detail.into());
        return None;
    }
    let dirs = (|| -> anyhow::Result<_> {
        let base = checkout_to_run(repo, &merge_base(repo, base, head)?)?;
        let head = checkout_to_run(repo, head)?;
        keep_common_submodules(&base, &head)?;
        let missing: BTreeSet<_> = base.missing.into_iter().chain(head.missing).collect();
        if let Some(note) = missing_submodules(&Vec::from_iter(missing)) {
            println!("  [note] {note}");
        }
        Ok([base.checkout, head.checkout, tempfile::tempdir()?])
    })()
    .map_err(|err| record_gap(coverage, STAGE, "checkout_failed", format!("{err:#}")))
    .ok()?;
    let mut packages = Packages::default();
    let mut link = |checkout: &tempfile::TempDir| packages.link(repo, checkout.path(), sandbox, &config);
    if let Err(err) = dirs[..2].iter().try_for_each(&mut link) {
        record_gap(coverage, STAGE, "packages_unavailable", format!("{err:#}"));
    }
    note_copied_packages(&packages, coverage);
    let python = Python::new(repo, &[dirs[0].path(), dirs[1].path()])
        .map_err(|err| record_gap(coverage, STAGE, "python_imports_unchanged", format!("{err:#}")))
        .ok();
    let mut env = ExecutionEnv {
        base: dirs[0].path().to_path_buf(),
        head: dirs[1].path().to_path_buf(),
        cache: dirs[2].path().to_path_buf(),
        sandbox,
        config,
        copies: Default::default(),
        without_submodules: None,
        packages,
        python,
    };
    let mut dirs = Vec::from(dirs);
    if review.options.execute.fix {
        let more = add_without_submodules(&mut env, repo, head);
        dirs.extend(more.map_err(|err| record_gap(coverage, STAGE, "checkout_failed", format!("{err:#}"))).ok()?);
    }
    Some(Prepared { env, source: source.to_string(), targets, probe, _dirs: dirs })
}

/// Records which packages of the workspace tests can't get as reviewed.
fn note_copied_packages(packages: &Packages, coverage: &mut Vec<AnalysisCoverageIssue>) {
    if let Some(copy) = packages.copied.first() {
        let detail = format!(
            "Tests use {} as pnpm copied it when it installed, not as it is in the reviewed commit.",
            copy.display()
        );
        record_gap(coverage, STAGE, "injected_packages", detail);
    }
}

/// Tests each repro target in turn. Returns how many targets were left
/// untested when time or money ran out.
fn reproduce(
    run: &ModelRun<'_>,
    prepared: &Prepared,
    models: &Models,
    deadline: Instant,
    findings: &mut [Finding],
    costs: &ModelCosts,
    usage: &mut Usage,
) -> usize {
    let targets = &prepared.targets;
    if targets.is_empty() {
        return 0;
    }
    println!("  repro:          testing {} finding(s)...", targets.len());
    let backend = build_backend(run.kind, run.review.config);
    let options = repro::ReproOptions {
        writer_model: &models.writer,
        judge_model: &models.judge,
        max_turns: WRITER_TURNS,
        deadline: Some(deadline),
    };
    let diff = run.diff();
    for (done, &index) in targets.iter().enumerate() {
        if Instant::now() >= deadline || costs.at_limit_with(run.review.options.max_usd, usage) {
            return targets.len() - done;
        }
        let result = repro::reproduce(backend.as_ref(), &prepared.env, &findings[index], &diff, &options);
        usage.add(&result.usage);
        let finding = &mut findings[index];
        let marker = match result.reproduction.status {
            ReproStatus::Reproduced => "✓ reproduced",
            ReproStatus::NotReproduced => "· not reproduced",
            ReproStatus::Inconclusive => "? inconclusive",
        };
        println!("    {marker}: {} — {}", finding.title, result.reproduction.reason);
        repro::attach(finding, &result.reproduction);
    }
    0
}

/// What the author says the change is for: the commit messages between
/// the merge base and head.
fn stated_intent(run: &ModelRun<'_>) -> Option<String> {
    let facts = run.review.facts;
    let range = format!("{}..{}", facts.base_ref, facts.head_ref);
    git_path_value(&run.review.options.repo_root, &["log", "--format=%B", "--max-count=20", &range])
        .ok()
        .filter(|messages| !messages.trim().is_empty())
}

/// Writes and runs probe tests for the change; returns the probes that
/// caught a bug, as findings.
fn probe_change(
    run: &ModelRun<'_>,
    prepared: &Prepared,
    models: &Models,
    deadline: Instant,
    usage: &mut Usage,
    coverage: &mut Vec<AnalysisCoverageIssue>,
) -> Vec<Finding> {
    println!("  probe:          writing tests for the change's intent...");
    let backend = build_backend(run.kind, run.review.config);
    let options = probe::ProbeOptions {
        writer_model: &models.writer,
        judge_model: &models.judge,
        max_turns: WRITER_TURNS,
        deadline: Some(deadline),
        max_probes: prepared.env.config.max_targets,
    };
    let (diff, intent) = (run.diff(), stated_intent(run));
    let change = probe::Change { diff: &diff, diff_about: &|path, line| run.diff_about(path, line), intent: intent.as_deref() };
    let result = probe::run_probes(backend.as_ref(), &prepared.env, &change, &options);
    usage.add(&result.usage);
    for item in &result.results {
        let marker = match item.outcome {
            ProbeOutcome::Caught => "✓ caught",
            ProbeOutcome::Passed => "· passed",
            ProbeOutcome::Dismissed => "· dismissed",
            ProbeOutcome::Inconclusive => "? inconclusive",
        };
        println!("    {marker}: {} — {}", item.title, item.reason);
    }
    let (findings, dropped) = super::specialists::place_findings(run.review, result.findings);
    if dropped > 0 {
        record_gap(
            coverage,
            STAGE,
            "location_invalid",
            format!("Discarded {dropped} probe finding(s) whose location is not in the change."),
        );
    }
    findings
}
