//! `--execute repro`: after verify, write a throwaway test for each
//! selected correctness finding and run it on scratch checkouts of the
//! merge base and head. Only adds evidence; never drops a finding.

use std::time::{Duration, Instant};

use autoreview_core::execution::repro::{self, ReproStatus};
use autoreview_core::execution::{self, ExecutionEnv, SandboxKind};
use autoreview_core::Usage;
use autoreview_schema::{AnalysisCoverageIssue, Finding};

use super::super::super::revision::{checkout_snapshot, merge_base_snapshot};
use super::super::config::load_execution;
use super::{build_backend, cheap_model_for, record_gap, ModelCosts, ModelRun};

const STAGE: &str = "execution";

/// Scratch checkouts and settings for one run of the stage. The temp dirs
/// are deleted when this is dropped.
struct Prepared {
    env: ExecutionEnv,
    source: String,
    _dirs: [tempfile::TempDir; 3],
}

pub(super) fn reproduce_findings(
    run: &ModelRun<'_>,
    mut findings: Vec<Finding>,
    costs: &mut ModelCosts,
    coverage: &mut Vec<AnalysisCoverageIssue>,
) -> Vec<Finding> {
    let options = run.review.options;
    if !options.execute.repro || options.static_only {
        return findings;
    }
    let Some(prepared) = prepare(run, &findings, costs, coverage) else {
        return findings;
    };
    let targets = repro::select_targets(&findings, prepared.env.config.max_targets);
    println!(
        "\n  execution:      testing {} finding(s) (sandbox: {}, settings: {})...",
        targets.len(),
        prepared.env.sandbox.label(),
        prepared.source,
    );
    let started = Instant::now();
    let (usage, untested) = run_targets(run, &prepared.env, &targets, &mut findings, costs);
    if untested > 0 {
        record_gap(
            coverage,
            STAGE,
            "budget_exhausted",
            format!("{untested} of {} selected finding(s) were not tested.", targets.len()),
        );
    }
    costs.record(STAGE.into(), &usage, started.elapsed().as_millis() as u64);
    findings
}

/// Loads trusted settings and makes the checkouts, or records why the
/// stage can't run. `None` also when there is nothing to test.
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
    let count = repro::select_targets(findings, config.max_targets).len();
    if count == 0 {
        return None;
    }
    let blocked = if !run.backend_available() {
        Some(("backend_unavailable", format!("{count} finding(s) were not tested.")))
    } else if costs.at_limit(review.options.max_usd) {
        Some(("budget_exhausted", format!("{count} finding(s) were not tested.")))
    } else {
        None
    };
    let sandbox = execution::detect_sandbox();
    let blocked = blocked.or_else(|| {
        (sandbox == SandboxKind::None && !review.options.execute_untrusted).then(|| {
            ("no_sandbox", "Neither bwrap nor unshare works here, so no test was run. Install bubblewrap or pass --execute-untrusted.".to_string())
        })
    });
    if let Some((reason, detail)) = blocked {
        record_gap(coverage, STAGE, reason, detail);
        return None;
    }
    let dirs = (|| -> anyhow::Result<_> {
        Ok([merge_base_snapshot(repo, base, head)?, checkout_snapshot(repo, head)?, tempfile::tempdir()?])
    })()
    .map_err(|err| record_gap(coverage, STAGE, "checkout_failed", format!("{err:#}")))
    .ok()?;
    let env = ExecutionEnv {
        base: dirs[0].path().to_path_buf(),
        head: dirs[1].path().to_path_buf(),
        cache: dirs[2].path().to_path_buf(),
        sandbox,
        config,
    };
    Some(Prepared { env, source: source.to_string(), _dirs: dirs })
}

/// Tests each target in turn. Returns the model usage and how many
/// targets were left untested when time or money ran out.
fn run_targets(
    run: &ModelRun<'_>,
    env: &ExecutionEnv,
    targets: &[usize],
    findings: &mut [Finding],
    costs: &ModelCosts,
) -> (Usage, usize) {
    let config = run.review.config;
    let backend = build_backend(run.kind, config);
    let writer_model = super::specialists::model_for(run.kind, config, &config.budgets.models.standard);
    // Builds take longer than model calls; this stage gets its own clock
    // so a slow specialist pass doesn't leave it no time at all.
    let per_target = env.config.run_timeout_sec * u64::from(env.config.flake_runs + env.config.repair_rounds + 2);
    let deadline = Instant::now() + Duration::from_secs(per_target * targets.len() as u64);
    let options = repro::ReproOptions {
        writer_model: &writer_model,
        judge_model: cheap_model_for(run.kind, config),
        max_turns: 12,
        deadline: Some(deadline),
    };
    let diff = run.diff();
    let mut usage = Usage::default();
    for (done, &index) in targets.iter().enumerate() {
        if Instant::now() >= deadline || costs.at_limit_with(run.review.options.max_usd, &usage) {
            return (usage, targets.len() - done);
        }
        let result = repro::reproduce(backend.as_ref(), env, &findings[index], &diff, &options);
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
    (usage, 0)
}
