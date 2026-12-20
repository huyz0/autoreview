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

pub(super) fn reproduce_findings(
    run: &ModelRun<'_>,
    mut findings: Vec<Finding>,
    costs: &mut ModelCosts,
    coverage: &mut Vec<AnalysisCoverageIssue>,
) -> Vec<Finding> {
    let review = run.review;
    if !review.options.execute.repro || review.options.static_only {
        return findings;
    }
    let repo = &review.options.repo_root;
    let (base, head) = (&review.facts.base_ref, &review.facts.head_ref);
    let (config, source) = match load_execution(repo, base, head) {
        Ok(loaded) => loaded,
        Err(err) => {
            record_gap(coverage, STAGE, "config_unavailable", format!("{err:#}"));
            return findings;
        }
    };
    if review.config.execution != config && review.config.execution != Default::default() {
        println!("  [note] execution settings in the reviewed commit's config are ignored; using {source}");
    }
    let targets = repro::select_targets(&findings, config.max_targets);
    if targets.is_empty() {
        return findings;
    }
    if costs.at_limit(review.options.max_usd) || !run.backend_available() {
        let reason = if run.backend_available() { "budget_exhausted" } else { "backend_unavailable" };
        record_gap(coverage, STAGE, reason, format!("{} finding(s) were not tested.", targets.len()));
        return findings;
    }
    let sandbox = execution::detect_sandbox();
    if sandbox == SandboxKind::None && !review.options.execute_untrusted {
        record_gap(
            coverage,
            STAGE,
            "no_sandbox",
            "Neither bwrap nor unshare works here, so no test was run. Install bubblewrap or pass --execute-untrusted.".into(),
        );
        return findings;
    }
    let checkouts = (|| -> anyhow::Result<_> {
        Ok((merge_base_snapshot(repo, base, head)?, checkout_snapshot(repo, head)?, tempfile::tempdir()?))
    })();
    let (base_checkout, head_checkout, cache) = match checkouts {
        Ok(checkouts) => checkouts,
        Err(err) => {
            record_gap(coverage, STAGE, "checkout_failed", format!("{err:#}"));
            return findings;
        }
    };
    let env = ExecutionEnv {
        base: base_checkout.path().to_path_buf(),
        head: head_checkout.path().to_path_buf(),
        cache: cache.path().to_path_buf(),
        sandbox,
        config,
    };
    println!(
        "\n  execution:      testing {} finding(s) (sandbox: {}, settings: {source})...",
        targets.len(),
        sandbox.label()
    );
    let backend = build_backend(run.kind, review.config);
    let writer_model = super::specialists::model_for(run.kind, review.config, &review.config.budgets.models.standard);
    let judge_model = cheap_model_for(run.kind, review.config);
    // Builds take longer than model calls; this stage gets its own clock
    // so a slow specialist pass doesn't leave it no time at all.
    let per_target = env.config.run_timeout_sec * u64::from(env.config.flake_runs + env.config.repair_rounds + 2);
    let deadline = Instant::now() + Duration::from_secs(per_target * targets.len() as u64);
    let options = repro::ReproOptions {
        writer_model: &writer_model,
        judge_model,
        max_turns: 12,
        deadline: Some(deadline),
    };
    let diff = run.diff();
    let started = Instant::now();
    let mut usage = Usage::default();
    let mut untested = 0;
    for (done, &index) in targets.iter().enumerate() {
        if Instant::now() >= deadline || costs.at_limit_with(review.options.max_usd, &usage) {
            untested = targets.len() - done;
            break;
        }
        let result = repro::reproduce(backend.as_ref(), &env, &findings[index], &diff, &options);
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
