mod execution;
mod judges;
mod specialists;
mod invariants;
mod diff_text;

use diff_text::{changed_file_context, diff_about, diff_context, inline_diff, review_diff, review_diff_for_paths};

use std::collections::HashMap;
use std::time::{Duration, Instant};

use autoreview_core::{plan_review, PlanOverrides, Usage};
use autoreview_schema::{
    AgentBackendKind, AnalysisCoverageIssue, CostEntry, CriterionResult, Finding, ReviewPlan,
    RunCosts, SkillManifest, SuppressedFinding, Tier,
};

use super::super::backend::{backend_available, build_backend};
use super::super::rules::cheap_model_for;
use super::ReviewRun;

pub(super) struct ModelReview {
    pub plan: ReviewPlan,
    pub findings: Vec<Finding>,
    pub suppressed: Vec<SuppressedFinding>,
    pub criteria: Vec<CriterionResult>,
    pub invariant_verdicts: Vec<autoreview_schema::InvariantResult>,
    pub costs: RunCosts,
    pub coverage: Vec<AnalysisCoverageIssue>,
}

#[derive(Default)]
struct ModelCosts {
    stages: HashMap<String, CostEntry>,
    input_tokens: u64,
    output_tokens: u64,
    wall_ms: u64,
    usd: Option<f64>,
}

impl ModelCosts {
    fn record(&mut self, stage: String, usage: &Usage, wall_ms: u64) {
        self.input_tokens += usage.input_tokens;
        self.output_tokens += usage.output_tokens;
        self.wall_ms += wall_ms;
        if let Some(cost) = usage.usd {
            self.usd = Some(self.usd.unwrap_or_default() + cost);
        }
        self.stages.insert(
            stage,
            CostEntry {
                input_tokens: usage.input_tokens,
                output_tokens: usage.output_tokens,
                usd: usage.usd,
                wall_ms,
            },
        );
    }

    fn at_limit(&self, limit: Option<f64>) -> bool {
        autoreview_core::should_stop_for_budget(
            self.usd.unwrap_or_default(),
            self.usd.is_some(),
            limit,
        )
    }

    /// `at_limit`, counting `pending` spend not yet recorded.
    fn at_limit_with(&self, limit: Option<f64>, pending: &Usage) -> bool {
        let spent = match (self.usd, pending.usd) {
            (None, None) => None,
            (a, b) => Some(a.unwrap_or_default() + b.unwrap_or_default()),
        };
        autoreview_core::should_stop_for_budget(spent.unwrap_or_default(), spent.is_some(), limit)
    }

    fn finish(self) -> RunCosts {
        RunCosts {
            total: CostEntry {
                input_tokens: self.input_tokens,
                output_tokens: self.output_tokens,
                usd: self.usd,
                wall_ms: self.wall_ms,
            },
            per_stage: self.stages,
        }
    }
}

struct ModelRun<'a> {
    review: &'a ReviewRun<'a>,
    kind: AgentBackendKind,
    plan: &'a ReviewPlan,
    deadline: Instant,
}

impl ModelRun<'_> {
    fn diff(&self) -> String {
        let review = self.review;
        diff_context(
            &review.options.repo_root,
            &review.facts.base_ref,
            &review.facts.head_ref,
            &review.facts.files,
        )
    }

    /// The change for a model that can't read files and is asked about `line` of `path`.
    fn diff_about(&self, path: &str, line: u32) -> String {
        let review = self.review;
        diff_about(&review.options.repo_root, &review.facts.base_ref, &review.facts.head_ref, &review.facts.files, (path, line))
    }

    fn spring_diff(&self) -> String {
        let review = self.review;
        let files: Vec<_> = review.facts.files.iter().filter_map(|change| {
            let selected = |path| autoreview_core::analyzers::spring::specialist_path_applies(
                path, &review.config.spring,
            );
            if selected(&change.path) {
                Some(change.clone())
            } else {
                change.old_path.as_deref().filter(|path| selected(path)).map(|path| {
                    autoreview_core::FileChange {
                        path: path.to_owned(),
                        old_path: None,
                        additions: 0,
                        deletions: change.deletions,
                    }
                })
            }
        }).collect();
        let paths: Vec<_> = files.iter().flat_map(|file| {
            std::iter::once(file.path.as_str()).chain(file.old_path.as_deref().filter(|path| {
                autoreview_core::analyzers::spring::specialist_path_applies(path, &review.config.spring)
            }))
        }).collect();
        if paths.is_empty() || paths.iter().map(|path| path.len() + 3).sum::<usize>() > 8_000 {
            return changed_file_context(&files);
        }
        review_diff_for_paths(
            &review.options.repo_root, &review.facts.base_ref, &review.facts.head_ref, &paths,
        ).ok().map_or_else(|| changed_file_context(&files), |diff| inline_diff(diff, &files))
    }

    /// How many agent processes a stage may run at once, from the tier's
    /// `maxConcurrency`.
    fn max_concurrency(&self) -> usize {
        let tiers = &self.review.config.budgets.tiers;
        let budget = match self.plan.tier {
            Tier::Quick => &tiers.quick,
            Tier::Standard => &tiers.standard,
            Tier::Deep => &tiers.deep,
        };
        (budget.max_concurrency as usize).max(1)
    }

    fn backend_available(&self) -> bool {
        backend_available(self.kind, self.review.config)
    }

    fn judge_available(&self) -> bool {
        !self.review.options.static_only
            && self.plan.tier != Tier::Quick
            && backend_available(self.kind, self.review.config)
    }
}

pub(super) fn review(
    run: &ReviewRun<'_>,
    skills: &[SkillManifest],
    static_findings: Vec<Finding>,
    redaction: &super::super::static_review::CredentialRedaction,
) -> ModelReview {
    let started = Instant::now();
    let kind = run.options.backend.unwrap_or(run.config.agents.backend);
    let mut costs = ModelCosts::default();
    let classified_tier = classify(run, kind, static_findings.len(), &mut costs);
    let mut plan = plan_review(
        run.facts,
        run.config,
        skills,
        static_findings.len(),
        PlanOverrides {
            tier: run.options.tier,
            classified_tier,
            aspects: run.options.aspects.clone(),
            max_usd: run.options.max_usd,
        },
    );
    configure_scope(&mut plan, run);
    print_plan(&plan);
    let mut coverage = Vec::new();
    if !plan.capped_specialists.is_empty() {
        record_gap(
            &mut coverage,
            "specialists",
            "agent_cap",
            format!(
                "Tier '{}' allows {} specialist(s). Skipped: {}.",
                plan.tier,
                plan.budgets.max_agents,
                plan.capped_specialists.join(", ")
            ),
        );
    }
    let deadline = started + Duration::from_secs(u64::from(plan.budgets.wall_clock_sec));
    let model = ModelRun {
        review: run,
        kind,
        plan: &plan,
        deadline,
    };
    let agent_findings =
        specialists::run_specialists(&model, &static_findings, redaction, &mut costs, &mut coverage);
    let mut findings = static_findings;
    findings.extend(
        agent_findings
            .into_iter()
            .filter(|finding| run.matches_subcategory(finding.meta.as_ref())),
    );
    let (findings, mut suppressed) =
        judges::verify_findings(&model, findings, &mut costs, &mut coverage);
    let mut findings = execution::run_execution(&model, findings, &mut costs, &mut coverage);
    let all = findings.iter_mut().chain(suppressed.iter_mut().map(|suppressed| &mut suppressed.finding));
    redaction.withhold_patches(model.review.source_root, all);
    let criteria = judges::verify_spec(&model, &mut costs, &mut coverage);
    let invariant_verdicts = invariants::verify(&model, &mut costs, &mut coverage);
    ModelReview {
        plan,
        findings,
        suppressed,
        criteria,
        invariant_verdicts,
        costs: costs.finish(),
        coverage,
    }
}

fn record_gap(
    coverage: &mut Vec<AnalysisCoverageIssue>,
    stage: &str,
    reason: &str,
    detail: String,
) {
    println!("  [warn] {stage}: {detail}");
    coverage.push(AnalysisCoverageIssue {
        analyzer: stage.into(),
        reason: reason.into(),
        scope: "repository".into(),
        path: None,
        line: None,
        rule: None,
        detail,
    });
}

fn classify(
    run: &ReviewRun<'_>,
    kind: AgentBackendKind,
    finding_count: usize,
    costs: &mut ModelCosts,
) -> Option<Tier> {
    if run.options.static_only || run.options.tier.is_some() || !backend_available(kind, run.config)
    {
        return None;
    }
    let (score, _) = autoreview_core::score_diff_facts(run.facts, run.config, finding_count);
    let bounds = autoreview_core::ambiguous_tier_boundary(score, run.config)?;
    let backend = build_backend(kind, run.config);
    let (tier, usage, wall_ms) = autoreview_core::classify_ambiguous_tier_with_usage(
        backend.as_ref(),
        run.facts,
        (score, bounds),
        cheap_model_for(kind, run.config),
        run.source_root,
    );
    costs.record("triage".into(), &usage, wall_ms);
    if let Some(tier) = tier {
        let (lower, upper) = bounds;
        println!("  [triage] score {score:.1} is ambiguous between {lower} and {upper} — classifier picked '{tier}'");
    }
    tier
}

fn configure_scope(plan: &mut ReviewPlan, run: &ReviewRun<'_>) {
    if run.options.static_only {
        plan.specialists.clear();
        plan.capped_specialists.clear();
        plan.overrides.push("--static-only".into());
    }
    if run.options.changed_lines {
        plan.overrides.push("--changed-lines".into());
    }
    if run.options.new_findings {
        plan.overrides.push("--new-findings".into());
    }
}

fn print_plan(plan: &ReviewPlan) {
    println!(
        "  triage score:   {:.1}  -> tier: {}",
        plan.score, plan.tier
    );
    for signal in &plan.signals {
        let detail = signal
            .detail
            .as_ref()
            .map(|d| format!("  ({d})"))
            .unwrap_or_default();
        println!("    + {:<20} {:.1}{}", signal.signal, signal.points, detail);
    }
    println!(
        "  budget:         maxAgents={} totalTokenCap={} wallClockSec={}",
        plan.budgets.max_agents, plan.budgets.total_token_cap, plan.budgets.wall_clock_sec
    );
    if !plan.overrides.is_empty() {
        println!("  overrides:      {}", plan.overrides.join(" "));
    }
}
