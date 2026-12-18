mod judges;
mod specialists;
mod invariants;

use std::collections::HashMap;
use std::path::Path;
use std::process::Command;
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
    let deadline = started + Duration::from_secs(u64::from(plan.budgets.wall_clock_sec));
    let model = ModelRun {
        review: run,
        kind,
        plan: &plan,
        deadline,
    };
    let mut coverage = Vec::new();
    let agent_findings =
        specialists::run_specialists(&model, &static_findings, redaction, &mut costs, &mut coverage);
    let mut findings = static_findings;
    findings.extend(
        agent_findings
            .into_iter()
            .filter(|finding| run.matches_subcategory(finding.meta.as_ref())),
    );
    let (findings, suppressed) =
        judges::verify_findings(&model, findings, &mut costs, &mut coverage);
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

const MAX_INLINE_DIFF_CHARS: usize = 20_000;

/// The diff text handed to specialists: inline if small enough, otherwise
/// just the changed-file list (the specialist can still Read/Grep the repo
/// itself for anything it needs — this only bounds what's pushed into the
/// prompt up front, per the plan's "inline up to a threshold, paths beyond it").
fn diff_context(
    repo_root: &Path,
    base_ref: &str,
    head_ref: &str,
    files: &[autoreview_core::FileChange],
) -> String {
    review_diff(repo_root, base_ref, head_ref).ok().map_or_else(|| changed_file_context(files), |text| inline_diff(text, files))
}

fn review_diff(repo_root: &Path, base_ref: &str, head_ref: &str) -> anyhow::Result<String> {
    review_diff_for_paths(repo_root, base_ref, head_ref, &[])
}

fn review_diff_for_paths(
    repo_root: &Path,
    base_ref: &str,
    head_ref: &str,
    paths: &[&str],
) -> anyhow::Result<String> {
    let output = Command::new("git")
        .args([
            "--literal-pathspecs",
            "diff",
            "--no-ext-diff",
            "--no-textconv",
            &format!("{base_ref}...{head_ref}"),
            "--",
        ])
        .args(paths)
        .current_dir(repo_root)
        .output()?;
    anyhow::ensure!(output.status.success(), "Could not read the reviewed diff: {}", String::from_utf8_lossy(&output.stderr).trim());
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn inline_diff(text: String, files: &[autoreview_core::FileChange]) -> String {
    if text.chars().count() <= MAX_INLINE_DIFF_CHARS {
        number_diff_lines(&text)
    } else {
        changed_file_context(files)
    }
}

/// Prefixes each hunk line with its line number in the new file, so a model
/// can cite locations without counting from the `@@` header. Removed lines
/// have no new-file line and get a blank number. File and hunk headers pass
/// through unchanged.
fn number_diff_lines(diff: &str) -> String {
    let mut out = String::with_capacity(diff.len() + diff.len() / 4);
    let mut next_new: Option<u32> = None;
    for line in diff.split_inclusive('\n') {
        if let Some(header) = line.strip_prefix("@@ ") {
            next_new = header
                .split_whitespace()
                .find_map(|part| part.strip_prefix('+'))
                .and_then(|range| range.split(',').next())
                .and_then(|start| start.parse().ok());
            out.push_str(line);
            continue;
        }
        let Some(number) = next_new else {
            out.push_str(line);
            continue;
        };
        match line.as_bytes().first() {
            Some(b'+') => {
                out.push_str(&format!("{number:>6} + {}", &line[1..]));
                next_new = Some(number + 1);
            }
            Some(b' ') => {
                out.push_str(&format!("{number:>6}   {}", &line[1..]));
                next_new = Some(number + 1);
            }
            Some(b'-') => out.push_str(&format!("{:>6} - {}", "", &line[1..])),
            Some(b'\\') => out.push_str(line),
            _ => {
                // A new file header ("diff --git") ends the hunk.
                next_new = None;
                out.push_str(line);
            }
        }
    }
    out
}

fn changed_file_context(files: &[autoreview_core::FileChange]) -> String {
    let file_list: String = files
        .iter()
        .map(|f| format!("- {} (+{} -{})", f.path, f.additions, f.deletions))
        .collect::<Vec<_>>()
        .join("\n");
    format!("The diff is too large to inline here. Changed files:\n{file_list}\n\nUse Read/Grep to inspect the files you need.")
}

#[cfg(test)]
mod numbering_tests {
    #[test]
    fn numbers_new_file_lines_and_leaves_headers_alone() {
        let diff = "diff --git a/a.rs b/a.rs\n--- a/a.rs\n+++ b/a.rs\n@@ -10,3 +10,3 @@ fn f() {\n keep\n-old\n+new\n tail\n\\ No newline at end of file\ndiff --git a/b.rs b/b.rs\n";
        assert_eq!(
            super::number_diff_lines(diff),
            "diff --git a/a.rs b/a.rs\n--- a/a.rs\n+++ b/a.rs\n@@ -10,3 +10,3 @@ fn f() {\n    10   keep\n       - old\n    11 + new\n    12   tail\n\\ No newline at end of file\ndiff --git a/b.rs b/b.rs\n"
        );
    }

    #[test]
    fn a_single_line_hunk_has_no_count() {
        assert_eq!(
            super::number_diff_lines("@@ -0,0 +1 @@\n+only\n"),
            "@@ -0,0 +1 @@\n     1 + only\n"
        );
    }
}
