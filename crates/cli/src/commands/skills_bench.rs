//! `autoreview skills bench <aspect> <proposalId>` checks out the commits
//! from past reviews with known `--fp`/`--tp` feedback into isolated snapshots,
//! runs the candidate skill (builtin/current instructions + the proposed
//! line appended) once against that replayed diff, and compares its
//! findings against the known ground truth via `compare_replay`.
//!
//! Simplification versus the plan's fuller design, stated plainly: this
//! only runs the *candidate* per replay case, not old-vs-candidate side by
//! side — the "old" side is already known (it's exactly the historical
//! run's own recorded findings + their `--fp`/`--tp` verdicts, which is
//! what `known_verdicts_for_run` supplies), so re-running the old skill
//! would just be re-deriving data already on hand.

use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;

use anyhow::Context;
use autoreview_core::{
    compare_replay, compile_skill, run_specialist, AgentBackend, HistoryStore, KnownVerdict,
    ReplayComparison, SpecialistStatus,
};
use autoreview_schema::{AgentBackendKind, ComparedCommits, FindingSourceKind, ReviewReport, Tier};

use super::backend::{backend_available, build_backend};
use super::history::history_dir_for;
use super::revision::checkout_snapshot;
use super::skills::extract_drafted_line;

fn cheap_model_for(kind: AgentBackendKind, config: &autoreview_schema::AutoreviewConfig) -> &str {
    match kind {
        AgentBackendKind::LocalLlm => &config.agents.local_llm.model,
        AgentBackendKind::OpenAiCompatible => &config.agents.open_ai_compatible.model,
        AgentBackendKind::ClaudeCode | AgentBackendKind::Pi => &config.budgets.models.cheap,
    }
}

fn recorded_report(history_dir: &Path, run_id: &str) -> anyhow::Result<ReviewReport> {
    autoreview_core::rule_factory::validate_rule_path_id(run_id)?;
    let report_path = history_dir.join("runs").join(run_id).join("report.json");
    let report: ReviewReport =
        serde_json::from_slice(&std::fs::read(report_path).context("saved report unavailable")?)?;
    anyhow::ensure!(
        report.run_id == run_id,
        "saved report has a different run ID"
    );
    Ok(report)
}

fn recorded_commits(report: &ReviewReport) -> anyhow::Result<&ComparedCommits> {
    let commits = report
        .target
        .commits
        .as_ref()
        .context("saved report has no commit pair")?;
    for commit in [&commits.base, &commits.head] {
        anyhow::ensure!(
            matches!(commit.len(), 40 | 64) && commit.bytes().all(|byte| byte.is_ascii_hexdigit()),
            "saved report has an invalid commit ID"
        );
    }
    Ok(commits)
}

fn verdicts_for_aspect(
    report: &ReviewReport,
    aspect: &str,
    verdicts: Vec<KnownVerdict>,
) -> Vec<KnownVerdict> {
    let fingerprints: BTreeSet<_> = report
        .findings
        .iter()
        .filter(|finding| {
            // What feedback on wasted CPU and memory teaches belongs to the performance
            // skill, whichever review found it.
            let owner = if finding.category == "performance" { Some("performance") } else { finding.source.aspect.as_deref() };
            finding.source.kind == FindingSourceKind::Agent && owner == Some(aspect)
        })
        .map(|finding| finding.fingerprints.primary.as_str())
        .collect();
    verdicts
        .into_iter()
        .filter(|verdict| fingerprints.contains(verdict.fingerprint.as_str()))
        .collect()
}

/// Replays one labelled diff against the exact recorded revisions.
fn run_candidate_for_case(
    repo: &Path,
    commits: &ComparedCommits,
    aspect: &str,
    candidate_prompt: &str,
    backend: &dyn AgentBackend,
    model: &str,
) -> anyhow::Result<Vec<autoreview_schema::AgentFinding>> {
    let snapshot = checkout_snapshot(repo, &commits.head)?;
    let diff = Command::new("git")
        .args([
            "diff",
            "--no-ext-diff",
            "--no-textconv",
            &format!("{}...{}", commits.base, commits.head),
            "--",
        ])
        .current_dir(snapshot.path())
        .output()?;
    anyhow::ensure!(
        diff.status.success(),
        "recorded diff unavailable: {}",
        String::from_utf8_lossy(&diff.stderr).trim()
    );
    let diff_text = String::from_utf8(diff.stdout).context("recorded diff is not UTF-8")?;
    let task_prompt =
        format!("Review the following diff for {aspect} issues.\n\n```diff\n{diff_text}\n```");
    let request = autoreview_core::InvokeRequest {
        prompt: String::new(),
        system_prompt: candidate_prompt.into(),
        allowed_tools: vec!["Read".to_string(), "Grep".to_string()],
        max_turns: 6,
        model: model.to_string(),
        cwd: snapshot.path().to_path_buf(),
        deadline: None,
    };
    let result = run_specialist(backend, aspect, request, &task_prompt);
    match result.status {
        SpecialistStatus::Ok => Ok(result.findings),
        SpecialistStatus::Failed { reason } => anyhow::bail!("specialist failed: {reason}"),
    }
}

pub fn run_skills_bench(repo_root: &Path, aspect: &str, proposal_id: &str) -> anyhow::Result<()> {
    autoreview_core::rule_factory::validate_rule_path_id(aspect)?;
    autoreview_core::rule_factory::validate_rule_path_id(proposal_id)?;
    let proposal_path = repo_root
        .join(".autoreview")
        .join("skills")
        .join(aspect)
        .join("proposals")
        .join(format!("{proposal_id}.md"));
    let proposal_text = std::fs::read_to_string(&proposal_path).map_err(|_| {
        anyhow::anyhow!(
            "no proposal found at {} — run `autoreview skills mine` first",
            proposal_path.display()
        )
    })?;
    let Some(drafted_line) = extract_drafted_line(&proposal_text) else {
        anyhow::bail!("proposal {proposal_id} has no drafted instruction line yet (drafting was skipped or failed when it was mined) — nothing to bench");
    };

    let config = autoreview_core::load_config(&repo_root.join(".autoreview").join("config.yaml"))?;
    let backend_kind = config.agents.backend;
    if !backend_available(backend_kind, &config) {
        anyhow::bail!("no agent backend available — bench needs to actually run the candidate skill against replayed diffs");
    }
    let backend = build_backend(backend_kind, &config);
    let model = cheap_model_for(backend_kind, &config).to_string();

    let history_dir = history_dir_for(repo_root);
    let store = HistoryStore::open(&history_dir)?;
    let run_ids = store.runs_with_known_verdicts()?;
    anyhow::ensure!(
        !run_ids.is_empty(),
        "unverified: no replay corpus with recorded true/false-positive feedback"
    );
    let active = compile_skill(repo_root, aspect, Tier::Standard)?;
    let candidate_prompt = format!("{}\n\n{drafted_line}", active.system_prompt);

    println!("Replaying feedback for aspect '{aspect}' with proposal '{proposal_id}' across {} labelled run(s):", run_ids.len());
    let mut total = ReplayComparison::default();
    let mut replayed = 0usize;
    let mut unverified = 0usize;
    for run_id in &run_ids {
        let known = store.known_verdicts_for_run(run_id)?;
        let replay = recorded_report(&history_dir, run_id).and_then(|report| {
            let known = verdicts_for_aspect(&report, aspect, known);
            if known.is_empty() {
                return Ok(None);
            }
            let commits = recorded_commits(&report)?;
            let candidate_findings = run_candidate_for_case(
                repo_root,
                commits,
                aspect,
                &candidate_prompt,
                backend.as_ref(),
                &model,
            )?;
            Ok(Some(compare_replay(&known, &candidate_findings)))
        });
        match replay {
            Ok(Some(comparison)) => {
                println!(
                    "  run {run_id}: {}/{} FP(s) resolved, {} TP(s) lost",
                    comparison.fp_resolved,
                    comparison.fp_total,
                    comparison.tp_lost.len()
                );
                total.fp_total += comparison.fp_total;
                total.fp_resolved += comparison.fp_resolved;
                total.tp_total += comparison.tp_total;
                total.tp_lost.extend(comparison.tp_lost);
                replayed += 1;
            }
            Ok(None) => {}
            Err(error) => {
                unverified += 1;
                println!("  run {run_id}: unverified ({error:#})");
            }
        }
    }

    anyhow::ensure!(
        unverified == 0,
        "unverified: {unverified} labelled run(s) could not be verified; replayed {replayed}"
    );
    anyhow::ensure!(
        replayed > 0,
        "unverified: no recorded true/false-positive feedback for '{aspect}'"
    );

    println!(
        "\ntotals: {}/{} FP(s) resolved ({:.0}%), {} TP(s) lost{}",
        total.fp_resolved,
        total.fp_total,
        if total.fp_total > 0 {
            total.fp_resolved as f64 / total.fp_total as f64 * 100.0
        } else {
            0.0
        },
        total.tp_lost.len(),
        if total.tp_lost.is_empty() {
            String::new()
        } else {
            format!(" ({})", total.tp_lost.join(", "))
        }
    );
    if total.passes_gate() {
        println!("verdict: passes — ready for `autoreview skills review --approve <aspect>:<proposalId>`");
    } else {
        println!("verdict: does not pass — needs >=70% FP resolution and zero lost TPs");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use autoreview_core::agents::claude_code::{InvokeRequest, InvokeResult};
    use autoreview_test_support::{init_repo, sample_finding, sample_review_report};

    struct FailingBackend<'a> {
        expected: &'a str,
        called: std::cell::Cell<bool>,
    }

    impl AgentBackend for FailingBackend<'_> {
        fn invoke(&self, request: &InvokeRequest) -> anyhow::Result<InvokeResult> {
            self.called.set(true);
            assert!(request.prompt.contains("+recorded change"));
            assert!(!request.prompt.contains("later change"));
            assert_eq!(
                request.system_prompt,
                "Active instructions\n\nCheck operand usage"
            );
            assert_eq!(
                std::fs::read_to_string(request.cwd.join("README.md"))
                    .unwrap()
                    .trim(),
                "recorded change"
            );
            assert_eq!(
                super::super::revision::resolve_commit(&request.cwd, "HEAD").unwrap(),
                self.expected
            );
            anyhow::bail!("backend is offline")
        }
    }

    #[test]
    fn replay_uses_the_saved_commit_pair_and_preserves_model_failure() {
        let repo = init_repo(&[("README.md", "original\n")]);
        let commit = || super::super::revision::resolve_commit(repo.path(), "HEAD").unwrap();
        let base = commit();
        repo.commit(&[("README.md", "recorded change\n")], "recorded");
        let head = commit();
        repo.commit(&[("README.md", "later change\n")], "move HEAD");
        let folder = tempfile::tempdir().unwrap();
        let mut report = sample_review_report();
        report.target.base_ref = "main~1".into();
        report.target.head_ref = "HEAD".into();
        report.target.commits = Some(ComparedCommits {
            base,
            head: head.clone(),
        });
        let report_path = folder.path().join("runs/run-1/report.json");
        std::fs::create_dir_all(report_path.parent().unwrap()).unwrap();
        std::fs::write(&report_path, serde_json::to_vec(&report).unwrap()).unwrap();
        let backend = FailingBackend {
            expected: &head,
            called: false.into(),
        };
        let saved = recorded_report(folder.path(), "run-1").unwrap();
        let pair = recorded_commits(&saved).unwrap();
        let error = run_candidate_for_case(
            repo.path(),
            pair,
            "correctness",
            "Active instructions\n\nCheck operand usage",
            &backend,
            "test",
        )
        .unwrap_err();
        assert!(backend.called.get() && error.to_string().contains("backend is offline"));
        report.target.commits = None;
        std::fs::write(report_path, serde_json::to_vec(&report).unwrap()).unwrap();
        let saved = recorded_report(folder.path(), "run-1").unwrap();
        assert!(recorded_commits(&saved)
            .unwrap_err()
            .to_string()
            .contains("no commit pair"));
    }

    #[test]
    fn replay_scores_only_findings_from_the_selected_specialist() {
        let mut report = sample_review_report();
        let mut selected = sample_finding("selected", None, Some("correctness"));
        selected.source.kind = FindingSourceKind::Agent;
        let mut other = sample_finding("other", None, Some("design"));
        other.source.kind = FindingSourceKind::Agent;
        let mut wasteful = sample_finding("wasteful", None, Some("correctness"));
        wasteful.source.kind = FindingSourceKind::Agent;
        wasteful.category = "performance".into();
        report.findings = vec![
            selected,
            other,
            wasteful,
            sample_finding("static", None, Some("correctness")),
        ];
        let labels: Vec<_> = ["selected", "other", "static", "wasteful"]
            .into_iter()
            .map(|fingerprint| KnownVerdict {
                fingerprint: fingerprint.into(),
                title: String::new(),
                message: String::new(),
                verdict: "true_positive".into(),
            })
            .collect();
        let matched = verdicts_for_aspect(&report, "correctness", labels.clone());
        assert_eq!(matched.len(), 1);
        assert_eq!(matched[0].fingerprint, "selected");
        let matched = verdicts_for_aspect(&report, "performance", labels);
        assert_eq!(matched.len(), 1);
        assert_eq!(matched[0].fingerprint, "wasteful");
    }
}
