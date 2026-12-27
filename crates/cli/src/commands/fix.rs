//! `autoreview fix <id>`: asks the configured model for a fix to a finding
//! from a saved report, runs the fix check ladder on it in a scratch
//! checkout of the reviewed head, and sends a failed check's output back
//! for another try (`execution.fix.fixRounds`). The result is saved beside
//! the report; `--apply` writes it to the working tree when no check
//! failed.

use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use autoreview_core::execution::fixer::{fix_finding, FixRun, FixerOptions};
use autoreview_core::load_config;
use autoreview_schema::{AgentBackendKind, AutoreviewConfig, FixLabel, ReviewReport, SandboxMode};

use super::apply::{apply_patch_to_repo, note_unparsed, ApplyOutcome};
use super::backend::{backend_available, backend_label, build_backend};
use super::fix_check::{print_verification, scratch, CheckContext};
use super::history::{find_finding_with_target, history_dir_for};

/// Turns the fixer gets to read code before answering.
const FIXER_TURNS: u32 = 16;

pub struct FixOptions {
    pub sandbox: Option<SandboxMode>,
    pub untrusted: bool,
    pub apply: bool,
}

/// The model the fixer uses: the standard-tier model, or the one model a
/// local or OpenAI-compatible backend is configured with.
fn fixer_model(kind: AgentBackendKind, config: &AutoreviewConfig) -> String {
    match kind {
        AgentBackendKind::LocalLlm => config.agents.local_llm.model.clone(),
        AgentBackendKind::OpenAiCompatible => config.agents.open_ai_compatible.model.clone(),
        AgentBackendKind::ClaudeCode | AgentBackendKind::Pi => {
            config.budgets.models.standard.clone()
        }
    }
}

fn reviewed_diff(repo: &Path, merge_base: &str, head: &str) -> anyhow::Result<String> {
    let output = Command::new("git")
        .current_dir(repo)
        .args(["diff", "--no-color", "--no-ext-diff", merge_base, head])
        .output()?;
    anyhow::ensure!(
        output.status.success(),
        "git diff failed: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

pub fn run_fix(repo: &Path, finding_id: &str, options: FixOptions) -> anyhow::Result<()> {
    let history_dir = history_dir_for(repo);
    let Some((finding, target, run_id)) = find_finding_with_target(&history_dir, finding_id, None)?
    else {
        println!("No finding with id '{finding_id}' was found in this repo's recorded run reports at {}.", history_dir.display());
        std::process::exit(1);
    };
    let run_dir = history_dir.join("runs").join(&run_id);
    let report: ReviewReport =
        serde_json::from_slice(&std::fs::read(run_dir.join("report.json"))?)?;
    let config = load_config(&repo.join(".autoreview").join("config.yaml"))?;
    let kind = config.agents.backend;
    anyhow::ensure!(
        backend_available(kind, &config),
        "agent backend '{}' is not available (autoreview doctor can confirm what's installed)",
        backend_label(kind)
    );
    let context = CheckContext {
        repo,
        target: &target,
        report_findings: &report.findings,
        sandbox: options.sandbox,
        untrusted: options.untrusted,
    };
    println!(
        "Fixing finding {finding_id} ({}) in a scratch checkout of the reviewed head...",
        finding.title
    );
    let scratch = scratch(&context)?;
    let diff = reviewed_diff(repo, &scratch.merge_base, &scratch.head)?;
    let env = &scratch.env;
    let model = fixer_model(kind, &config);
    let rounds = 1 + env.config.fix.fix_rounds;
    // The compile check, two commands for Go, and the existing tests can each
    // run twice, and all that again with submodules.
    let runs = (env.config.flake_runs + 6) * if env.without_submodules.is_some() { 2 } else { 1 };
    let per_round = env.config.run_timeout_sec * u64::from(runs);
    let backend = build_backend(kind, &config);
    let fixer = FixerOptions {
        backend: backend.as_ref(),
        model: &model,
        max_turns: FIXER_TURNS,
        deadline: Some(Instant::now() + Duration::from_secs(per_round * u64::from(rounds))),
    };
    let mut gone = scratch.gone_check(&finding, &report.findings);
    let run = fix_finding(env, &finding, &diff, &fixer, &mut gone);
    report_run(&run, &run_dir, finding_id)?;
    let usable = run
        .verification
        .as_ref()
        .is_some_and(|verification| verification.label != FixLabel::Rejected);
    match (&run.patch, usable && options.apply) {
        (Some(patch), true) => apply(repo, patch),
        _ if !usable => std::process::exit(1),
        _ => Ok(()),
    }
}

fn report_run(run: &FixRun, run_dir: &Path, finding_id: &str) -> anyhow::Result<()> {
    let cost = run
        .usage
        .usd
        .map(|usd| format!(", ${usd:.2}"))
        .unwrap_or_default();
    println!("  attempts: {}{cost}", run.attempts);
    for (attempt, why) in run.retries.iter().enumerate() {
        println!("  attempt {} turned down: {why}", attempt + 1);
    }
    if let Some(verification) = &run.verification {
        print_verification(verification);
    }
    if !run.reason.is_empty() {
        println!("  {}", run.reason);
    }
    let Some(patch) = &run.patch else {
        return Ok(());
    };
    let fixes = run_dir.join("fixes");
    std::fs::create_dir_all(&fixes)?;
    let patch_path = fixes.join(format!("{finding_id}.patch"));
    std::fs::write(&patch_path, patch)?;
    if let Some(verification) = &run.verification {
        std::fs::write(
            fixes.join(format!("{finding_id}.json")),
            serde_json::to_vec_pretty(verification)?,
        )?;
    }
    println!("  patch: {}", patch_path.display());
    Ok(())
}

fn apply(repo: &Path, patch: &str) -> anyhow::Result<()> {
    match apply_patch_to_repo(repo, patch)? {
        ApplyOutcome::Applied { unparsed } => {
            println!("Applied the fix. Review it with `git diff` before committing.");
            note_unparsed(&unparsed);
            Ok(())
        }
        ApplyOutcome::FailedCheck { stderr }
        | ApplyOutcome::ApplyFailedAfterCheckPassed { stderr } => {
            anyhow::bail!(
                "the fix does not apply to the working tree: {}",
                stderr.trim()
            )
        }
        ApplyOutcome::RejectedAfterParseFailure { path } => {
            anyhow::bail!("the fix would leave {path} unparsable in the working tree")
        }
    }
}
