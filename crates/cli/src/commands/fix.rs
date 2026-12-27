//! `autoreview fix <id>`: asks the configured model for a fix to a finding
//! from a saved report, runs the fix check ladder on it in a scratch
//! checkout of the reviewed head, and sends a failed check's output back
//! for another try (`execution.fix.fixRounds`). If no test shows the finding
//! yet, it first writes one. The result is saved beside
//! the report, where `autoreview apply` finds it; `--apply` writes it to the
//! working tree at once when no check failed.

use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::Context;
use autoreview_core::execution::fixer::{fix_finding, FixRun, FixerOptions};
use autoreview_core::{git_diff_numstat, load_config};
use autoreview_schema::{AgentBackendKind, AutoreviewConfig, Finding, FixLabel, FixVerification, PatchSafety, ReviewReport, SandboxMode, Suggestion};

use super::apply::{apply_patch_to_repo, note_unparsed, ApplyOutcome};
use super::backend::{backend_available, backend_label, build_backend};
use super::diff::diff_about;
use super::fix_check::{both_sides, print_verification, scratch, warn, CheckContext};
use super::fix_test::{needs_test, note_failed_test, take_saved_test, write_test, Models};
use super::history::{find_finding_with_target, history_dir_for};
use super::rules::cheap_model_for;

/// Turns the fixer gets to read code before answering.
const FIXER_TURNS: u32 = 16;

pub struct FixOptions {
    pub sandbox: Option<SandboxMode>,
    pub untrusted: bool,
    pub apply: bool,
    /// Use a test that an earlier `fix` wrote, or write one if there is none.
    pub test: bool,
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

pub fn run_fix(repo: &Path, finding_id: &str, options: FixOptions) -> anyhow::Result<()> {
    let history_dir = history_dir_for(repo);
    let Some((mut finding, target, run_id)) = find_finding_with_target(&history_dir, finding_id, None)?
    else {
        println!("No finding with id '{finding_id}' was found in this repo's recorded run reports at {}.", history_dir.display());
        std::process::exit(1);
    };
    let run_dir = history_dir.join("runs").join(&run_id);
    if options.test {
        take_saved_test(&run_dir, &mut finding)?;
    }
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
    let root = repo.to_string_lossy();
    let files = git_diff_numstat(&root, &scratch.merge_base, &scratch.head)?;
    let place = (finding.location.path.as_str(), finding.location.range.start_line);
    let diff = diff_about(repo, &scratch.merge_base, &scratch.head, &files, place);
    let env = &scratch.env;
    let model = fixer_model(kind, &config);
    let backend = build_backend(kind, &config);
    if options.test && needs_test(&finding) {
        let commits = [scratch.merge_base.as_str(), &scratch.head];
        match both_sides(repo, commits, env.sandbox, env.config.clone(), &mut warn) {
            Ok((env, _dirs)) => {
                let models = Models { writer: model.clone(), judge: cheap_model_for(kind, &config).to_string() };
                write_test(&env, backend.as_ref(), &models, &diff, &run_dir, &mut finding)?;
            }
            Err(err) => println!("  [note] no test is written, as the code before the change can't be checked out: {err:#}"),
        }
    }
    scratch.build_tests(&finding)?;
    let rounds = 1 + env.config.fix.fix_rounds;
    // The compile check, two commands for Go, and the existing tests can each
    // run twice, and all that again with submodules.
    let runs = (env.config.flake_runs + 6) * if env.without_submodules.is_some() { 2 } else { 1 };
    let per_round = env.config.run_timeout_sec * u64::from(runs);
    let fixer = FixerOptions {
        changed: &files,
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
    if options.test && run.failed_test && !usable {
        note_failed_test(&run_dir, finding_id);
    }
    match (&run.patch, usable && options.apply) {
        (Some(patch), true) => apply(repo, patch),
        _ if !usable => std::process::exit(1),
        _ => {
            println!("  {}", how_to_apply(&run_dir, finding.clone(), run.patch.as_deref())?);
            Ok(())
        }
    }
}

/// What `apply` does now, for `finding` as it is in the report and the fixer's
/// `patch`.
fn how_to_apply(run_dir: &Path, mut finding: Finding, patch: Option<&str>) -> anyhow::Result<String> {
    take_saved_fix(run_dir, &mut finding)?;
    let id = &finding.id;
    if finding.suggestion.as_ref().and_then(|suggestion| suggestion.patch.as_deref()) == patch {
        return Ok(format!("Apply it with `autoreview apply {id}`."));
    }
    let label = FixVerification::of(&finding).map_or("", |earlier| earlier.label.as_str());
    Ok(format!("`autoreview apply {id}` applies the patch in the report instead, as that one is {label}. Use `git apply` for this one."))
}

/// The suggestion for a `patch` that the fixer wrote and no check turned down.
pub(crate) fn written_by_fixer(patch: String) -> Suggestion {
    Suggestion {
        description: "Fix written by the model and checked by autoreview.".into(),
        patch: Some(patch),
        safety: PatchSafety::NeedsReview,
    }
}

/// Gives `finding`, from the report in `run_dir`, the fix that `report_run`
/// saved for it later. Not one that failed a check, or that less was shown
/// about than about the patch that the finding has.
pub(crate) fn take_saved_fix(run_dir: &Path, finding: &mut Finding) -> anyhow::Result<()> {
    let file = |kind: &str| run_dir.join("fixes").join(format!("{}.{kind}", finding.id));
    if !file("json").exists() {
        return Ok(());
    }
    let read = |kind: &str| std::fs::read_to_string(file(kind)).with_context(|| format!("cannot read {}", file(kind).display()));
    let verification = serde_json::from_str(&read("json")?).with_context(|| format!("cannot read {}", file("json").display()))?;
    // Only the fixer's are saved there.
    let verification = FixVerification { by_model: true, ..verification };
    let patch = read("patch")?;
    let has_patch = finding.suggestion.as_ref().is_some_and(|suggestion| suggestion.patch.is_some());
    let earlier = FixVerification::of(finding).filter(|_| has_patch).map_or(FixLabel::Rejected, |earlier| earlier.label);
    if verification.label != FixLabel::Rejected && strength(verification.label) >= strength(earlier) {
        verification.attach(finding);
        finding.suggestion = Some(written_by_fixer(patch));
    }
    Ok(())
}

/// How much was shown about a fix with this label.
fn strength(label: FixLabel) -> u8 {
    match label {
        FixLabel::Rejected => 0,
        FixLabel::Unchecked => 1,
        FixLabel::Builds => 2,
        FixLabel::Verified => 3,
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
    let checks_path = fixes.join(format!("{finding_id}.json"));
    // What another patch passed is never beside this one, whatever stops this.
    std::fs::write(&checks_path, "")?;
    std::fs::write(&patch_path, patch)?;
    if let Some(verification) = &run.verification {
        std::fs::write(
            checks_path,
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_saved_fix_is_taken_unless_more_was_shown_about_the_patch_in_the_report() {
        let checked = |label: &str| json!({"label": label, "checks": []});
        let patch = |patch: serde_json::Value| json!({"description": "d", "patch": patch, "safety": "needs-review"});
        for (suggestion, earlier, saved, taken) in [
            (json!(null), None, Some("unchecked"), true),
            (json!(null), None, Some("rejected"), false),
            (json!(null), None, None, false),
            (patch(json!("old")), None, Some("unchecked"), true),
            (patch(json!("old")), None, Some("rejected"), false),
            (patch(json!(null)), Some("verified"), Some("builds"), true),
            (patch(json!("old")), Some("rejected"), Some("unchecked"), true),
            (patch(json!("old")), Some("builds"), Some("builds"), true),
            (patch(json!("old")), Some("builds"), Some("verified"), true),
            (patch(json!("old")), Some("builds"), Some("unchecked"), false),
            (patch(json!("old")), Some("verified"), Some("builds"), false),
        ] {
            let case = format!("{suggestion} {earlier:?} {saved:?}");
            let mut finding: Finding = serde_json::from_value(json!({
                "id": "f1", "fingerprints": {"primary": "p"}, "source": {"kind": "agent", "tool": "t"},
                "category": "correctness", "severity": "high", "confidence": 1.0, "title": "t", "message": "m",
                "location": {"path": "a.py", "range": {"startLine": 1}, "snippet": "", "side": "new"},
                "suggestion": suggestion, "meta": earlier.map(|label| json!({"fixVerification": checked(label)}))
            }))
            .unwrap();
            let before = serde_json::to_value(&finding).unwrap();
            let dir = tempfile::tempdir().unwrap();
            if let Some(label) = saved {
                let verification = serde_json::from_value(checked(label)).unwrap();
                let run = FixRun { patch: Some("new".into()), verification: Some(verification), ..FixRun::default() };
                report_run(&run, dir.path(), "f1").unwrap();
            }
            if saved.is_some_and(|label| label != "rejected") {
                let how = how_to_apply(dir.path(), finding.clone(), Some("new")).unwrap();
                let instead = format!("as that one is {}.", earlier.unwrap_or_default());
                assert!(how.contains(if taken { "Apply it with `autoreview apply f1`" } else { &instead }), "{case}: {how}");
            }
            take_saved_fix(dir.path(), &mut finding).unwrap();
            if taken {
                assert_eq!(finding.suggestion.as_ref().unwrap().patch.as_deref(), Some("new"), "{case}");
                let verification = FixVerification::of(&finding).unwrap();
                assert_eq!((verification.label.as_str(), verification.by_model), (saved.unwrap(), true), "{case}");
            } else {
                assert_eq!(serde_json::to_value(&finding).unwrap(), before, "{case}");
            }
        }
    }
}
