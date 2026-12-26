//! `--execute fix`: checked fixes for the review's findings. Tool patches
//! (clippy, golangci-lint, ast-grep `fix:`) go through the check ladder
//! as they are. For correctness findings, reproduced ones and what probes
//! caught first, the patch that the reviewer suggested is checked, and the
//! model fixer writes one if there is none or a check failed. Each result
//! is stored on the finding as `meta.fixVerification`. If the finding
//! carries a patch, it is always the result of that one. A fixer patch that
//! no check failed becomes the finding's suggestion, and a tool patch that
//! came out `verified` is marked safe to apply.

use std::path::Path;
use std::time::Instant;

use autoreview_core::execution::fix::check_fix;
use autoreview_core::execution::fixer::{fix_finding, reset, FixerOptions};
use autoreview_core::execution::repro;
use autoreview_core::execution::reviewer_patch::rebuild;
use autoreview_core::execution::{ExecutionEnv, Side};
use autoreview_core::Usage;
use autoreview_schema::{
    Finding, FindingSourceKind, FixCheck, FixLabel, FixVerification, PatchSafety, Severity,
    Suggestion, FIX_META_KEY,
};

use super::super::super::super::fix_check::finding_gone;
use super::super::super::super::revision::{git_path_value, merge_base};
use super::super::{build_backend, ModelCosts, ModelRun};
use super::{Models, Prepared};

/// Turns the fixer gets to read code before answering.
const FIXER_TURNS: u32 = 16;

/// What one finding's fix came to, for the summary line.
fn marker(verification: &FixVerification) -> String {
    match verification.failure() {
        Some(check) => format!("✗ fix rejected at {}", check.kind.label()),
        None if verification.label == FixLabel::Unchecked => "· fix unchecked".into(),
        None => format!("✓ fix {}", verification.label.as_str()),
    }
}

fn has_patch(finding: &Finding) -> bool {
    finding.suggestion.as_ref().is_some_and(|suggestion| suggestion.patch.is_some())
}

/// Tool patches to check, at most `max`, then all findings that the fixer
/// may take, in the order it takes them.
fn targets(findings: &[Finding], max: usize, min_severity: Severity) -> (Vec<usize>, Vec<usize>) {
    let from_tool = |f: &Finding| has_patch(f) && f.source.kind == FindingSourceKind::Analyzer;
    let mechanical = (0..findings.len()).filter(|&index| from_tool(&findings[index])).take(max).collect();
    let mut model = repro::select_fix_targets(findings, findings.len(), min_severity);
    model.retain(|&index| !from_tool(&findings[index]));
    (mechanical, model)
}

/// Runs the checks on the patch that `finding` carries, and leaves the
/// checkout as it was. `None`, with a note, if they could not run.
fn check_own_patch(
    env: &ExecutionEnv,
    head: &str,
    finding: &Finding,
    gone: &mut dyn FnMut(&Path, &[String]) -> FixCheck,
) -> anyhow::Result<Option<FixVerification>> {
    let patch = finding.suggestion.as_ref().and_then(|s| s.patch.as_deref()).unwrap_or_default();
    let checked = check_fix(env, finding, patch, 1, gone);
    reset(env, head)?;
    Ok(checked.map_err(|err| println!("    ? fix not checked: {} — {err:#}", finding.title)).ok())
}

/// Checks the patch that the reviewer suggested, if any. Whether it can stay,
/// so that the fixer isn't needed: nothing failed, and it is shown to fix a
/// bug that a test showed. One that does more than edit the finding's file, or
/// doesn't say clearly where, is not run.
fn reviewer_patch_holds(
    env: &ExecutionEnv,
    head: &str,
    finding: &mut Finding,
    gone: &mut dyn FnMut(&Path, &[String]) -> FixCheck,
) -> anyhow::Result<bool> {
    let Some(patch) = finding.suggestion.as_mut().and_then(|suggestion| suggestion.patch.as_mut()) else {
        return Ok(false);
    };
    match rebuild(env.checkout(Side::Head), &finding.location.path, patch) {
        Ok(rebuilt) => *patch = rebuilt,
        Err(why) => {
            record(finding, &FixVerification::not_run(format!("not run: {why}")), None);
            return Ok(false);
        }
    }
    let Some(verification) = check_own_patch(env, head, finding, gone)? else {
        return Ok(false);
    };
    record(finding, &verification, None);
    Ok(match verification.label {
        FixLabel::Verified => true,
        FixLabel::Builds | FixLabel::Unchecked => !repro::is_reproduced(finding),
        FixLabel::Rejected => false,
    })
}

pub(super) fn fix_findings(
    run: &ModelRun<'_>,
    prepared: &Prepared,
    models: &Models,
    deadline: Instant,
    findings: &mut [Finding],
    costs: &ModelCosts,
    usage: &mut Usage,
) -> anyhow::Result<()> {
    let review = run.review;
    let repo = &review.options.repo_root;
    let env = &prepared.env;
    let max = env.config.fix.max_fixes;
    let (mechanical, model) = targets(findings, max, env.config.min_severity);
    if mechanical.is_empty() && model.is_empty() {
        return Ok(());
    }
    println!(
        "  fix:            checking {} tool fix(es), then {} other finding(s), writing up to {}...",
        mechanical.len(),
        model.len(),
        model.len().min(max)
    );
    let checkout = env.checkout(Side::Head);
    let head = git_path_value(checkout, &["rev-parse", "HEAD"])?;
    // Tests that ran without bwrap can have left files.
    reset(env, &head)?;
    let base = merge_base(repo, &review.facts.base_ref, &review.facts.head_ref)?;
    let originals = findings.to_vec();
    let gone = |index: usize| {
        let (base, originals) = (&base, &originals);
        move |patched: &Path, _: &[String]| -> FixCheck {
            finding_gone(patched, base, &originals[index], originals)
        }
    };
    for index in mechanical {
        if Instant::now() >= deadline {
            break;
        }
        if let Some(verification) = check_own_patch(env, &head, &findings[index], &mut gone(index))? {
            record(&mut findings[index], &verification, None);
        }
    }
    let backend = build_backend(run.kind, review.config);
    let diff = run.diff();
    let options = FixerOptions {
        backend: backend.as_ref(),
        model: &models.writer,
        max_turns: FIXER_TURNS,
        deadline: Some(deadline),
    };
    let mut left = max;
    let (mut accepted, mut failed): (Vec<usize>, Vec<usize>) = (Vec::new(), Vec::new());
    let (proven, others): (Vec<usize>, Vec<usize>) = model.into_iter().partition(|&index| repro::is_reproduced(&findings[index]));
    for group in [proven, others] {
        // The patches that are there come first, as one can fix more than its
        // own finding. Only the fixer costs money.
        let mut open = Vec::new();
        for index in group {
            if Instant::now() >= deadline {
                break;
            }
            let holds = reviewer_patch_holds(env, &head, &mut findings[index], &mut gone(index)).or_else(|err| {
                println!("    ? fix not checked: {} — {err:#}", findings[index].title);
                reset(env, &head).map(|()| false)
            })?;
            if holds { &mut accepted } else { &mut open }.push(index);
        }
        for index in open {
            if Instant::now() >= deadline {
                break;
            }
            if fixed_by_another(env, &head, findings, index, &accepted, &mut gone(index))? {
                continue;
            }
            if left == 0 || costs.at_limit_with(review.options.max_usd, usage) {
                failed.push(index);
                continue;
            }
            left -= 1;
            let result = fix_finding(env, &findings[index], &diff, &options, &mut gone(index));
            usage.add(&result.usage);
            let fixed = result.verification.as_ref().is_some_and(|verification| verification.label != FixLabel::Rejected);
            match (result.verification, result.patch) {
                (Some(verification), Some(patch)) => record(&mut findings[index], &verification, Some(patch)),
                _ => println!("    · no fix: {} — {}", findings[index].title, result.reason),
            }
            if fixed { &mut accepted } else { &mut failed }.push(index);
        }
    }
    // A later fix can also be right for these.
    for index in failed {
        if Instant::now() >= deadline {
            break;
        }
        fixed_by_another(env, &head, findings, index, &accepted, &mut gone(index))?;
    }
    Ok(())
}

/// Takes back each fix written here whose patch would show a credential, as it
/// also holds lines around the change. What the reviewer wrote was checked
/// for that before.
pub(super) fn withhold_credentials(before: &[Finding], findings: &mut [Finding], covers: impl Fn(&str, u32, u32) -> bool) {
    let patch = |finding: &Finding| finding.suggestion.as_ref().and_then(|suggestion| suggestion.patch.clone());
    for (finding, before) in findings.iter_mut().zip(before) {
        let Some(written) = patch(finding).filter(|written| Some(written) != patch(before).as_ref()) else {
            continue;
        };
        if shown_lines(&written).iter().any(|(path, first, last)| covers(path, *first, *last)) {
            println!("    ? fix left out, as it would show a credential: {}", finding.title);
            finding.suggestion = before.suggestion.clone();
            if let Some(meta) = &mut finding.meta {
                meta.remove(FIX_META_KEY);
            }
        }
    }
}

/// The file and the first and last old line of each hunk in a patch that
/// autoreview wrote.
fn shown_lines(patch: &str) -> Vec<(&str, u32, u32)> {
    let (mut path, mut shown) = ("", Vec::new());
    for line in patch.lines() {
        if let Some(name) = line.strip_prefix("diff --git a/") {
            // The same name twice, with " b/" between.
            path = &name[..name.len().saturating_sub(3) / 2];
        } else if let Some((start, count)) = line.strip_prefix("@@ -").and_then(|rest| rest.split(' ').next()?.split_once(',')) {
            let (start, count): (u32, u32) = (start.parse().unwrap_or(0), count.parse().unwrap_or(u32::MAX));
            shown.push((path, start, start.saturating_add(count.saturating_sub(1))));
        }
    }
    shown
}

/// Whether the fix of an `accepted` finding in the same file also makes the
/// test pass that showed this one. A test for a finding and a probe often show
/// the same bug. That fix then becomes this finding's too, in place of a
/// patch of its own that isn't shown to work.
fn fixed_by_another(
    env: &ExecutionEnv,
    head: &str,
    findings: &mut [Finding],
    index: usize,
    accepted: &[usize],
    gone: &mut dyn FnMut(&Path, &[String]) -> FixCheck,
) -> anyhow::Result<bool> {
    let finding = &findings[index];
    if !repro::is_reproduced(finding) {
        return Ok(false);
    }
    let same_file = |&&other: &&usize| findings[other].location.path == finding.location.path;
    for &other in accepted.iter().filter(same_file) {
        let mut fixed = Finding { suggestion: findings[other].suggestion.clone(), ..finding.clone() };
        let verification = check_own_patch(env, head, &fixed, gone)?;
        if let Some(verification) = verification.filter(|verification| verification.label == FixLabel::Verified) {
            println!("    = the fix for \"{}\" fixes this too:", findings[other].title);
            record(&mut fixed, &verification, None);
            if let Some(suggestion) = &mut fixed.suggestion {
                suggestion.description += &format!(" (The fix for \"{}\", which works here too. Apply it once.)", findings[other].title);
            }
            findings[index] = fixed;
            return Ok(true);
        }
    }
    Ok(false)
}

/// Stores what the checks of the finding's own patch showed, or of the
/// fixer's `patch`. That becomes the suggestion unless a check failed; then
/// a patch that the finding already has keeps its own result. A verified
/// tool patch is marked safe.
fn record(finding: &mut Finding, verification: &FixVerification, patch: Option<String>) {
    println!("    {}: {}", marker(verification), finding.title);
    let usable = verification.label != FixLabel::Rejected;
    if patch.is_some() && !usable && has_patch(finding) {
        return;
    }
    verification.attach(finding);
    let from_model = finding.source.kind == FindingSourceKind::Agent;
    match (patch, &mut finding.suggestion) {
        (Some(patch), _) if usable => {
            finding.suggestion = Some(Suggestion {
                description: format!(
                    "Fix written by the model and checked by autoreview ({}).",
                    verification.label.as_str()
                ),
                patch: Some(patch),
                safety: PatchSafety::NeedsReview,
            });
        }
        (None, Some(suggestion)) if verification.label == FixLabel::Verified && !from_model => {
            suggestion.safety = PatchSafety::SafeAutofix;
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fix_next_to_a_credential_is_taken_back() {
        let finding = |patch: Option<&str>, meta: serde_json::Value| -> Finding {
            serde_json::from_value(serde_json::json!({
                "id": "f1", "fingerprints": {"primary": "p"}, "source": {"kind": "agent", "tool": "claude-code"},
                "category": "correctness", "severity": "low", "confidence": 1.0, "title": "t", "message": "m",
                "location": {"path": "a b.py", "range": {"startLine": 6}, "snippet": "", "side": "new"},
                "suggestion": patch.map(|patch| serde_json::json!({"description": "d", "patch": patch, "safety": "needs-review"})),
                "meta": meta
            }))
            .unwrap()
        };
        let file = |changed: &str| format!("one\ntwo\nKEY\nfour\nfive\n{changed}\nseven\neight\nnine\nten\n");
        let patch = autoreview_core::text_edits::unified_diff("a b.py", &file("six"), &file("SIX")).unwrap();
        assert_eq!(shown_lines(&patch), [("a b.py", 3, 9)]);
        let fixed = finding(Some(&patch), serde_json::json!({"fixVerification": {"label": "verified", "checks": []}, "reproduction": 1}));
        for (own, key, kept) in [(None, 3, false), (Some("own"), 9, false), (None, 2, true), (None, 10, true), (Some(patch.as_str()), 3, true)] {
            let before = finding(own, serde_json::json!({}));
            let mut after = [fixed.clone()];
            withhold_credentials(std::slice::from_ref(&before), &mut after, |path, first, last| path == "a b.py" && (first..=last).contains(&key));
            assert_eq!(after[0].suggestion, if kept { fixed.suggestion.clone() } else { before.suggestion }, "{key}");
            assert_eq!(FixVerification::of(&after[0]).is_some(), kept);
            assert!(after[0].meta.as_ref().unwrap().contains_key("reproduction"));
        }
    }

    #[test]
    fn a_verified_tool_patch_is_marked_safe_and_a_rejected_model_patch_is_not_offered() {
        use autoreview_schema::{FixCheckKind, FixCheckStatus};
        let mut finding: Finding = serde_json::from_value(serde_json::json!({
            "id": "f1", "fingerprints": {"primary": "p"},
            "source": {"kind": "analyzer", "tool": "clippy"},
            "category": "style", "severity": "low", "confidence": 1.0, "title": "t", "message": "m",
            "location": {"path": "a.rs", "range": {"startLine": 1}, "snippet": "", "side": "new"},
            "suggestion": {"description": "d", "patch": "p", "safety": "needs-review"}
        }))
        .unwrap();
        let check = |kind, status| FixCheck {
            kind,
            status,
            command: None,
            detail: String::new(),
        };
        let verified = FixVerification::from_checks(
            vec![
                check(FixCheckKind::Applies, FixCheckStatus::Passed),
                check(FixCheckKind::FindingGone, FixCheckStatus::Passed),
                check(FixCheckKind::ExistingTests, FixCheckStatus::Passed),
            ],
            1,
        );
        record(&mut finding, &verified, None);
        assert_eq!(
            finding.suggestion.as_ref().unwrap().safety,
            PatchSafety::SafeAutofix
        );
        assert!(FixVerification::of(&finding).is_some());

        let rejected = FixVerification::from_checks(
            vec![check(FixCheckKind::Applies, FixCheckStatus::Failed)],
            1,
        );
        finding.suggestion = None;
        record(&mut finding, &rejected, Some("model patch".into()));
        assert!(finding.suggestion.is_none());
    }
}
