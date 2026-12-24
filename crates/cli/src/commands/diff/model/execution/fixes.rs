//! `--execute fix`: checked fixes for the review's findings. Tool patches
//! (clippy, golangci-lint, ast-grep `fix:`) go through the check ladder
//! as they are; for findings with no patch, reproduced ones first, the
//! model fixer writes one. Each result is stored on the finding as
//! `meta.fixVerification`; a fixer patch that no check failed becomes the
//! finding's suggestion, and a tool patch that came out `verified` is
//! marked safe to apply.

use std::path::Path;
use std::time::Instant;

use autoreview_core::execution::fix::check_fix;
use autoreview_core::execution::fixer::{fix_finding, reset, FixerOptions};
use autoreview_core::execution::repro::{self, ReproStatus, Reproduction};
use autoreview_core::execution::Side;
use autoreview_core::Usage;
use autoreview_schema::{
    Finding, FindingSourceKind, FixCheck, FixLabel, FixVerification, PatchSafety, Severity,
    Suggestion,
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
        None => format!("✓ fix {}", verification.label.as_str()),
    }
}

/// Tool patches to check, then findings for the fixer, each capped at
/// `execution.fix.maxFixes`.
fn targets(findings: &[Finding], max: usize, min_severity: Severity) -> (Vec<usize>, Vec<usize>) {
    let has_patch = |f: &Finding| f.suggestion.as_ref().is_some_and(|s| s.patch.is_some());
    let mechanical = findings
        .iter()
        .enumerate()
        .filter(|(_, f)| has_patch(f) && f.source.kind == FindingSourceKind::Analyzer)
        .map(|(index, _)| index)
        .take(max)
        .collect();
    let status = |f: &Finding| Reproduction::of(f).map(|r| r.status);
    let mut model: Vec<usize> = repro::select_targets(findings, findings.len(), min_severity)
        .into_iter()
        .filter(|&index| !has_patch(&findings[index]))
        // A test that passed on the changed code argues against the finding.
        .filter(|&index| status(&findings[index]) != Some(ReproStatus::NotReproduced))
        .collect();
    model.sort_by_key(|&index| status(&findings[index]) != Some(ReproStatus::Reproduced));
    model.truncate(max);
    (mechanical, model)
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
    let (mechanical, model) = targets(findings, env.config.fix.max_fixes, env.config.min_severity);
    if mechanical.is_empty() && model.is_empty() {
        return Ok(());
    }
    println!(
        "  fix:            checking {} tool fix(es), writing up to {}...",
        mechanical.len(),
        model.len()
    );
    let checkout = env.checkout(Side::Head);
    let head = git_path_value(checkout, &["rev-parse", "HEAD"])?;
    let base = merge_base(repo, &review.facts.base_ref, &review.facts.head_ref)?;
    // The repro and probe tests ran here and may have left files behind.
    reset(checkout, &head)?;
    let originals = findings.to_vec();
    let gone = |index: usize| {
        let (base, originals) = (&base, &originals);
        move |patched: &Path, paths: &[String]| -> FixCheck {
            finding_gone(patched, paths, base, &originals[index], originals)
        }
    };
    for index in mechanical {
        if Instant::now() >= deadline {
            break;
        }
        let patch = findings[index]
            .suggestion
            .as_ref()
            .and_then(|s| s.patch.clone())
            .unwrap_or_default();
        let verification = check_fix(env, &findings[index], &patch, 1, &mut gone(index))?;
        reset(checkout, &head)?;
        record(&mut findings[index], &verification, None);
    }
    let backend = build_backend(run.kind, review.config);
    let diff = run.diff();
    let options = FixerOptions {
        backend: backend.as_ref(),
        model: &models.writer,
        max_turns: FIXER_TURNS,
        deadline: Some(deadline),
    };
    for index in model {
        if Instant::now() >= deadline || costs.at_limit_with(review.options.max_usd, usage) {
            break;
        }
        let result = fix_finding(env, &findings[index], &diff, &options, &mut gone(index));
        usage.add(&result.usage);
        match (result.verification, result.patch) {
            (Some(verification), Some(patch)) => {
                record(&mut findings[index], &verification, Some(patch))
            }
            _ => println!(
                "    · no fix: {} — {}",
                findings[index].title, result.reason
            ),
        }
    }
    Ok(())
}

/// Stores `verification` on the finding. A model `patch` becomes the
/// suggestion unless a check failed; a verified tool patch is marked safe.
fn record(finding: &mut Finding, verification: &FixVerification, patch: Option<String>) {
    println!("    {}: {}", marker(verification), finding.title);
    verification.attach(finding);
    let usable = verification.label != FixLabel::Rejected;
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
        (None, Some(suggestion)) if verification.label == FixLabel::Verified => {
            suggestion.safety = PatchSafety::SafeAutofix;
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
