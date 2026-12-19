use std::path::Path;
use std::time::Instant;

use super::{build_backend, cheap_model_for, record_gap, ModelCosts, ModelRun, ReviewRun};
use autoreview_schema::{AnalysisCoverageIssue, CriterionResult, Finding, SuppressedFinding, Tier};

fn semantic_rules(run: &ReviewRun<'_>) -> std::collections::HashSet<String> {
    let mut semantic_ids = autoreview_core::semantic_rule_ids(run.packs);
    semantic_ids.extend(autoreview_core::rust_review_semantic_ids().map(str::to_owned));
    semantic_ids.extend([
        "message-chain".to_string(),
        "feature-envy".to_string(),
        "data-clump".to_string(),
        "excessive-comment-padding".to_string(),
        "divergent-change".to_string(),
        "data-class".to_string(),
        "refused-bequest".to_string(),
        "unused-import".to_string(),
        "unused-private-field".to_string(),
        "unused-private-method".to_string(),
        "duplicate-string-literal".to_string(),
        "swallowed-exception".to_string(),
        "iterator-err-not-checked".to_string(),
        "double-checked-locking-no-volatile".to_string(),
        "concurrent-modification-during-foreach".to_string(),
        "loopvar-capture-pre-1.22".to_string(),
        "loopvar-address-pre-1.22".to_string(),
        "typed-nil-interface-return".to_string(),
        "append-shared-backing-array".to_string(),
        // go-{command-injection,sql-injection,path-traversal}-taint are
        // NOT listed here — they're kind: taint YAML rules with
        // semantic: true declared in the rule file itself, so
        // autoreview_core::semantic_rule_ids() (which walks the whole
        // rules-builtin tree, not just pattern-kind rules) already
        // includes them. Adding a future taint rule means adding a YAML
        // file, not editing this list.
    ]);
    semantic_ids
}

/// Rule definitions and past false-positive notes for the findings the
/// verify pass will check. Missing history or an unknown rule just means
/// less evidence, never a failed review.
fn verify_evidence(run: &ReviewRun<'_>, selected: &[&Finding]) -> autoreview_core::VerifyEvidence {
    let mut evidence = autoreview_core::VerifyEvidence::default();
    for finding in selected {
        let Some(rule) = finding.source.rule_id.as_deref() else {
            continue;
        };
        if evidence.rule_definitions.contains_key(rule) {
            continue;
        }
        if let Some(definition) = autoreview_core::find_rule_definition(rule, run.packs) {
            evidence
                .rule_definitions
                .insert(rule.to_string(), definition.yaml);
        }
    }
    let keys: std::collections::HashSet<&str> = selected
        .iter()
        .filter_map(|finding| autoreview_core::VerifyEvidence::feedback_key(finding))
        .collect();
    let history = super::super::super::history::history_dir_for(&run.options.repo_root);
    let rows = autoreview_core::HistoryStore::open(&history)
        .and_then(|store| store.fp_feedback_with_notes())
        .unwrap_or_default();
    for row in rows {
        if !keys.contains(row.rule_id_or_aspect.as_str()) {
            continue;
        }
        let notes = evidence
            .false_positive_notes
            .entry(row.rule_id_or_aspect)
            .or_default();
        if !notes.contains(&row.note) {
            notes.push(row.note);
        }
    }
    evidence
}

pub(super) fn verify_findings(
    run: &ModelRun<'_>,
    findings: Vec<Finding>,
    costs: &mut ModelCosts,
    coverage: &mut Vec<AnalysisCoverageIssue>,
) -> (Vec<Finding>, Vec<SuppressedFinding>) {
    let config = run.review.config;
    if !config.verify.enabled || run.review.options.static_only || run.plan.tier == Tier::Quick {
        return (findings, Vec::new());
    }
    let rules = semantic_rules(run.review);
    let noisy = &config.verify.noisy_categories;
    let selected = autoreview_core::select_for_verification(&findings, noisy, &rules);
    let count = selected.len();
    if count == 0 {
        return (findings, Vec::new());
    }
    if let Some(reason) = unavailable_reason(run, costs) {
        record_gap(
            coverage,
            "verify",
            reason,
            format!("{count} selected finding(s) could not be verified."),
        );
        return (findings, Vec::new());
    }
    let evidence = verify_evidence(run.review, &selected);
    let max_usd = run.review.options.max_usd;
    println!("\n  verify:         checking {count} finding(s) against the diff...");
    let backend = build_backend(run.kind, config);
    let result = autoreview_core::run_verify_pass_with_budget(
        backend.as_ref(),
        findings,
        &run.diff(),
        autoreview_core::VerifyOptions {
            model: cheap_model_for(run.kind, config),
            max_turns: 4,
            cwd: run.review.source_root,
            noisy_categories: noisy,
            semantic_rule_ids: &rules,
            budget: autoreview_core::VerifyBudget {
                remaining_usd: max_usd.map(|limit| limit - costs.usd.unwrap_or_default()),
                deadline: Some(run.deadline),
            },
            concurrency: run.max_concurrency(),
            evidence: &evidence,
        },
    );
    if result.completed < count {
        record_gap(
            coverage,
            "verify",
            "verification_incomplete",
            format!(
                "Verified {} of {count} selected finding(s). Attempted {}.",
                result.completed, result.checked,
            ),
        );
    }
    if !result.suppressed.is_empty() {
        println!("  [verify] refuted {} finding(s):", result.suppressed.len());
        for item in &result.suppressed {
            println!(
                "    - {} ({})",
                item.finding.title, item.finding.location.path
            );
        }
    }
    costs.record("verify".into(), &result.usage, result.wall_ms);
    (result.kept, result.suppressed)
}

pub(super) fn verify_spec(
    run: &ModelRun<'_>,
    costs: &mut ModelCosts,
    coverage: &mut Vec<AnalysisCoverageIssue>,
) -> Vec<CriterionResult> {
    if run.review.options.static_only || run.plan.tier == Tier::Quick {
        return Vec::new();
    }
    let spec = match read_spec(&run.review.options.repo_root) {
        Ok(Some(spec)) => spec,
        Ok(None) => return Vec::new(),
        Err(err) => {
            record_gap(coverage, "spec_verify", "spec_unavailable", err.to_string());
            return Vec::new();
        }
    };
    if let Some(reason) = unavailable_reason(run, costs) {
        record_gap(
            coverage,
            "spec_verify",
            reason,
            format!(
                "{} acceptance criterion/criteria could not be verified.",
                spec.criteria.len()
            ),
        );
        return Vec::new();
    }
    println!(
        "\n  spec:           checking {} acceptance criterion/criteria against the diff...",
        spec.criteria.len()
    );
    let config = run.review.config;
    let backend = build_backend(run.kind, config);
    let result = autoreview_core::run_spec_verify_with(
        backend.as_ref(),
        &spec,
        &run.diff(),
        autoreview_core::SpecVerifySettings {
            model: cheap_model_for(run.kind, config),
            max_turns: 4,
            cwd: run.review.source_root,
            deadline: Some(run.deadline),
        },
    );
    if !result.completed {
        record_gap(
            coverage,
            "spec_verify",
            "verification_incomplete",
            "No valid verdicts were returned for the acceptance criteria.".into(),
        );
    }
    for criterion in &result.results {
        use autoreview_schema::CriterionVerdict::*;
        let marker = match criterion.verdict {
            Satisfied => "✓",
            NotSatisfied => "✗",
            Uncertain => "?",
        };
        println!("    {marker} {}", criterion.criterion);
    }
    costs.record("spec_verify".into(), &result.usage, result.wall_ms);
    result.results
}

pub(super) fn unavailable_reason(run: &ModelRun<'_>, costs: &ModelCosts) -> Option<&'static str> {
    if Instant::now() >= run.deadline || costs.at_limit(run.review.options.max_usd) {
        Some("budget_exhausted")
    } else if !run.judge_available() {
        Some("backend_unavailable")
    } else {
        None
    }
}

fn read_spec(repo: &Path) -> anyhow::Result<Option<autoreview_schema::AcceptanceSpec>> {
    match std::fs::read_to_string(repo.join(".autoreview/spec.md")) {
        Ok(contents) if super::super::super::spec::has_only_declared_removals(&contents) => {
            Ok(None)
        }
        Ok(contents) => autoreview_core::parse_spec(&contents)
            .map(Some)
            .ok_or_else(|| {
                anyhow::anyhow!(".autoreview/spec.md requires a title and acceptance criteria.")
            }),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(anyhow::anyhow!("could not read .autoreview/spec.md: {err}")),
    }
}
