use autoreview_core::analyzers::qedo;
use autoreview_schema::{AgentFinding, AnalysisCoverageIssue, ModelCheck};

use super::super::static_review::record_tool_issue;
use super::ReviewRun;

/// Checks the Qedo models that the change edits, with those before it.
pub(super) fn append_findings(
    run: &ReviewRun<'_>,
    findings: &mut Vec<AgentFinding>,
    warnings: &mut Vec<String>,
    coverage: &mut Vec<AnalysisCoverageIssue>,
) -> Vec<ModelCheck> {
    let config = &run.config.qedo;
    let wanted = run.options.aspects.as_ref().is_none_or(|aspects| aspects.iter().any(|aspect| aspect == "correctness"));
    if !config.enabled || !wanted || !qedo::edits_models(run.changed_files) {
        return Vec::new();
    }
    let facts = run.facts;
    // The change must not choose the limits of what runs on it.
    let execution = super::super::execution_settings::load_execution(&run.options.repo_root, &facts.base_ref, &facts.head_ref);
    let execution = execution.map(|(execution, _)| execution).unwrap_or_default();
    // Both names of a model that moved, as each side is looked at by name.
    let result = super::super::revision::changed_paths(&run.options.repo_root, &facts.base_ref, &facts.head_ref).and_then(|mut changed| {
        changed.retain(|path| !autoreview_langsupport::is_not_hand_written(run.source_root, path));
        let base = super::super::revision::merge_base_snapshot(&run.options.repo_root, &facts.base_ref, &facts.head_ref)?;
        qedo::compare(base.path(), run.source_root, &changed, config.time_limit_sec, &execution)
    });
    let review = match result {
        Ok(review) => review,
        Err(error) => {
            record_tool_issue(warnings, coverage, qedo::TOOL, "tool_failed", format!("Qedo models could not be checked: {error:#}"));
            return Vec::new();
        }
    };
    for model in &review.models {
        println!("  [qedo] {}:{} {}: {}", qedo::plain(&model.file), model.line, model.result.label(), model.detail);
    }
    for mut gap in review.gaps {
        gap.detail = qedo::plain(&gap.detail);
        println!("  [warn] {}", gap.detail);
        warnings.push(gap.detail.clone());
        let scope = if gap.path.is_some() { "file" } else { "analyzer" };
        coverage.push(AnalysisCoverageIssue { analyzer: qedo::TOOL.into(), reason: gap.reason.into(), scope: scope.into(), path: gap.path, line: None, rule: None, detail: gap.detail });
    }
    findings.extend(review.findings);
    review.models
}
