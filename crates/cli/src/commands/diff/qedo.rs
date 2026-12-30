use autoreview_core::analyzers::qedo;
use autoreview_schema::{AgentFinding, AnalysisCoverageIssue, ModelCheck};

use super::super::revision::{changed_paths, git_bytes, merge_base, merge_base_snapshot};
use super::super::static_review::record_tool_issue;
use super::ReviewRun;

/// Whether code that a change edits can belong to a model from before it.
fn had_models(run: &ReviewRun<'_>, base: &str, changed: &[String]) -> bool {
    if !changed.iter().any(|path| qedo::is_code(path)) {
        return false;
    }
    let git = |arguments: &[&str]| git_bytes(&run.options.repo_root, arguments).unwrap_or_default();
    let is_left_out = |path: &str| autoreview_langsupport::is_not_hand_written(run.source_root, path);
    let any = |files: Vec<u8>, wanted: &dyn Fn(&str) -> bool| {
        let mut files = files.split(|byte| *byte == 0).map(String::from_utf8_lossy);
        // `git grep` names the commit too.
        files.any(|file| wanted(&file) && !is_left_out(file.strip_prefix(&format!("{base}:")).unwrap_or(&file)))
    };
    if any(git(&["ls-tree", "-r", "--full-tree", "--name-only", "-z", base]), &|file| file.ends_with(".qed")) {
        return true;
    }
    let code: Vec<_> = qedo::LANGUAGES.iter().map(|language| format!("*.{language}")).collect();
    let mut arguments = vec!["grep", "-l", "-z", "-I", "-F", "-e", qedo::COMMENT, base, "--"];
    arguments.extend(code.iter().map(String::as_str));
    any(git(&arguments), &|file| !file.is_empty())
}

/// Checks the Qedo models that the change edits, with those before it, and whether
/// models still find their code.
pub(super) fn append_findings(
    run: &ReviewRun<'_>,
    findings: &mut Vec<AgentFinding>,
    warnings: &mut Vec<String>,
    coverage: &mut Vec<AnalysisCoverageIssue>,
) -> Vec<ModelCheck> {
    let config = &run.config.qedo;
    let wanted = run.options.aspects.as_ref().is_none_or(|aspects| aspects.iter().any(|aspect| aspect == "correctness"));
    if !config.enabled || !wanted {
        return Vec::new();
    }
    let facts = run.facts;
    let repo = &run.options.repo_root;
    // Both names of what moved, as each side is looked at by name.
    let changed = changed_paths(repo, &facts.base_ref, &facts.head_ref);
    let base = merge_base(repo, &facts.base_ref, &facts.head_ref).unwrap_or_else(|_| facts.base_ref.clone());
    let mut paths = changed.as_deref().unwrap_or(run.changed_files).to_vec();
    paths.retain(|path| !autoreview_langsupport::is_not_hand_written(run.source_root, path));
    let edits = qedo::edits_models(run.source_root, &paths, |path| git_bytes(repo, &["show", &format!("{base}:{path}")]).ok());
    if !edits && !had_models(run, &base, &paths) {
        return Vec::new();
    }
    // The limits of a linter are not those of the change, and `timeLimitSec`
    // counts only below them.
    let execution = super::super::execution_settings::load_execution(&run.options.repo_root, &facts.base_ref, &facts.head_ref);
    let execution = execution.map(|(execution, _)| execution).unwrap_or_default();
    let sides = changed.and_then(|changed| Ok((changed, merge_base_snapshot(repo, &facts.base_ref, &facts.head_ref)?)));
    let review = match sides {
        Ok((changed, base)) => qedo::compare(base.path(), run.source_root, &changed, config.time_limit_sec, &execution),
        Err(error) => {
            record_tool_issue(warnings, coverage, qedo::TOOL, "tool_failed", format!("Qedo models could not be checked: {error:#}"));
            return Vec::new();
        }
    };
    for model in &review.models {
        println!("  [qedo] {}:{} {}: {}", model.file, model.line, model.result.label(), model.detail);
    }
    for mut gap in review.gaps {
        gap.detail = qedo::plain(&gap.detail);
        println!("  [warn] {}", gap.detail);
        // Nobody needs Qedo for code that may have nothing to do with a model.
        // A warning in the report would make the review incomplete.
        if !edits && gap.reason == "tool_unavailable" {
            continue;
        }
        warnings.push(gap.detail.clone());
        let scope = if gap.path.is_some() { "file" } else { "analyzer" };
        coverage.push(AnalysisCoverageIssue { analyzer: qedo::TOOL.into(), reason: gap.reason.into(), scope: scope.into(), path: gap.path, line: None, rule: None, detail: gap.detail });
    }
    findings.extend(review.findings);
    review.models
}
