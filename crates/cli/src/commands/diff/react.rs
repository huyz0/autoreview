use autoreview_core::analyzers::archgraph_check::react_projects;
use autoreview_schema::{AgentFinding, AnalysisCoverageIssue};

use super::ReviewRun;

pub(super) fn append_findings(
    run: &ReviewRun<'_>,
    findings: &mut Vec<AgentFinding>,
    warnings: &mut Vec<String>,
    coverage: &mut Vec<AnalysisCoverageIssue>,
) {
    let applications = &run.config.artifact_checks.react_next_applications;
    if applications.is_empty()
        || !run
            .changed_files
            .iter()
            .any(|path| react_projects::relevant_change(path))
        || run
            .options
            .aspects
            .as_ref()
            .is_some_and(|aspects| !aspects.iter().any(|aspect| aspect == "correctness"))
    {
        return;
    }
    let comparison = super::super::revision::merge_base_snapshot(
        &run.options.repo_root,
        &run.facts.base_ref,
        &run.facts.head_ref,
    )
    .and_then(|base| {
        react_projects::compare(
            base.path(),
            run.source_root,
            applications,
            run.changed_files,
        )
    });
    match comparison {
        Ok(detected) => findings.extend(detected),
        Err(error) => super::super::static_review::record_tool_issue(
            warnings,
            coverage,
            react_projects::TOOL,
            "scope_unavailable",
            format!("React project comparison failed: {error:#}"),
        ),
    }
}
