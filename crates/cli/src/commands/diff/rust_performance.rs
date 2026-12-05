use std::collections::BTreeSet;

use autoreview_core::analyzers::rust_performance_evidence::{compare, Analysis, TOOL};
use autoreview_schema::{AgentFinding, AnalysisCoverageIssue};

use super::super::revision::merge_base;
use super::ReviewRun;

pub(super) fn append_findings(
    run: &ReviewRun<'_>,
    findings: &mut Vec<AgentFinding>,
    warnings: &mut Vec<String>,
    coverage: &mut Vec<AnalysisCoverageIssue>,
) {
    let Some(artifact) = run
        .config
        .artifact_checks
        .rust_performance_evidence
        .as_deref()
    else {
        return;
    };
    if run.changed_files.is_empty()
        || run
            .options
            .aspects
            .as_ref()
            .is_some_and(|aspects| !aspects.iter().any(|aspect| aspect == "performance"))
    {
        return;
    }
    let messages = match compare_revisions(run, artifact) {
        Ok(analysis) => {
            findings.extend(analysis.findings);
            analysis.warnings
        }
        Err(error) => vec![format!(
            "Rust performance evidence could not be compared: {error:#}"
        )],
    };
    for message in messages {
        super::super::static_review::record_tool_issue(
            warnings,
            coverage,
            TOOL,
            "coverage_incomplete",
            message,
        );
    }
}

fn compare_revisions(run: &ReviewRun<'_>, artifact: &str) -> anyhow::Result<Analysis> {
    let repo = &run.options.repo_root;
    let head = &run.facts.head_ref;
    let base = merge_base(repo, &run.facts.base_ref, head)?;
    let changed = run
        .changed_files
        .iter()
        .map(String::as_str)
        .collect::<BTreeSet<_>>();
    compare(repo, artifact, &base, head, &changed)
}
