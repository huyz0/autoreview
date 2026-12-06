use std::collections::BTreeSet;

use autoreview_core::analyzers::ecosystem_contracts::{Analysis, RESOURCE_TIMEOUT, compare};
use autoreview_schema::AgentFinding;

use super::{super::revision::merge_base, ReviewRun};

const DEFAULT_ARTIFACT: &str = ".autoreview/ecosystem-contracts.json";

pub(super) fn analyze(
    run: &ReviewRun<'_>,
) -> Option<anyhow::Result<(Vec<AgentFinding>, Vec<String>)>> {
    if run.facts.files.is_empty()
        || !["correctness", "security", "performance"]
            .into_iter()
            .any(|category| wants(run, category))
    {
        return None;
    }
    let artifact = run
        .config
        .artifact_checks
        .ecosystem_contracts_evidence
        .as_deref()
        .or_else(|| {
            run.options
                .repo_root
                .join(DEFAULT_ARTIFACT)
                .symlink_metadata()
                .is_ok()
                .then_some(DEFAULT_ARTIFACT)
        })?;
    Some(compare_revisions(run, artifact).map(|analysis| {
        let findings = analysis.findings.into_iter()
            .filter(|finding| wants(run, &finding.category))
            .collect();
        let gaps = analysis
            .gaps
            .into_iter()
            .filter(|gap| wants(run, gap.category))
            .map(|gap| gap.message)
            .collect();
        (findings, gaps)
    }))
}

fn wants(run: &ReviewRun<'_>, category: &str) -> bool {
    run.options
        .aspects
        .as_ref()
        .is_none_or(|aspects| aspects.iter().any(|aspect| aspect == category))
}

fn compare_revisions(run: &ReviewRun<'_>, artifact: &str) -> anyhow::Result<Analysis> {
    let repo = &run.options.repo_root;
    let head = &run.facts.head_ref;
    let base = merge_base(repo, &run.facts.base_ref, head)?;
    let changed = run
        .facts
        .files
        .iter()
        .flat_map(|file| std::iter::once(file.path.as_str()).chain(file.old_path.as_deref()))
        .collect::<BTreeSet<_>>();
    compare(repo, artifact, &base, head, &changed)
}

pub(super) fn prefer_resource_timeout(findings: &mut Vec<AgentFinding>, evidence: &[AgentFinding]) {
    let proved: BTreeSet<_> = evidence
        .iter()
        .filter(|finding| finding.source.rule_id.as_deref() == Some(RESOURCE_TIMEOUT))
        .map(anchor)
        .collect();
    if proved.is_empty() {
        return;
    }
    findings.retain(|finding| {
        finding.source.rule_id.as_deref() != Some("rust-timeout-consumes-join-handle")
            || !proved.contains(&anchor(finding))
    });
}

fn anchor(finding: &AgentFinding) -> (&str, u32) {
    (&finding.location.path, finding.location.range.start_line)
}
