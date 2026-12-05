use std::collections::BTreeSet;

use autoreview_core::analyzers::kubernetes_release::{
    collect_plain_manifests, compare, compare_plain, Analysis,
};
use autoreview_schema::AgentFinding;

use super::{super::revision, ReviewRun};

pub(super) fn analyze(run: &ReviewRun<'_>) -> (Vec<AgentFinding>, Vec<String>) {
    if run.facts.files.is_empty() || !wants(run, "correctness") && !wants(run, "security") {
        return (Vec::new(), Vec::new());
    }
    let mut warnings = Vec::new();
    let mut result = release_evidence(run).unwrap_or_else(|error| {
        warnings.push(format!(
            "Kubernetes release evidence could not be compared: {error:#}"
        ));
        Analysis::default()
    });
    if wants(run, "correctness") {
        match plain_manifests(run, &result) {
            Ok(findings) => result.findings.extend(findings),
            Err(error) => warnings.push(format!(
                "Kubernetes manifest revisions could not be compared: {error:#}"
            )),
        }
    }
    warnings.extend(
        result
            .warnings
            .into_iter()
            .filter(|gap| wants(run, gap.category))
            .map(|gap| gap.message),
    );
    (result.findings, warnings)
}

fn wants(run: &ReviewRun<'_>, aspect: &str) -> bool {
    run.options
        .aspects
        .as_ref()
        .is_none_or(|values| values.iter().any(|value| value == aspect))
}

fn release_evidence(run: &ReviewRun<'_>) -> anyhow::Result<Analysis> {
    let Some(artifact) = run
        .config
        .artifact_checks
        .kubernetes_release_evidence
        .as_deref()
    else {
        return Ok(Analysis::default());
    };
    let root = &run.options.repo_root;
    let head = &run.facts.head_ref;
    let base = revision::merge_base(root, &run.facts.base_ref, head)?;
    let changed = run
        .facts
        .files
        .iter()
        .flat_map(|file| std::iter::once(file.path.as_str()).chain(file.old_path.as_deref()))
        .collect::<BTreeSet<_>>();
    compare(root, artifact, &base, head, &changed)
}

fn plain_manifests(run: &ReviewRun<'_>, evidence: &Analysis) -> anyhow::Result<Vec<AgentFinding>> {
    let mut after = collect_plain_manifests(run.source_root, &run.facts.files);
    after.retain(|manifest| !manifest.covered_by(evidence));
    if after.is_empty() {
        return Ok(Vec::new());
    }
    let base = revision::merge_base_snapshot(
        &run.options.repo_root,
        &run.facts.base_ref,
        &run.facts.head_ref,
    )?;
    Ok(compare_plain(base.path(), &after))
}
