use std::collections::BTreeSet;

use anyhow::Context;
use autoreview_core::analyzers::rust_performance_evidence::{compare, Analysis};

use super::super::revision::merge_base;
use super::ReviewRun;

pub(super) fn analyze(run: &ReviewRun<'_>) -> Option<anyhow::Result<Analysis>> {
    let artifact = run
        .config
        .artifact_checks
        .rust_performance_evidence
        .as_deref()?;
    if run.changed_files.is_empty()
        || run
            .options
            .aspects
            .as_ref()
            .is_some_and(|aspects| !aspects.iter().any(|aspect| aspect == "performance"))
    {
        return None;
    }
    Some(
        compare_revisions(run, artifact).context("Rust performance evidence could not be compared"),
    )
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
