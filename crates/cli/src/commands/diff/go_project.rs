use autoreview_core::analyzers::go_project::{compare, Comparison, Discovery, TOOL};
use autoreview_schema::{AgentFinding, AnalysisCoverageIssue};

use super::super::revision::{checkout_snapshot, git_path_value, merge_base};
use super::ReviewRun;

pub(super) fn append_findings(
    run: &ReviewRun<'_>,
    findings: &mut Vec<AgentFinding>,
    warnings: &mut Vec<String>,
    coverage: &mut Vec<AnalysisCoverageIssue>,
) {
    if run.changed_files.is_empty()
        || run.options.aspects.as_ref().is_some_and(|aspects| {
            !aspects
                .iter()
                .any(|value| matches!(value.as_str(), "correctness" | "performance"))
        })
    {
        return;
    }
    match compare_revisions(run) {
        Ok(mut review) => {
            if let Some(lines) = run.changed_lines {
                for related in review
                    .findings
                    .iter_mut()
                    .flat_map(|finding| finding.related_locations.iter_mut().flatten())
                {
                    if related.snippet == "This changed input affects the selected Go package." {
                        related.range.start_line = lines
                            .first_changed_line(&related.path, related.side)
                            .unwrap_or(1);
                    }
                }
            }
            findings.extend(review.findings);
            warnings.extend(review.coverage.iter().map(|issue| issue.detail.clone()));
            coverage.extend(review.coverage);
        }
        Err(error) => super::super::static_review::record_tool_issue(
            warnings,
            coverage,
            TOOL,
            "scope_unavailable",
            format!("Cannot compare Go project packages: {error:#}"),
        ),
    }
}

fn compare_revisions(run: &ReviewRun<'_>) -> anyhow::Result<Comparison> {
    let repo = &run.options.repo_root;
    let head = &run.facts.head_ref;
    let base = merge_base(repo, &run.facts.base_ref, head)?;
    let all_paths = git_path_value(
        repo,
        &[
            "diff",
            "--name-only",
            "--no-renames",
            "-z",
            &base,
            head,
            "--",
        ],
    )?;
    let changes: Vec<_> = all_paths
        .split('\0')
        .filter(|path| !path.is_empty())
        .map(str::to_owned)
        .collect();
    let contexts = &run.config.artifact_checks.go_review;
    let discovery = if contexts.is_empty() {
        let manifests = |revision: &str| -> anyhow::Result<Vec<String>> {
            let paths = git_path_value(repo, &["ls-tree", "-r", "--name-only", "-z", revision])?;
            Ok(paths
                .split_terminator('\0')
                .filter(|path| {
                    matches!(path.rsplit('/').next(), Some("go.mod" | "go.work"))
                        && !path.split('/').any(|component| component == "vendor")
                })
                .map(str::to_owned)
                .collect())
        };
        let discovered = Discovery {
            base: manifests(&base)?,
            head: manifests(head)?,
        };
        if !discovered.applies_to(&changes) {
            return Ok(Comparison::default());
        }
        Some(discovered)
    } else {
        None
    };
    let snapshot = checkout_snapshot(repo, &base)?;
    Ok(compare(
        &snapshot.path().canonicalize()?,
        &run.source_root.canonicalize()?,
        &changes,
        contexts,
        discovery.as_ref(),
    ))
}

pub(super) fn remove_duplicate_findings(
    lint: &mut Vec<AgentFinding>,
    comparison: &[AgentFinding],
    run: &ReviewRun<'_>,
) {
    let go_findings: Vec<_> = comparison
        .iter()
        .filter(|finding| finding.source.tool == TOOL && run.in_scope(finding))
        .collect();
    if go_findings.is_empty() {
        return;
    }
    lint.retain(|finding| {
        !go_findings
            .iter()
            .any(|other| same_diagnostic(finding, other))
    });
}

fn same_diagnostic(lint: &AgentFinding, project: &AgentFinding) -> bool {
    if lint.location.path != project.location.path
        || lint.location.range.start_line != project.location.range.start_line
    {
        return false;
    }
    match (
        lint.source.tool.as_str(),
        lint.source.rule_id.as_deref(),
        project.source.rule_id.as_deref(),
    ) {
        ("ast-grep", Some("go-resource-not-closed"), Some("go-review-owned-file-not-closed")) => {
            true
        }
        (
            "autoreview-frameworks",
            Some("go-sql-db-write-during-transaction"),
            Some("go-sql-db-write-during-transaction"),
        ) => true,
        ("golangci-lint", Some("typecheck"), Some("go-project-compile")) => {
            lint.message.trim() == project.message.trim()
        }
        ("golangci-lint", Some("govet"), Some(rule)) => {
            rule.strip_prefix("go-vet-").is_some_and(|analyzer| {
                let prefix = format!("{analyzer}:");
                lint.message
                    .strip_prefix(&prefix)
                    .is_some_and(|message| message.trim() == project.message.trim())
            })
        }
        _ => false,
    }
}
