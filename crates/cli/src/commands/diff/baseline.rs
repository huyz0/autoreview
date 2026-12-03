use std::collections::HashMap;
use std::path::Path;
use std::process::Command;

use autoreview_core::report::{normalize_snippet, rule_key_for};
use autoreview_schema::{AgentFinding, AnalysisCoverageIssue, Side};

use super::super::diff_lines::ChangedLines;
use super::super::revision::{checkout_snapshot, merge_base};
use super::{collect_static, ReviewRun};

pub(super) struct Baseline {
    findings: HashMap<Occurrence, usize>,
    renames: HashMap<String, String>,
    gaps: Vec<AnalysisCoverageIssue>,
}

#[derive(Eq, Hash, PartialEq)]
struct Occurrence {
    rule: String,
    path: String,
    line: u32,
    snippet: String,
}

impl Occurrence {
    fn new(finding: &AgentFinding, path: &str, line: u32) -> Self {
        let source = &finding.source;
        Self {
            rule: rule_key_for(
                source.kind,
                &source.tool,
                source.rule_id.as_deref(),
                source.aspect.as_deref(),
                &finding.category,
                &finding.title,
            ),
            path: path.into(),
            line,
            snippet: normalize_snippet(&finding.location.snippet),
        }
    }
}

impl Baseline {
    pub(super) fn covers(&self, finding: &AgentFinding) -> bool {
        let tool = &finding.source.tool;
        !self.gaps.iter().any(|gap| {
            if let Some(rule) = &gap.rule {
                return finding.source.rule_id.as_ref() == Some(rule);
            }
            gap.analyzer == *tool || tool.strip_prefix("autoreview-") == Some(gap.analyzer.as_str())
        })
    }

    pub(super) fn take_match(&mut self, finding: &AgentFinding, changes: &ChangedLines) -> bool {
        if matches!(finding.location.side, Side::Old) {
            return false;
        }
        // Credential snippets deliberately omit their values. Treat a
        // detector on an edited line as reviewable even if the redacted
        // snippet matches a baseline occurrence of that detector.
        if matches!(
            finding.source.rule_id.as_deref(),
            Some(
                autoreview_core::analyzers::gitleaks::RULE_ID
                    | autoreview_core::analyzers::framework_checks::MCP_CONFIG_LITERAL_CREDENTIAL_RULE_ID
            )
        ) && changes.contains_finding(finding)
        {
            return false;
        }
        let path = &finding.location.path;
        let old_path = self.renames.get(path).unwrap_or(path);
        changes
            .baseline_line(path, finding.location.range.start_line)
            .is_some_and(|line| {
                let occurrence = Occurrence::new(finding, old_path, line);
                if let Some(count) = self
                    .findings
                    .get_mut(&occurrence)
                    .filter(|count| **count > 0)
                {
                    *count -= 1;
                    true
                } else {
                    false
                }
            })
    }
}

pub(super) fn review(
    run: &ReviewRun<'_>,
    warnings: &mut Vec<String>,
    coverage: &mut Vec<AnalysisCoverageIssue>,
) -> anyhow::Result<Option<Baseline>> {
    let repo = &run.options.repo_root;
    let head = &run.facts.head_ref;
    let base = merge_base(repo, &run.facts.base_ref, head)?;
    let renames = renamed_paths(repo, &base, head)?;
    let baseline = checkout_snapshot(repo, &base)?;
    let mut files = Vec::new();
    for path in run.changed_files {
        let old_path = renames.get(path).unwrap_or(path);
        match baseline.path().join(old_path).symlink_metadata() {
            Ok(_) => files.push(old_path.clone()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(err.into()),
        }
    }
    println!("  baseline:       analyzing {base}");
    let scan = collect_static(run, baseline.path(), &files);
    let findings = scan.findings;
    let issues = scan.warnings;
    let gaps = scan.coverage;
    // Structured gaps identify which rule cannot establish novelty.
    // An unclassified warning leaves the baseline unassessed.
    let has_unclassified_gap = issues
        .iter()
        .any(|issue| !gaps.iter().any(|gap| issue.ends_with(&gap.detail)));
    warnings.extend(
        issues
            .into_iter()
            .map(|issue| format!("Baseline review: {issue}")),
    );
    coverage.extend(gaps.iter().cloned().map(|mut gap| {
        gap.analyzer = format!("baseline:{}", gap.analyzer);
        gap
    }));
    if has_unclassified_gap {
        return Ok(None);
    }
    let mut counts = HashMap::new();
    for finding in findings
        .iter()
        .filter(|finding| matches!(finding.location.side, Side::New))
    {
        let occurrence = Occurrence::new(
            finding,
            &finding.location.path,
            finding.location.range.start_line,
        );
        *counts.entry(occurrence).or_default() += 1;
    }
    Ok(Some(Baseline {
        findings: counts,
        renames,
        gaps,
    }))
}

fn renamed_paths(repo: &Path, base: &str, head: &str) -> anyhow::Result<HashMap<String, String>> {
    let result = Command::new("git")
        .current_dir(repo)
        .args([
            "diff",
            "--no-ext-diff",
            "--no-textconv",
            "--find-renames",
            "--diff-filter=R",
            "--name-status",
            "-z",
            base,
            head,
            "--",
        ])
        .output()?;
    anyhow::ensure!(
        result.status.success(),
        "git diff --name-status failed: {}",
        String::from_utf8_lossy(&result.stderr).trim()
    );
    let text = std::str::from_utf8(&result.stdout)?;
    let mut records = text.split_terminator('\0');
    let mut renames = HashMap::new();
    while let Some(status) = records.next() {
        let (Some(old), Some(new)) = (records.next(), records.next()) else {
            anyhow::bail!("incomplete Git rename record");
        };
        anyhow::ensure!(status.starts_with('R'), "invalid Git rename record");
        renames.insert(new.into(), old.into());
    }
    Ok(renames)
}
