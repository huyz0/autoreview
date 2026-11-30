use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;

use anyhow::{ensure, Context};
use autoreview_schema::{AgentFinding, AnalysisCoverageIssue, Location, LocationRange, Side};
use serde::Deserialize;

use super::artifact_policy::{read_snapshot_file, Rule};

const WORKFLOWS: &str = ".github/workflows";
pub const RULE_ID: &str = "github-actions-reusable-workflow-contract";

pub(super) const RULE: Rule = Rule {
    id: RULE_ID,
    category: "correctness",
    subcategory: "deployment.workflows",
    tool: "actionlint",
    title: "GitHub Actions reusable workflow contract is inconsistent",
    reference:
        "https://github.com/rhysd/actionlint/blob/main/docs/checks.md#reusable-workflow-calls",
    enabled_by: "artifactChecks.githubActionsWorkflowContracts",
};

#[derive(Default)]
pub struct WorkflowContractReview {
    pub findings: Vec<AgentFinding>,
    pub coverage: Vec<AnalysisCoverageIssue>,
    pub checked: Vec<String>,
}

struct Workflow {
    source: String,
    callees: BTreeSet<String>,
}

#[derive(Deserialize)]
struct Diagnostic {
    filepath: String,
    line: u32,
    column: u32,
    kind: String,
    message: String,
}

pub fn is_workflow_path(path: &str) -> bool {
    let path = Path::new(path);
    path.parent() == Some(Path::new(WORKFLOWS))
        && path
            .extension()
            .is_some_and(|value| value == "yml" || value == "yaml")
}

pub fn run_workflow_contracts(
    root: &Path,
    changed: &[String],
) -> anyhow::Result<WorkflowContractReview> {
    let changed: BTreeSet<_> = changed
        .iter()
        .map(String::as_str)
        .filter(|path| is_workflow_path(path))
        .collect();
    let mut review = WorkflowContractReview::default();
    if changed.is_empty() {
        return Ok(review);
    }
    let root = root.canonicalize()?;
    let workflows = load_workflows(&root, &mut review.coverage)?;
    let affected: BTreeMap<_, _> = workflows
        .iter()
        .filter_map(|(path, workflow)| {
            let dependencies = changed_dependencies(workflow, &workflows, &changed);
            (changed.contains(path.as_str()) || !dependencies.is_empty())
                .then_some((path.as_str(), dependencies))
        })
        .collect();
    if affected.is_empty() {
        return Ok(review);
    }

    // Contract checks consume YAML only. Leave shell and Python execution out
    // and use a neutral configuration so repository ignore settings cannot hide a result.
    let config = tempfile::NamedTempFile::new()?;
    std::fs::write(config.path(), "{}\n")?;
    let output = Command::new("actionlint")
        .current_dir(&root)
        .args([
            "-shellcheck=",
            "-pyflakes=",
            "-no-color",
            "-format",
            "{{json .}}",
            "-config-file",
        ])
        .arg(config.path())
        .args(affected.keys())
        .output()
        .context("cannot run actionlint")?;
    ensure!(
        matches!(output.status.code(), Some(0 | 1)),
        "actionlint failed ({}): {}",
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    );
    let diagnostics: Vec<Diagnostic> =
        serde_json::from_slice(&output.stdout).context("invalid actionlint JSON")?;
    ensure!(
        output.status.success() == diagnostics.is_empty(),
        "actionlint exit status did not match its diagnostics"
    );
    review
        .checked
        .extend(affected.keys().map(|path| (*path).into()));
    for diagnostic in diagnostics {
        let path = diagnostic.filepath.replace('\\', "/");
        let dependencies = affected
            .get(path.as_str())
            .with_context(|| format!("actionlint returned an unexpected path: {path}"))?;
        let source = &workflows[&path].source;
        let line = diagnostic.line;
        let snippet = line
            .checked_sub(1)
            .and_then(|index| source.lines().nth(index as usize))
            .unwrap_or_default();
        if diagnostic.kind == "syntax-check" {
            review
                .coverage
                .push(gap(&path, "workflow_parse_failed", diagnostic.message));
        } else if is_contract_diagnostic(&diagnostic, snippet) {
            let range = LocationRange {
                start_line: line.max(1),
                start_col: Some(diagnostic.column),
                ..Default::default()
            };
            let mut finding = RULE.finding(&path, range, snippet, diagnostic.message);
            let locations: Vec<_> = dependencies
                .iter()
                .filter(|dependency| **dependency != path)
                .map(|dependency| {
                    let source = workflows.get(*dependency).map(|workflow| &workflow.source);
                    Location {
                        path: (*dependency).into(),
                        range: LocationRange {
                            start_line: 1,
                            end_line: source.map(|source| source.lines().count().max(1) as u32),
                            ..Default::default()
                        },
                        snippet: String::new(),
                        side: if source.is_some() {
                            Side::New
                        } else {
                            Side::Old
                        },
                    }
                })
                .collect();
            finding.related_locations = (!locations.is_empty()).then_some(locations);
            review.findings.push(finding);
        }
    }
    Ok(review)
}

fn load_workflows(
    root: &Path,
    coverage: &mut Vec<AnalysisCoverageIssue>,
) -> anyhow::Result<BTreeMap<String, Workflow>> {
    let directory = match std::fs::read_dir(root.join(WORKFLOWS)) {
        Ok(directory) => directory,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(error) => return Err(error.into()),
    };
    let mut workflows = BTreeMap::new();
    for entry in directory {
        let entry = entry?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let path = format!("{WORKFLOWS}/{name}");
        if !is_workflow_path(&path) {
            continue;
        }
        let Some(source) = read_snapshot_file(root, Path::new(&path)) else {
            coverage.push(gap(
                &path,
                "workflow_unavailable",
                "Cannot read a regular workflow file in the snapshot".into(),
            ));
            continue;
        };
        let callees = match serde_yaml::from_str::<serde_yaml::Value>(&source) {
            Ok(document) => document
                .get("jobs")
                .and_then(serde_yaml::Value::as_mapping)
                .into_iter()
                .flat_map(|jobs| jobs.values())
                .filter_map(|job| job.get("uses")?.as_str()?.strip_prefix("./"))
                .filter(|path| is_workflow_path(path))
                .map(str::to_owned)
                .collect(),
            Err(error) => {
                coverage.push(gap(
                    &path,
                    "workflow_dependencies_unavailable",
                    error.to_string(),
                ));
                BTreeSet::new()
            }
        };
        workflows.insert(path, Workflow { source, callees });
    }
    Ok(workflows)
}

fn changed_dependencies<'a>(
    workflow: &'a Workflow,
    workflows: &'a BTreeMap<String, Workflow>,
    changed: &BTreeSet<&'a str>,
) -> BTreeSet<&'a str> {
    let mut pending: Vec<_> = workflow.callees.iter().map(String::as_str).collect();
    let mut visited = BTreeSet::new();
    let mut dependencies = BTreeSet::new();
    while let Some(path) = pending.pop() {
        if !visited.insert(path) {
            continue;
        }
        if changed.contains(path) {
            dependencies.insert(path);
        }
        if let Some(workflow) = workflows.get(path) {
            pending.extend(workflow.callees.iter().map(String::as_str));
        }
    }
    dependencies
}

fn is_contract_diagnostic(diagnostic: &Diagnostic, snippet: &str) -> bool {
    diagnostic.kind == "workflow-call"
        || diagnostic.kind == "expression"
            && (diagnostic.message.contains("by reusable workflow")
                || snippet.contains(".outputs")
                || snippet.contains("['outputs']")
                || snippet.contains("[\"outputs\"]"))
}

fn gap(path: &str, reason: &str, detail: String) -> AnalysisCoverageIssue {
    AnalysisCoverageIssue {
        analyzer: RULE.tool.into(),
        reason: reason.into(),
        scope: "file".into(),
        path: Some(path.into()),
        line: None,
        rule: Some(RULE.id.into()),
        detail,
    }
}
