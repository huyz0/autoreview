use std::collections::BTreeMap;
use std::path::Path;

use anyhow::Context;
use autoreview_core::analyzers::openapi_contract;
use autoreview_core::{NpmPackageCheck, WORKFLOW_CONTRACT_RULE_ID};
use autoreview_schema::Location;
use serde::{Deserialize, Serialize};

use crate::commands::revision::{checkout_snapshot, merge_base, resolve_commit};

pub(super) const BINDINGS: &str = ".autoreview/spec-evidence.yaml";
const NPM_RULE: &str = "npm-package-missing-entry-dependency";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BindingFile {
    bindings: Vec<Binding>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Binding {
    pub criterion: String,
    check: Check,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
enum Check {
    Rule { id: String, path: String },
    Ci { id: String },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(in crate::commands) struct CiResults {
    commit: String,
    checks: Vec<CiResult>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct CiResult {
    id: String,
    status: CiStatus,
    run_url: Option<String>,
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum CiStatus {
    Passed,
    Failed,
    Skipped,
    Cancelled,
    NotRun,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(in crate::commands) enum Verdict {
    Satisfied,
    NotSatisfied,
    Unverified,
}

impl Verdict {
    fn label(self) -> &'static str {
        match self {
            Self::Satisfied => "satisfied",
            Self::NotSatisfied => "not-satisfied",
            Self::Unverified => "unverified",
        }
    }
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(in crate::commands) struct Outcome {
    pub(in crate::commands) verdict: Verdict,
    pub(in crate::commands) detail: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    locations: Vec<Location>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(in crate::commands) run_url: Option<String>,
}

impl Outcome {
    fn new(verdict: Verdict, detail: impl Into<String>) -> Self {
        Self {
            verdict,
            detail: detail.into(),
            locations: Vec::new(),
            run_url: None,
        }
    }
}

#[derive(Serialize)]
struct CheckResult<'a> {
    check: &'a Check,
    #[serde(flatten)]
    outcome: Outcome,
}

#[derive(Serialize)]
struct CriterionEvidence<'a> {
    id: &'a str,
    criterion: &'a str,
    verdict: Verdict,
    checks: Vec<CheckResult<'a>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct EvidenceReport<'a> {
    checked_commit: String,
    criteria: Vec<CriterionEvidence<'a>>,
}

impl EvidenceReport<'_> {
    pub(super) fn passed(&self) -> bool {
        self.criteria
            .iter()
            .all(|criterion| criterion.verdict == Verdict::Satisfied)
    }

    pub(super) fn print(&self) {
        println!("Evidence for commit {}", self.checked_commit);
        for criterion in &self.criteria {
            println!(
                "  [{}] {} {}",
                criterion.verdict.label(),
                criterion.id,
                criterion.criterion
            );
            if criterion.checks.is_empty() {
                println!("    No evidence binding");
            }
            for result in &criterion.checks {
                let id = match result.check {
                    Check::Rule { id, .. } | Check::Ci { id } => id,
                };
                println!(
                    "    {} [{}] {}",
                    id,
                    result.outcome.verdict.label(),
                    result.outcome.detail
                );
            }
        }
    }
}

pub(super) fn load_bindings(repo: &Path) -> anyhow::Result<Option<Vec<Binding>>> {
    let source = match std::fs::read(repo.join(BINDINGS)) {
        Ok(source) => source,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).with_context(|| format!("read {BINDINGS}")),
    };
    let manifest: BindingFile =
        serde_yaml::from_slice(&source).with_context(|| format!("parse {BINDINGS}"))?;
    Ok(Some(manifest.bindings))
}

pub(super) fn evaluate<'a>(
    repo: &Path,
    base: Option<&str>,
    head: &str,
    ci_path: Option<&Path>,
    criteria: impl IntoIterator<Item = (&'a str, &'a str)>,
    bindings: &'a [Binding],
) -> anyhow::Result<EvidenceReport<'a>> {
    let checked_commit = resolve_commit(repo, head)?;
    let mut by_criterion: BTreeMap<&str, Vec<&Check>> = BTreeMap::new();
    for binding in bindings {
        by_criterion
            .entry(&binding.criterion)
            .or_default()
            .push(&binding.check);
    }
    let mut snapshot = None;
    let mut baseline = None;
    let mut ci_results = None;
    let mut outcomes: BTreeMap<&Check, Outcome> = BTreeMap::new();
    let criteria = criteria
        .into_iter()
        .map(|(id, criterion)| {
            let checks: Vec<_> = by_criterion
                .remove(id)
                .into_iter()
                .flatten()
                .map(|check| {
                    let outcome = outcomes.entry(check).or_insert_with(|| match check {
                        Check::Rule { id, path }
                            if matches!(
                                id.as_str(),
                                NPM_RULE | WORKFLOW_CONTRACT_RULE_ID | openapi_contract::RULE_ID
                            ) =>
                        {
                            let snapshot = snapshot
                                .get_or_insert_with(|| checkout_snapshot(repo, &checked_commit));
                            match snapshot {
                                Ok(snapshot) if id == NPM_RULE => {
                                    check_npm(snapshot.path(), Path::new(path))
                                }
                                Ok(snapshot) if id == WORKFLOW_CONTRACT_RULE_ID => {
                                    check_workflow(snapshot.path(), path)
                                }
                                Ok(snapshot) => {
                                    let baseline = base.map(|base| {
                                        baseline.get_or_insert_with(|| {
                                            let commit = merge_base(repo, base, &checked_commit)?;
                                            checkout_snapshot(repo, &commit)
                                        })
                                    });
                                    check_openapi(snapshot.path(), baseline.as_deref(), path)
                                }
                                Err(error) => Outcome::new(
                                    Verdict::Unverified,
                                    format!("Cannot check out commit: {error:#}"),
                                ),
                            }
                        }
                        Check::Rule { id, .. } => Outcome::new(
                            Verdict::Unverified,
                            format!(
                                "Rule '{id}' does not provide completion evidence for spec review"
                            ),
                        ),
                        Check::Ci { id } => {
                            let results = ci_results
                                .get_or_insert_with(|| read_ci(repo, ci_path, &checked_commit));
                            match results {
                                Ok(results) => check_ci(results, id),
                                Err(error) => {
                                    Outcome::new(Verdict::Unverified, format!("{error:#}"))
                                }
                            }
                        }
                    });
                    CheckResult {
                        check,
                        outcome: outcome.clone(),
                    }
                })
                .collect();
            let verdict = if checks
                .iter()
                .any(|check| check.outcome.verdict == Verdict::NotSatisfied)
            {
                Verdict::NotSatisfied
            } else if !checks.is_empty()
                && checks
                    .iter()
                    .all(|check| check.outcome.verdict == Verdict::Satisfied)
            {
                Verdict::Satisfied
            } else {
                Verdict::Unverified
            };
            CriterionEvidence {
                id,
                criterion,
                verdict,
                checks,
            }
        })
        .collect();
    Ok(EvidenceReport {
        checked_commit,
        criteria,
    })
}

fn check_openapi(
    head: &Path,
    base: Option<&anyhow::Result<tempfile::TempDir>>,
    path: &str,
) -> Outcome {
    let base = match base {
        Some(Ok(base)) => base.path(),
        Some(Err(error)) => {
            return Outcome::new(
                Verdict::Unverified,
                format!("Cannot resolve the merge base: {error:#}"),
            )
        }
        None => return Outcome::new(Verdict::Unverified, "OpenAPI compatibility requires --base"),
    };
    match openapi_contract::compare_contract(base, head, path, path) {
        Ok(result) if !result.findings.is_empty() => {
            let mut outcome = Outcome::new(
                Verdict::NotSatisfied,
                format!("{} OpenAPI compatibility finding(s)", result.findings.len()),
            );
            outcome
                .locations
                .extend(result.findings.into_iter().map(|finding| finding.location));
            outcome
        }
        Ok(result) => result.coverage.first().map_or_else(
            || Outcome::new(Verdict::Satisfied, "OpenAPI compatibility check completed"),
            |issue| Outcome::new(Verdict::Unverified, &issue.detail),
        ),
        Err(error) => Outcome::new(
            Verdict::Unverified,
            format!("OpenAPI compatibility could not be checked: {error:#}"),
        ),
    }
}

fn check_workflow(snapshot: &Path, path: &str) -> Outcome {
    let result = match autoreview_core::run_workflow_contracts(snapshot, &[path.into()]) {
        Ok(result) => result,
        Err(error) => {
            return Outcome::new(
                Verdict::Unverified,
                format!("Workflow contract check could not complete: {error:#}"),
            )
        }
    };
    if let Some(issue) = result.coverage.first() {
        return Outcome::new(Verdict::Unverified, issue.detail.clone());
    }
    if !result.checked.iter().any(|checked| checked == path) {
        return Outcome::new(Verdict::Unverified, "The bound workflow was not checked");
    }
    if result.findings.is_empty() {
        return Outcome::new(
            Verdict::Satisfied,
            "actionlint completed with no workflow contract violations",
        );
    }
    let mut outcome = Outcome::new(
        Verdict::NotSatisfied,
        format!(
            "actionlint reported {} workflow contract violation(s)",
            result.findings.len()
        ),
    );
    outcome.locations = result
        .findings
        .into_iter()
        .map(|finding| finding.location)
        .collect();
    outcome
}

fn check_npm(snapshot: &Path, path: &Path) -> Outcome {
    match autoreview_core::check_npm_package_manifest(snapshot, path) {
        Ok(NpmPackageCheck::Complete(findings)) if findings.is_empty() => Outcome::new(
            Verdict::Satisfied,
            "The npm package rule completed with no violations in its supported scope",
        ),
        Ok(NpmPackageCheck::Complete(findings)) => {
            let mut outcome = Outcome::new(
                Verdict::NotSatisfied,
                format!(
                    "The npm package rule reported {} violation(s)",
                    findings.len()
                ),
            );
            outcome.locations = findings
                .into_iter()
                .map(|finding| finding.location)
                .collect();
            outcome
        }
        Ok(NpmPackageCheck::Skipped(reason)) => Outcome::new(
            Verdict::Unverified,
            format!("Package check skipped: {reason}"),
        ),
        Err(error) => Outcome::new(
            Verdict::Unverified,
            format!("Package check could not complete: {error:#}"),
        ),
    }
}

pub(in crate::commands) fn read_ci(repo: &Path, path: Option<&Path>, commit: &str) -> anyhow::Result<CiResults> {
    let path = path
        .context("No CI results supplied. Pass --ci-results with a result file for this commit")?;
    let data = std::fs::read(repo.join(path))
        .with_context(|| format!("Read CI results {}", path.display()))?;
    let results: CiResults = serde_json::from_slice(&data)
        .with_context(|| format!("Parse CI results {}", path.display()))?;
    anyhow::ensure!(
        results.commit == commit,
        "CI results are for commit {}, expected {commit}",
        results.commit
    );
    Ok(results)
}

pub(in crate::commands) fn check_ci(results: &CiResults, id: &str) -> Outcome {
    let mut matching = results.checks.iter().filter(|result| result.id == id);
    let Some(result) = matching.next() else {
        return Outcome::new(Verdict::Unverified, "No matching CI check result");
    };
    if matching.next().is_some() {
        return Outcome::new(
            Verdict::Unverified,
            "Multiple CI results have this check ID",
        );
    }
    let (verdict, detail) = match result.status {
        CiStatus::Passed => (Verdict::Satisfied, "CI check passed"),
        CiStatus::Failed => (Verdict::NotSatisfied, "CI check failed"),
        CiStatus::Skipped => (Verdict::Unverified, "CI check was skipped"),
        CiStatus::Cancelled => (Verdict::Unverified, "CI check was cancelled"),
        CiStatus::NotRun => (Verdict::Unverified, "CI check did not run"),
    };
    let mut outcome = Outcome::new(verdict, detail);
    outcome.run_url.clone_from(&result.run_url);
    outcome
}
