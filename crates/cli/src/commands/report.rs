use std::path::{Path, PathBuf};

use anyhow::Context;
use autoreview_core::rule_factory::validate_rule_path_id;
use autoreview_schema::{
    CriterionVerdict, Finding, InvariantResult, ReviewReport, Severity, SuppressedReason,
};
use clap::{Args, Subcommand};
use globset::GlobMatcher;
use serde::Serialize;
use serde_json::json;

use super::history::history_dir_for;
use super::output::{counts, path_glob, write_json, Page, PageArgs};

#[derive(Args)]
pub(crate) struct ReportArgs {
    /// Exact ID of a locally retained run
    #[arg(long, global = true, conflicts_with = "file")]
    run: Option<String>,
    /// Path to an exported report.json
    #[arg(long, global = true)]
    file: Option<PathBuf>,
    #[command(subcommand)]
    action: ReportAction,
}

#[derive(Subcommand)]
enum ReportAction {
    /// Export a navigable HTML review with rules, findings, and invariant evidence
    Web {
        /// HTML file to create
        #[arg(long)]
        output: PathBuf,
        /// Discovery catalog JSON to display alongside the run
        #[arg(long)]
        catalog: Option<PathBuf>,
    },
    /// Serve a retained run with browser approvals on a local-only address
    Serve {
        /// Discovery catalog JSON to display alongside the run
        #[arg(long)]
        catalog: Option<PathBuf>,
    },
    /// Show the reviewed commit, gate result, and counts by finding, coverage, and verdict
    Summary,
    /// List compact finding rows from this run
    Findings {
        /// Include only this severity
        #[arg(long, value_parser = ["blocker", "high", "medium", "low", "info"])]
        severity: Option<String>,
        #[arg(long)]
        category: Option<String>,
        /// Repository-relative path or glob, including related locations
        #[arg(long)]
        path: Option<String>,
        #[arg(long)]
        rule: Option<String>,
        /// Read the suppressed findings instead of surfaced findings
        #[arg(long)]
        suppressed: bool,
        #[command(flatten)]
        page: PageArgs,
    },
    /// Show one finding, including its evidence and any suppression reason
    Show { id: String },
    /// List coverage gaps from the selected run
    Coverage {
        #[command(flatten)]
        page: PageArgs,
    },
    /// List acceptance criteria verdicts and their evidence
    Criteria {
        #[command(flatten)]
        page: PageArgs,
    },
    /// List invariant verdicts for the reviewed commit
    Invariants {
        #[arg(long)]
        id: Option<String>,
        #[arg(long, value_parser = ["satisfied", "not-satisfied", "unverified", "skipped", "not-applicable"])]
        verdict: Option<String>,
        #[command(flatten)]
        page: PageArgs,
    },
    /// List the Qedo models that the change edits, with the result of each
    Models {
        #[command(flatten)]
        page: PageArgs,
    },
    /// List analyzer warnings from the selected run
    Warnings {
        #[command(flatten)]
        page: PageArgs,
    },
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct FindingRow<'a> {
    id: &'a str,
    title: &'a str,
    severity: Severity,
    category: &'a str,
    path: &'a str,
    line: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    rule: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    suppression: Option<SuppressedReason>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct InvariantPage {
    run_id: String,
    checked_commit: Option<String>,
    #[serde(flatten)]
    page: Page<InvariantResult>,
}

fn severity_name(severity: Severity) -> &'static str {
    match severity {
        Severity::Blocker => "blocker",
        Severity::High => "high",
        Severity::Medium => "medium",
        Severity::Low => "low",
        Severity::Info => "info",
    }
}

fn matches_path(finding: &Finding, glob: &GlobMatcher) -> bool {
    glob.is_match(finding.location.path.replace('\\', "/"))
        || finding
            .related_locations
            .iter()
            .flatten()
            .any(|location| glob.is_match(location.path.replace('\\', "/")))
}

fn load_report(repo: &Path, args: &ReportArgs) -> anyhow::Result<ReviewReport> {
    let path = match (&args.file, &args.run) {
        (Some(path), None) => path.clone(),
        (None, Some(run)) => {
            validate_rule_path_id(run).context("invalid report run ID")?;
            history_dir_for(repo)
                .join("runs")
                .join(run)
                .join("report.json")
        }
        _ => anyhow::bail!("select a report with --run <ID> or --file <PATH>"),
    };
    let bytes =
        std::fs::read(&path).with_context(|| format!("could not read {}", path.display()))?;
    let report: ReviewReport = serde_json::from_slice(&bytes)
        .with_context(|| format!("invalid review report {}", path.display()))?;
    anyhow::ensure!(
        args.run.as_ref().is_none_or(|run| run == &report.run_id),
        "report run ID does not match the requested run"
    );
    Ok(report)
}

fn summarize(report: &ReviewReport) -> serde_json::Value {
    let coverage = counts(
        report
            .analysis_coverage
            .iter()
            .map(|issue| (&issue.analyzer, &issue.reason)),
    );
    let coverage: Vec<_> = coverage.into_iter().map(|((analyzer, reason), count)| json!({"analyzer": analyzer, "reason": reason, "count": count})).collect();
    let verdicts = counts(
        report
            .spec_verdicts
            .iter()
            .map(|criterion| match criterion.verdict {
                CriterionVerdict::Satisfied => "satisfied",
                CriterionVerdict::NotSatisfied => "not-satisfied",
                CriterionVerdict::Uncertain => "uncertain",
            }),
    );
    json!({
        "runId": report.run_id, "createdAt": report.created_at, "commits": report.target.commits,
        "baseRef": report.target.base_ref, "headRef": report.target.head_ref, "tier": report.plan.tier,
        "findings": report.findings.len(), "suppressed": report.suppressed.len(),
        "bySeverity": report.summary.by_severity, "byCategory": report.summary.by_category, "gate": report.summary.gate,
        "warningCount": report.analyzer_warnings.len(), "coverageGaps": coverage, "criterionVerdicts": verdicts,
        "invariantVerdicts": counts(report.invariant_verdicts.iter().map(|item| item.verdict.label())),
        "modelChecks": counts(report.model_checks.iter().map(|item| item.result.label())),
    })
}

pub(crate) fn run(repo: &Path, args: ReportArgs) -> anyhow::Result<()> {
    let report = load_report(repo, &args)?;
    match args.action {
        ReportAction::Web { output, catalog } => {
            let inventory = args.run.is_some().then_some(repo);
            super::invariants::export_web(&output, Some(&report), inventory, catalog.as_deref())
        }
        ReportAction::Serve { catalog } => {
            anyhow::ensure!(
                args.run.is_some(),
                "serve requires a locally retained run selected with --run"
            );
            super::invariants::serve_web(repo, Some(&report), catalog.as_deref())
        }
        ReportAction::Summary => write_json(&summarize(&report)),
        ReportAction::Findings {
            severity,
            category,
            path,
            rule,
            suppressed,
            page,
        } => {
            let glob = path.as_deref().map(path_glob).transpose()?;
            let rows = report
                .findings
                .iter()
                .map(|finding| (finding, None))
                .filter(|_| !suppressed)
                .chain(
                    report
                        .suppressed
                        .iter()
                        .map(|entry| (&entry.finding, Some(entry.reason)))
                        .filter(|_| suppressed),
                )
                .filter(|(finding, _)| {
                    severity
                        .as_deref()
                        .is_none_or(|value| value == severity_name(finding.severity))
                        && category
                            .as_deref()
                            .is_none_or(|value| value == finding.category)
                        && rule
                            .as_ref()
                            .is_none_or(|value| finding.source.rule_id.as_ref() == Some(value))
                        && glob.as_ref().is_none_or(|glob| matches_path(finding, glob))
                })
                .map(|(finding, suppression)| FindingRow {
                    id: &finding.id,
                    title: &finding.title,
                    severity: finding.severity,
                    category: &finding.category,
                    path: &finding.location.path,
                    line: finding.location.range.start_line,
                    rule: finding.source.rule_id.as_deref(),
                    suppression,
                })
                .collect();
            page.render(rows)
        }
        ReportAction::Show { id } => {
            if let Some(finding) = report.findings.iter().find(|finding| finding.id == id) {
                return write_json(&json!({"runId": report.run_id, "finding": finding}));
            }
            if let Some(entry) = report
                .suppressed
                .iter()
                .find(|entry| entry.finding.id == id)
            {
                return write_json(
                    &json!({"runId": report.run_id, "finding": entry.finding, "suppression": entry.reason}),
                );
            }
            anyhow::bail!("finding '{id}' is absent from report '{}'", report.run_id)
        }
        ReportAction::Coverage { page } => page.render(report.analysis_coverage),
        ReportAction::Criteria { page } => page.render(report.spec_verdicts),
        ReportAction::Invariants { id, verdict, page } => {
            let rows = report
                .invariant_verdicts
                .into_iter()
                .filter(|item| {
                    id.as_ref().is_none_or(|id| id == &item.id)
                        && verdict
                            .as_deref()
                            .is_none_or(|verdict| verdict == item.verdict.label())
                })
                .collect();
            write_json(&InvariantPage {
                run_id: report.run_id,
                checked_commit: report.target.commits.map(|pair| pair.head),
                page: page.select(rows)?,
            })
        }
        ReportAction::Models { page } => page.render(report.model_checks),
        ReportAction::Warnings { page } => page.render(report.analyzer_warnings),
    }
}
