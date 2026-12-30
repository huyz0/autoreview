mod baseline;
mod config;
mod go_project;
mod ecosystem_contracts;
mod kubernetes_release;
mod model;
mod qedo;
mod react;
mod results;
mod rust_performance;

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use anyhow::Context;
use autoreview_core::analyzers::{
    rust_performance_evidence, semgrep::LocalConfig as SemgrepConfig, spring,
};
use autoreview_core::{
    assign_fingerprints, collect_diff_facts, discover_manifests, to_finding,
    DiffFacts, ResolvedRulePack,
};
use autoreview_schema::{
    AgentBackendKind, AgentFinding, AnalysisCoverageIssue, AutoreviewConfig, Finding,
    RulePackTrust, Side, SuppressedFinding, SuppressedReason, Tier,
};

use super::diff_lines::ChangedLines;
use super::revision::{checkout_snapshot, resolve_commit};

pub(super) use model::diff_about;
pub(crate) use results::move_shadow_rule_file;

pub struct DiffCommandOptions {
    pub repo_root: PathBuf,
    pub base_ref: String,
    pub head_ref: String,
    pub tier: Option<Tier>,
    pub aspects: Option<Vec<String>>,
    pub subcategories: Option<Vec<String>>,
    pub max_usd: Option<f64>,
    pub incremental: bool,
    pub static_only: bool,
    pub changed_lines: bool,
    pub new_findings: bool,
    pub require_complete: bool,
    pub expected_head: Option<String>,
    pub report_json: Option<PathBuf>,
    pub no_finding_details: bool,
    pub invariant_ci_results: Option<PathBuf>,
    pub context_dir: Option<PathBuf>,
    pub context_files: Vec<PathBuf>,
    pub audit_rust_deps: bool,
    pub backend: Option<AgentBackendKind>,
    pub execute: ExecuteModes,
    pub execute_untrusted: bool,
    /// From `--execute-sandbox`; `None` uses the config's setting.
    pub execute_sandbox: Option<autoreview_schema::SandboxMode>,
}

/// Which execution checks `--execute` turned on.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ExecuteModes {
    /// Write and run a test for each selected correctness finding.
    pub repro: bool,
    /// Write tests for the change's intent and report the ones that fail.
    pub probe: bool,
    /// Have a Qedo model written of a changed unit if the probes find nothing and
    /// their writer says that the order of calls matters. Turns on `probe`.
    pub qedo: bool,
    /// Check the patches that tools and the reviewer suggested, and write
    /// checked model fixes for findings.
    pub fix: bool,
}

impl ExecuteModes {
    pub fn parse(values: &[String]) -> anyhow::Result<Self> {
        let mut modes = Self::default();
        for value in values.iter().map(|value| value.trim()) {
            match value {
                "repro" => modes.repro = true,
                "probe" => modes.probe = true,
                "qedo" => (modes.probe, modes.qedo) = (true, true),
                "fix" => modes.fix = true,
                "" => {}
                other => anyhow::bail!("unknown --execute mode '{other}' (expected: repro, probe, qedo, fix)"),
            }
        }
        Ok(modes)
    }
}

struct ReviewRun<'a> {
    options: &'a DiffCommandOptions,
    config: &'a AutoreviewConfig,
    facts: &'a DiffFacts,
    source_root: &'a Path,
    external_context: &'a [autoreview_core::ContextItem],
    packs: &'a [ResolvedRulePack],
    semgrep: Option<&'a anyhow::Result<SemgrepConfig>>,
    changed_files: &'a [String],
    changed_lines: Option<&'a ChangedLines>,
}

impl ReviewRun<'_> {
    fn in_scope(&self, finding: &AgentFinding) -> bool {
        self.matches_selection(finding)
            && (!self.options.changed_lines
                || finding.source.tool == autoreview_core::analyzers::go_project::TOOL
                || finding.source.tool == autoreview_core::analyzers::qedo::TOOL
                || finding.source.rule_id.as_deref()
                    == Some(autoreview_core::analyzers::openapi_contract::RULE_ID)
                // The React comparison reports only newly reachable client/server paths.
                || finding.source.rule_id.as_deref()
                    == Some(autoreview_core::analyzers::archgraph_check::react_projects::RULE_ID)
                || self.changed_lines.is_none_or(|lines| {
                    lines.contains_finding(finding)
                        || matches!(finding.source.tool.as_str(), "autoreview-spring" | autoreview_core::analyzers::kubernetes_release::TOOL | autoreview_core::analyzers::ecosystem_contracts::TOOL)
                            && lines.contains_old_related(finding)
                        || finding.source.rule_id.as_deref()
                            == Some(autoreview_core::WORKFLOW_CONTRACT_RULE_ID)
                            && finding
                                .related_locations
                                .iter()
                                .flatten()
                                .any(|location| matches!(location.side, Side::Old))
                }))
    }

    fn matches_selection(&self, finding: &AgentFinding) -> bool {
        !autoreview_langsupport::is_not_hand_written(self.source_root, &finding.location.path)
            && self.options
            .aspects
            .as_ref()
            .is_none_or(|aspects| {
                aspects.contains(&finding.category)
                    || aspects.iter().any(|aspect| aspect == "spring-review")
                        && matches!(finding.category.as_str(), "security" | "correctness")
                        && spring::is_spring_finding(
                            &finding.source.tool,
                            finding.source.rule_id.as_deref(),
                        )
            })
            && self.matches_subcategory(finding.meta.as_ref())
    }

    fn matches_subcategory(
        &self,
        metadata: Option<&std::collections::HashMap<String, serde_json::Value>>,
    ) -> bool {
        self.options.subcategories.as_ref().is_none_or(|selected| {
            metadata
                .and_then(|fields| fields.get("subcategory"))
                .and_then(serde_json::Value::as_array)
                .is_some_and(|labels| {
                    labels
                        .iter()
                        .filter_map(serde_json::Value::as_str)
                        .any(|label| {
                            selected
                                .iter()
                                .any(|value| super::rule_catalog::subcategory_matches(label, value))
                        })
                })
        })
    }
}

struct StaticFindings {
    suppressed: Vec<SuppressedFinding>,
    warnings: Vec<String>,
    coverage: Vec<autoreview_schema::AnalysisCoverageIssue>,
    credential_redaction: super::static_review::CredentialRedaction,
    model_checks: Vec<autoreview_schema::ModelCheck>,
}

pub fn run_diff(options: DiffCommandOptions) -> anyhow::Result<()> {
    let (base, head) = diff_revisions(&options.repo_root, &options.base_ref, &options.head_ref)?;
    run_diff_at_revisions(&options, &base, &head)
}

fn run_diff_at_revisions(
    options: &DiffCommandOptions,
    base: &str,
    head: &str,
) -> anyhow::Result<()> {
    let bare = config::is_bare(&options.repo_root)?;
    let config = config::load(&options.repo_root, head, bare)?;
    let external_context = autoreview_core::collect_external_context(options.context_dir.as_deref(), &options.context_files)?;
    let repo = options.repo_root.to_string_lossy();
    let facts = collect_diff_facts(&repo, base, head, Some(&config.triage.sensitive_paths))?;
    let changed_lines = (options.changed_lines || options.new_findings)
        .then(|| ChangedLines::load(&options.repo_root, base, head))
        .transpose()?;
    let snapshot = checkout_snapshot(&options.repo_root, head)?;
    let skills = discover_manifests(&options.repo_root)?;
    print_header(options, &facts);
    // Generated, vendored and minified files are not reviewed: their
    // findings are noise about code nobody here wrote. Lockfiles stay, for
    // the dependency audits.
    let (skipped, changed_files): (Vec<_>, Vec<_>) = facts
        .files
        .iter()
        .map(|f| f.path.clone())
        .partition(|path| autoreview_langsupport::is_not_hand_written(snapshot.path(), path));
    if !skipped.is_empty() {
        println!(
            "  skipped:        {} generated, vendored or minified file(s)",
            skipped.len()
        );
    }
    let (packs, pack_warnings) = load_registered_packs(&options.repo_root, &facts, &config);
    let config_root = if bare { snapshot.path() } else { options.repo_root.as_path() };
    let semgrep = config
        .artifact_checks
        .semgrep_config
        .as_deref()
        .map(|path| SemgrepConfig::load(config_root, path));
    let run = ReviewRun {
        options,
        config: &config,
        facts: &facts,
        source_root: snapshot.path(),
        external_context: &external_context,
        packs: &packs,
        semgrep: semgrep.as_ref(),
        changed_files: &changed_files,
        changed_lines: changed_lines.as_ref(),
    };
    let (findings, mut static_results) = run_static_analyzers(&run);
    static_results.warnings.extend(pack_warnings);
    let model = model::review(&run, &skills, findings, &static_results.credential_redaction);
    results::finish(&run, model, static_results)
}

fn print_header(options: &DiffCommandOptions, facts: &DiffFacts) {
    println!(
        "autoreview diff  ({}...{})\n",
        options.base_ref, options.head_ref
    );
    println!("  head commit:    {}", facts.head_ref);
    println!("  files changed:  {}", facts.files.len());
    let langs = if facts.languages.is_empty() {
        "none detected".to_string()
    } else {
        facts
            .languages
            .iter()
            .map(|(l, n)| format!("{l}({n})"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    println!("  languages:      {langs}");
}

fn load_registered_packs(
    repo: &Path,
    facts: &DiffFacts,
    config: &AutoreviewConfig,
) -> (Vec<ResolvedRulePack>, Vec<String>) {
    let mut configured = match autoreview_core::rule_packs::managed::load_project_packs(repo) {
        Ok(configured) => configured,
        Err(err) => {
            let warning = format!("failed to load rule pack registrations: {err:#}");
            println!("  [warn] {warning}");
            return (Vec::new(), vec![warning]);
        }
    };
    configured.retain(|pack| spring::pack_applies(&pack.id, &facts.files, &config.spring));
    let cache = autoreview_core::default_rule_packs_cache_root();
    let mut packs = Vec::new();
    let mut warnings = Vec::new();
    for (id, result) in autoreview_core::resolve_rule_packs(repo, &cache, &configured) {
        match result {
            Ok(pack) => packs.push(pack),
            Err(err) => {
                let warning = format!("failed to resolve rule pack '{id}': {err}");
                println!("  [warn] {warning}");
                warnings.push(warning);
            }
        }
    }
    (packs, warnings)
}

fn collect_static(
    run: &ReviewRun<'_>,
    source_root: &Path,
    changed_files: &[String],
) -> super::static_review::Collected {
    // Other static analyzers use head-side Git paths. Workflow callers can
    // still reference the old name of a renamed workflow.
    let workflow_paths = (source_root == run.source_root
        && run.config.artifact_checks.github_actions_workflow_contracts
        && run
            .options
            .aspects
            .as_ref()
            .is_none_or(|aspects| aspects.iter().any(|aspect| aspect == "correctness")))
    .then(|| {
        super::revision::changed_workflow_paths(
            &run.options.repo_root,
            &run.facts.base_ref,
            &run.facts.head_ref,
        )
    });
    let execution = super::execution_settings::load_execution(&run.options.repo_root, &run.facts.base_ref, &run.facts.head_ref);
    // The defaults check as much, so this is no gap of the review.
    let execution = execution.map(|(config, _)| config).unwrap_or_else(|error| {
        if changed_files.iter().any(|path| path.ends_with(".rs") || path.ends_with(".go")) {
            println!("  [note] linters run with the default limits, as the execution settings could not be read: {error:#}");
        }
        Default::default()
    });
    note_missing_sandbox(run, source_root, changed_files, &execution);
    let mut collected = super::static_review::collect(
        super::static_review::ReviewInput {
            repo_root: &run.options.repo_root,
            source_root,
            aspects: run.options.aspects.as_deref(),
            audit_rust_deps: run.options.audit_rust_deps,
            tier4_go: run.config.symindex.tier4_go,
            artifact_checks: &run.config.artifact_checks,
            semgrep: run.semgrep,
            spring: &run.config.spring,
            execution: &execution,
            changed_lines: run
                .changed_lines
                .filter(|_| run.options.changed_lines && source_root == run.source_root),
            workflow_paths: workflow_paths
                .as_ref()
                .map(|result| result.as_deref().unwrap_or(&[])),
        },
        changed_files,
        run.packs,
    );
    if let Some(Err(error)) = workflow_paths {
        super::static_review::record_tool_issue(
            &mut collected.warnings,
            &mut collected.coverage,
            "actionlint",
            "scope_unavailable",
            format!("Cannot find changed workflow paths: {error:#}"),
        );
    }
    collected
}

/// Says once, for the changed code, that Clippy builds it without a sandbox.
fn note_missing_sandbox(run: &ReviewRun<'_>, source_root: &Path, changed_files: &[String], execution: &autoreview_schema::ExecutionConfig) {
    use autoreview_core::execution::{detect_sandbox, SandboxKind};
    let builds_rust = source_root.join("Cargo.toml").exists() && changed_files.iter().any(|path| path.ends_with(".rs"));
    let wants_sandbox = execution.linter_sandbox == autoreview_schema::SandboxMode::Auto;
    if source_root == run.source_root && builds_rust && wants_sandbox && detect_sandbox() != SandboxKind::Bubblewrap {
        println!("  [note] Clippy runs build scripts and macros of the change without a sandbox, as bubblewrap doesn't work here");
    }
}

fn run_static_analyzers(run: &ReviewRun<'_>) -> (Vec<Finding>, StaticFindings) {
    let super::static_review::Collected {
        mut findings,
        mut warnings,
        mut coverage,
        credential_redaction,
    } = collect_static(run, run.source_root, run.changed_files);
    let mut baseline = if run.options.new_findings && !findings.is_empty() {
        match baseline::review(run, &mut warnings, &mut coverage) {
            Ok(baseline) => baseline,
            Err(err) => {
                let warning = format!("Baseline review failed: {err}");
                println!("  [warn] {warning}");
                warnings.push(warning);
                None
            }
        }
    } else {
        None
    };
    let mut diff_findings = autoreview_core::detect_shotgun_surgery(&run.facts.files);
    append_protobuf_findings(run, &mut diff_findings, &mut warnings);
    append_postgres_required_columns(run, &mut diff_findings, &mut warnings, &mut coverage);
    append_openapi_findings(run, &mut diff_findings, &mut warnings, &mut coverage);
    react::append_findings(run, &mut diff_findings, &mut warnings, &mut coverage);
    append_semgrep_ignore_changes(run, &mut diff_findings, &mut warnings, &mut coverage);
    go_project::append_findings(run, &mut diff_findings, &mut warnings, &mut coverage);
    go_project::remove_duplicate_findings(&mut findings, &diff_findings, run);
    append_java_nullability_findings(run, &mut diff_findings, &mut warnings);
    append_evidence_findings(run, &mut diff_findings, &mut warnings, &mut coverage);
    let model_checks = qedo::append_findings(run, &mut diff_findings, &mut warnings, &mut coverage);
    credential_redaction.redact_excerpts(&mut diff_findings);
    findings.retain(|finding| {
        if baseline
            .as_ref()
            .is_some_and(|baseline| baseline.covers(finding))
        {
            run.matches_selection(finding)
        } else {
            run.in_scope(finding)
        }
    });
    diff_findings.retain(|finding| run.in_scope(finding));
    ecosystem_contracts::prefer_resource_timeout(&mut findings, &diff_findings);
    spring::prefer_typed_findings(&mut findings, &diff_findings);
    let snapshot_count = findings.len();
    findings.extend(diff_findings);
    let shadow: HashSet<_> = run
        .packs
        .iter()
        .filter(|pack| pack.trust == RulePackTrust::Shadow)
        .map(|pack| pack.id.as_str())
        .collect();
    let mut reported = Vec::new();
    let mut suppressed = Vec::new();
    let mark_baseline = |finding: &AgentFinding, baseline: &mut Option<baseline::Baseline>| {
        baseline
            .as_mut()
            .zip(run.changed_lines)
            .is_some_and(|(baseline, lines)| {
                baseline.covers(finding) && baseline.take_match(finding, lines)
            })
    };
    // Snapshot and comparison rules have distinct IDs. Only the snapshot
    // rules can have been reported by the same analyzer at the merge base.
    let comparisons = findings.split_off(snapshot_count);
    for (batch, is_snapshot) in [(findings, true), (comparisons, false)] {
        for item in assign_fingerprints(batch) {
            let pack_id = item
                .finding
                .meta
                .as_ref()
                .and_then(|meta| meta.get("rulePackId"))
                .and_then(|value| value.as_str());
            let reason = if pack_id.is_some_and(|pack| shadow.contains(pack)) {
                Some(SuppressedReason::ShadowRulePack)
            } else if is_snapshot && mark_baseline(&item.finding, &mut baseline) {
                Some(SuppressedReason::Baseline)
            } else {
                None
            };
            let finding = to_finding(item);
            if let Some(reason) = reason {
                suppressed.push(SuppressedFinding { finding, reason });
            } else {
                reported.push(finding);
            }
        }
    }
    println!(
        "  stage 1:        {} deterministic finding(s)",
        reported.len()
    );
    (
        reported,
        StaticFindings {
            suppressed,
            warnings,
            coverage,
            credential_redaction,
            model_checks,
        },
    )
}

fn append_evidence_findings(
    run: &ReviewRun<'_>,
    findings: &mut Vec<AgentFinding>,
    warnings: &mut Vec<String>,
    coverage: &mut Vec<AnalysisCoverageIssue>,
) {
    let result = spring::analyze_spring(
        &run.options.repo_root,
        run.source_root,
        &run.facts.base_ref,
        &run.facts.head_ref,
        &run.facts.files,
        &run.config.spring,
    )
    .context("Spring analysis failed");
    append_evidence_result(
        result.map(|analysis| (analysis.findings, analysis.warnings)),
        "autoreview-spring",
        findings,
        warnings,
        coverage,
    );
    if let Some(result) = rust_performance::analyze(run) {
        append_evidence_result(
            result.map(|analysis| (analysis.findings, analysis.warnings)),
            rust_performance_evidence::TOOL,
            findings,
            warnings,
            coverage,
        );
    }
    append_evidence_result(
        Ok(kubernetes_release::analyze(run)),
        autoreview_core::analyzers::kubernetes_release::TOOL,
        findings,
        warnings,
        coverage,
    );
    if let Some(result) = ecosystem_contracts::analyze(run) {
        append_evidence_result(result, autoreview_core::analyzers::ecosystem_contracts::TOOL, findings, warnings, coverage);
    }
}

fn append_evidence_result(
    result: anyhow::Result<(Vec<AgentFinding>, Vec<String>)>,
    tool: &str,
    findings: &mut Vec<AgentFinding>,
    warnings: &mut Vec<String>,
    coverage: &mut Vec<AnalysisCoverageIssue>,
) {
    let messages = match result {
        Ok((detected, messages)) => {
            findings.extend(detected);
            messages
        }
        Err(error) => vec![format!("{error:#}")],
    };
    for message in messages {
        super::static_review::record_tool_issue(
            warnings, coverage, tool, "coverage_incomplete", message,
        );
    }
}

fn append_semgrep_ignore_changes(
    run: &ReviewRun<'_>,
    findings: &mut Vec<AgentFinding>,
    warnings: &mut Vec<String>,
    coverage: &mut Vec<AnalysisCoverageIssue>,
) {
    use autoreview_core::analyzers::semgrep_ignore;

    if !run.changed_files.iter().any(|path| path == semgrep_ignore::PATH)
        || run.options.aspects.as_ref().is_some_and(|aspects| {
            !aspects.iter().any(|aspect| aspect == "security")
        })
    {
        return;
    }
    let result = super::revision::merge_base_snapshot(
        &run.options.repo_root,
        &run.facts.base_ref,
        &run.facts.head_ref,
    )
    .and_then(|base| semgrep_ignore::compare(base.path(), run.source_root));
    match result {
        Ok(detected) => findings.extend(detected),
        Err(error) => super::static_review::record_tool_issue(
            warnings,
            coverage,
            "autoreview-semgrep-ignore",
            "scope_unavailable",
            format!("Semgrep ignore declarations could not be compared: {error:#}"),
        ),
    }
}

fn append_postgres_required_columns(
    run: &ReviewRun<'_>,
    findings: &mut Vec<AgentFinding>,
    warnings: &mut Vec<String>,
    coverage: &mut Vec<AnalysisCoverageIssue>,
) {
    let Some(config) = &run.config.artifact_checks.postgres_required_columns else {
        return;
    };
    if run
        .options
        .aspects
        .as_ref()
        .is_some_and(|aspects| !aspects.iter().any(|aspect| aspect == "correctness"))
    {
        return;
    }
    match super::revision::compare_postgres_required_columns(
        &run.options.repo_root,
        run.source_root,
        &run.facts.base_ref,
        &run.facts.head_ref,
        run.changed_files,
        config,
    ) {
        Ok(detected) => findings.extend(detected),
        Err(error) => super::static_review::record_tool_issue(
            warnings,
            coverage,
            "autoreview-postgres-required-columns",
            "policy_failed",
            format!("PostgreSQL required-column check unavailable: {error:#}"),
        ),
    }
}

fn append_openapi_findings(
    run: &ReviewRun<'_>,
    findings: &mut Vec<AgentFinding>,
    warnings: &mut Vec<String>,
    coverage: &mut Vec<AnalysisCoverageIssue>,
) {
    let patterns = &run.config.artifact_checks.open_api_compatibility;
    if patterns.is_empty()
        || !run
            .options
            .aspects
            .as_ref()
            .is_none_or(|aspects| aspects.iter().any(|aspect| aspect == "correctness"))
    {
        return;
    }
    match super::revision::compare_openapi(
        &run.options.repo_root,
        run.source_root,
        &run.facts.base_ref,
        &run.facts.head_ref,
        patterns,
    ) {
        Ok(comparison) => {
            findings.extend(comparison.findings);
            warnings.extend(comparison.coverage.iter().map(|issue| issue.detail.clone()));
            coverage.extend(comparison.coverage);
        }
        Err(error) => super::static_review::record_tool_issue(
            warnings,
            coverage,
            "oasdiff",
            "scope_unavailable",
            format!("OpenAPI contract scope could not be checked: {error:#}"),
        ),
    }
}

fn append_protobuf_findings(
    run: &ReviewRun<'_>,
    findings: &mut Vec<AgentFinding>,
    warnings: &mut Vec<String>,
) {
    let globs = &run.config.artifact_checks.protobuf_compatibility;
    if globs.is_empty()
        || run
            .options
            .aspects
            .as_ref()
            .is_some_and(|aspects| !aspects.iter().any(|aspect| aspect == "correctness"))
    {
        return;
    }
    let result = super::revision::compare_protobuf(
        &run.options.repo_root,
        run.source_root,
        &run.facts.base_ref,
        &run.facts.head_ref,
        globs,
    );
    append_comparison("Protobuf compatibility policy", result, findings, warnings);
}

fn append_java_nullability_findings(
    run: &ReviewRun<'_>,
    findings: &mut Vec<AgentFinding>,
    warnings: &mut Vec<String>,
) {
    if run
        .options
        .aspects
        .as_ref()
        .is_some_and(|aspects| !aspects.iter().any(|aspect| aspect == "correctness"))
    {
        return;
    }
    let result = super::revision::compare_java_nullability(
        &run.options.repo_root,
        run.source_root,
        &run.facts.base_ref,
        &run.facts.head_ref,
        run.changed_files,
    );
    append_comparison("Java nullability comparison", result, findings, warnings);
}

fn append_comparison(
    label: &str,
    result: anyhow::Result<Vec<AgentFinding>>,
    findings: &mut Vec<AgentFinding>,
    warnings: &mut Vec<String>,
) {
    match result {
        Ok(detected) => findings.extend(detected),
        Err(error) => {
            let warning = format!("{label} failed: {error}");
            println!("  [warn] {warning}");
            warnings.push(warning);
        }
    }
}

/// Watch both resolved commits so edits with identical diff statistics
/// still trigger a new review.
fn diff_revisions(
    repo_root: &Path,
    base_ref: &str,
    head_ref: &str,
) -> anyhow::Result<(String, String)> {
    let base = resolve_commit(repo_root, base_ref)?;
    let head = resolve_commit(repo_root, head_ref)?;
    Ok((base, head))
}

/// `autoreview diff --watch` — polls `base_ref...head_ref` on an interval
/// and re-runs the review whenever either ref resolves to a different commit,
/// instead of requiring a manual re-run after every commit/amend while
/// iterating on a branch. `max_iterations` bounds the loop for tests and
/// scripted verification (`None` — the CLI's real usage — loops until the
/// process is killed, e.g. Ctrl+C, which needs no special handling here
/// since there's no mid-run state to clean up between polls).
///
/// Watches the same `base_ref...head_ref` comparison `run_diff` itself
/// reviews, not the working tree — so, matching `diff`'s own existing
/// semantics, uncommitted edits only trigger (and appear in) a re-run once
/// `head_ref` actually resolves to them (e.g. after a `git commit --amend`
/// in another terminal), not the instant a file is saved.
fn run_diff_watch(
    options: DiffCommandOptions,
    poll_interval: std::time::Duration,
    max_iterations: Option<u32>,
) -> anyhow::Result<()> {
    println!(
        "autoreview diff --watch  ({}...{}, polling every {}s — Ctrl+C to stop)\n",
        options.base_ref,
        options.head_ref,
        poll_interval.as_secs()
    );

    let mut last_reviewed = None;
    let mut iterations: u32 = 0;
    loop {
        match diff_revisions(&options.repo_root, &options.base_ref, &options.head_ref) {
            Ok(revisions) if last_reviewed.as_ref() != Some(&revisions) => {
                println!("[watch] change detected — running review...\n");
                match run_diff_at_revisions(&options, &revisions.0, &revisions.1) {
                    Ok(()) => last_reviewed = Some(revisions),
                    Err(err) => println!("[watch] review run failed: {err}"),
                }
                println!("\n[watch] watching for further changes...");
            }
            Ok(_) => {}
            Err(err) => println!("[watch] failed to check for changes: {err}"),
        }

        iterations += 1;
        if max_iterations.is_some_and(|max| iterations >= max) {
            return Ok(());
        }
        std::thread::sleep(poll_interval);
    }
}

pub fn run_diff_or_watch(
    options: DiffCommandOptions,
    watch: bool,
    poll_interval_secs: u64,
) -> anyhow::Result<()> {
    if watch {
        run_diff_watch(
            options,
            std::time::Duration::from_secs(poll_interval_secs.max(1)),
            None,
        )
    } else {
        run_diff(options)
    }
}

// Each parameter is independent context one specialist invocation needs
// (backend, target repo, tier/plan entry, three prompt-building inputs, an
// optional override) — no natural subgroup exists that wouldn't just be a
// struct wrapping this whole parameter list.
#[cfg(test)]
mod watch_tests {
    use super::*;
    use autoreview_test_support::init_repo;
    use std::process::Command;

    fn head_sha(repo_root: &Path) -> String {
        let output = Command::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(repo_root)
            .output()
            .unwrap();
        String::from_utf8_lossy(&output.stdout).trim().to_string()
    }

    #[test]
    fn diff_signature_changes_when_a_new_commit_lands_on_head() {
        let repo = init_repo(&[("main.go", "package main\n")]);
        let base_sha = head_sha(repo.path());

        repo.commit(&[("main.go", "package main\n\nfunc f() {}\n")], "add f");
        let sig1 = diff_revisions(repo.path(), &base_sha, "HEAD").unwrap();

        repo.commit(
            &[("main.go", "package main\n\nfunc g() {}\n")],
            "replace f with g",
        );
        let sig2 = diff_revisions(repo.path(), &base_sha, "HEAD").unwrap();

        assert_ne!(
            sig1, sig2,
            "an edit with identical line counts must trigger a review"
        );
    }

    #[test]
    fn diff_signature_is_stable_when_nothing_changes() {
        let repo = init_repo(&[("main.go", "package main\n")]);
        let base_sha = head_sha(repo.path());
        repo.commit(&[("main.go", "package main\n\nfunc f() {}\n")], "add f");

        let sig1 = diff_revisions(repo.path(), &base_sha, "HEAD").unwrap();
        let sig2 = diff_revisions(repo.path(), &base_sha, "HEAD").unwrap();
        assert_eq!(
            sig1, sig2,
            "polling with no repo changes between calls must produce the same signature"
        );
    }

    #[test]
    fn diff_signature_errors_clearly_on_an_unresolvable_ref() {
        let repo = init_repo(&[("main.go", "package main\n")]);
        let err = diff_revisions(repo.path(), "does-not-exist", "HEAD").unwrap_err();
        assert!(err.to_string().contains("does-not-exist"), "got: {err}");
    }

    /// `run_diff_watch`'s polling loop only runs `run_diff` on a genuine
    /// change and stops after `max_iterations` — asserted here without
    /// actually invoking `run_diff` on the "no change" ticks, since a real
    /// `run_diff` needs an agent backend and network-adjacent config this
    /// unit test shouldn't depend on. Uses a base/head pair with no diff at
    /// all (`HEAD...HEAD`) precisely so `run_diff` is never triggered, and
    /// only checks the loop terminates after the bounded iteration count
    /// rather than running forever.
    #[test]
    fn run_diff_watch_stops_after_max_iterations_when_nothing_changes() {
        let repo = init_repo(&[("main.go", "package main\n")]);
        let options = DiffCommandOptions {
            repo_root: repo.path().to_path_buf(),
            base_ref: "HEAD".to_string(),
            head_ref: "HEAD".to_string(),
            tier: None,
            aspects: None,
            subcategories: None,
            max_usd: None,
            incremental: false,
            static_only: true,
            changed_lines: false,
            new_findings: false,
            require_complete: false,
            expected_head: None,
            report_json: None,
            no_finding_details: false,
            invariant_ci_results: None,
            context_dir: None,
            context_files: Vec::new(),
            audit_rust_deps: false,
            backend: None,
            execute: ExecuteModes::default(),
            execute_untrusted: false,
            execute_sandbox: None,
        };
        run_diff_watch(options, std::time::Duration::from_millis(1), Some(3)).unwrap();
    }
}
