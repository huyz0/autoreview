use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::process::Command;

use autoreview_core::analyzers::framework_checks::{
    review_with_cross_file_smells, FrameworkReview,
};
use autoreview_core::analyzers::gitleaks;
use autoreview_core::analyzers::semgrep::LocalConfig as SemgrepConfig;
use autoreview_core::analyzers::ast_grep::run_ast_grep_scoped;
use autoreview_core::{run_golangci_lint, ResolvedRulePack};
use autoreview_langsupport::Language;
use autoreview_schema::{
    AgentFinding, AnalysisCoverageIssue, ArtifactChecksConfig, Finding, FindingSource, FindingSourceKind, Location, LocationRange, PatchSafety, Severity, Side,
    FIX_META_KEY,
};

pub(super) struct ReviewInput<'a> {
    pub repo_root: &'a Path,
    pub source_root: &'a Path,
    pub aspects: Option<&'a [String]>,
    pub audit_rust_deps: bool,
    pub tier4_go: bool,
    pub artifact_checks: &'a ArtifactChecksConfig,
    pub semgrep: Option<&'a anyhow::Result<SemgrepConfig>>,
    pub workflow_paths: Option<&'a [String]>,
    pub spring: &'a autoreview_schema::SpringReviewConfig,
    /// Set for `--changed-lines` on the head snapshot. Coverage gaps in
    /// functions these lines don't touch are then advisory.
    pub changed_lines: Option<&'a super::diff_lines::ChangedLines>,
}

impl ReviewInput<'_> {
    fn wants(&self, category: &str) -> bool {
        self.aspects
            .is_none_or(|aspects| aspects.iter().any(|aspect| aspect == category))
    }
}

pub(super) struct Collected {
    pub findings: Vec<AgentFinding>,
    pub warnings: Vec<String>,
    pub coverage: Vec<AnalysisCoverageIssue>,
    pub credential_redaction: CredentialRedaction,
}

pub(super) struct CredentialRedaction {
    framework: FrameworkReview,
    gitleaks: Option<gitleaks::Review>,
}

/// A finding on this line with something to redact.
fn excerpt(path: &str, line: u32) -> AgentFinding {
    AgentFinding {
        source: FindingSource { kind: FindingSourceKind::Agent, tool: String::new(), rule_id: None, aspect: None, backend: None },
        category: String::new(),
        severity: Severity::Info,
        confidence: 0.0,
        title: String::new(),
        message: String::new(),
        location: Location {
            path: path.into(),
            range: LocationRange { start_line: line, ..Default::default() },
            snippet: String::new(),
            side: Side::New,
        },
        related_locations: None,
        suggestion: None,
        suggested_patch: Some(String::new()),
        tags: None,
        meta: None,
    }
}

impl CredentialRedaction {
    pub fn redact_excerpts(&self, findings: &mut [AgentFinding]) {
        self.framework.redact_excerpts(findings);
        if let Some(scan) = &self.gitleaks {
            scan.redact_excerpts(findings);
        }
    }

    /// Takes the patch out of each finding whose patch shows a line with
    /// credential data. It also holds the lines around the change, and a
    /// model's line numbers can be wrong, so this goes by the text.
    pub fn withhold_patches<'a>(&self, source_root: &Path, findings: impl Iterator<Item = &'a mut Finding>) {
        let mut secrets: HashMap<String, HashSet<String>> = HashMap::new();
        for finding in findings {
            let Some(suggestion) = &mut finding.suggestion else { continue };
            let Some(patch) = suggestion.patch.as_deref() else { continue };
            let named = patch.lines().filter_map(|line| line.strip_prefix("+++ b/")?.split('\t').next());
            let shows = [finding.location.path.as_str()].into_iter().chain(named).any(|path| {
                let secret = secrets.entry(path.to_string()).or_insert_with(|| self.credential_lines(source_root, path));
                !secret.is_empty() && patch.lines().any(|line| line.get(1..).is_some_and(|text| secret.contains(text.trim())))
            });
            if shows {
                println!("  [note] the patch for '{}' is left out, as it shows a credential", finding.title);
                suggestion.patch = None;
                suggestion.safety = PatchSafety::NeedsReview;
                suggestion.description.push_str(" (The patch is left out, as it shows a credential.)");
                if let Some(meta) = &mut finding.meta {
                    meta.remove(FIX_META_KEY);
                }
            }
        }
    }

    /// The lines of `path` with credential data. Short ones, such as a closing
    /// bracket, are left out: they say nothing and stand everywhere.
    fn credential_lines(&self, source_root: &Path, path: &str) -> HashSet<String> {
        let text = std::fs::read_to_string(source_root.join(path)).unwrap_or_default();
        let mut excerpts: Vec<AgentFinding> = (1..).zip(text.lines()).map(|(number, _)| excerpt(path, number)).collect();
        self.redact_excerpts(&mut excerpts);
        let secret = text.lines().zip(excerpts).filter(|(line, excerpt)| excerpt.suggested_patch.is_none() && line.trim().len() >= 8);
        secret.map(|(line, _)| line.trim().to_string()).collect()
    }
}

pub(super) fn collect(
    input: ReviewInput<'_>,
    changed_files: &[String],
    packs: &[ResolvedRulePack],
) -> Collected {
    let languages =
        autoreview_langsupport::languages_present(changed_files.iter().map(String::as_str));
    let mut warnings = Vec::new();
    let mut coverage = Vec::new();
    let mut findings = lint(
        input.source_root,
        changed_files,
        packs,
        &autoreview_core::analyzers::spring::pack_exclusions(changed_files, input.spring, packs),
        &mut warnings,
        &mut coverage,
    );
    if input.wants("security") {
        findings.extend(autoreview_core::analyzers::agent_instruction_unicode::run(
            input.source_root,
            changed_files,
        ));
        let bicep = autoreview_core::analyzers::bicep::run(input.source_root, changed_files);
        findings.extend(bicep.findings);
        for issue in bicep.coverage {
            record_warning(&mut warnings, issue.detail.clone());
            coverage.push(issue);
        }
    }
    match input.semgrep {
        Some(Ok(config)) => match config.scan(input.source_root, changed_files) {
            Ok(scan) => {
                findings.extend(scan.findings);
                for issue in scan.coverage {
                    record_warning(&mut warnings, issue.detail.clone());
                    coverage.push(issue);
                }
            }
            Err(error) => record_tool_issue(
                &mut warnings,
                &mut coverage,
                "semgrep",
                "tool_failed",
                format!("Semgrep scan failed: {error:#}"),
            ),
        },
        Some(Err(error)) => record_tool_issue(
            &mut warnings,
            &mut coverage,
            "semgrep",
            "policy_invalid",
            format!("Semgrep configuration failed: {error:#}"),
        ),
        None => {}
    }
    if input.audit_rust_deps && input.wants("security") {
        findings.extend(audit_dependencies(
            input.source_root,
            changed_files,
            &mut warnings,
            &mut coverage,
        ));
    }
    if let Some(snapshot) = input
        .artifact_checks
        .npm_advisory_snapshot
        .as_deref()
        .filter(|_| input.wants("security"))
    {
        findings.extend(audit_npm(
            &input,
            changed_files,
            snapshot,
            &mut warnings,
            &mut coverage,
        ));
    }
    findings.extend(artifact_findings(
        &input,
        changed_files,
        &mut warnings,
        &mut coverage,
    ));
    findings.extend(structural(
        input.source_root,
        changed_files,
        packs,
        &languages,
        input.wants("design"),
    ));
    findings.extend(check_layers(
        input.repo_root,
        input.source_root,
        changed_files,
        &mut warnings,
    ));
    findings.extend(cross_file(
        &input,
        changed_files,
        packs,
        &mut warnings,
        &mut coverage,
    ));
    match autoreview_core::analyzers::terraform::run_with_config(
        input.source_root,
        changed_files,
        |category| input.wants(category),
        input.artifact_checks,
    ) {
        Ok(review) => {
            review.redact_excerpts(&mut findings);
            findings.extend(review.findings);
            for issue in review.coverage {
                record_warning(&mut warnings, issue.detail.clone());
                coverage.push(issue);
            }
        }
        Err(error) => record_tool_issue(
            &mut warnings,
            &mut coverage,
            "autoreview-terraform",
            "parser_unavailable",
            format!("Terraform checks failed: {error:#}"),
        ),
    }
    match autoreview_core::analyzers::kubernetes::run_with_config(
        input.source_root,
        changed_files,
        input.artifact_checks,
    ) {
        Ok(review) => {
            review.redact_excerpts(&mut findings);
            findings.extend(
                review
                    .findings
                    .into_iter()
                    .filter(|finding| input.wants(&finding.category)),
            );
            for issue in review.coverage {
                let argo = issue.rule.as_deref()
                    == Some(autoreview_core::analyzers::kubernetes::ARGO_EVENT_KEY_RULE_ID);
                if (argo && input.wants("correctness"))
                    || (!argo && (input.wants("security") || input.wants("design")))
                {
                    record_warning(&mut warnings, issue.detail.clone());
                    coverage.push(issue);
                }
            }
        }
        Err(error) => record_tool_issue(
            &mut warnings,
            &mut coverage,
            "autoreview-kubernetes",
            "snapshot_unavailable",
            format!("Kubernetes checks failed: {error:#}"),
        ),
    }
    let mut framework = review_with_cross_file_smells(
        input.source_root,
        changed_files,
        input.artifact_checks,
    );
    framework.redact_excerpts(&mut findings);
    findings.append(&mut framework.findings);
    for issue in framework.coverage.drain(..) {
        let aspect = match issue.reason.as_str() {
            "package_references_incomplete" | "declaration_references_unresolved" => "design",
            "query_helper_unresolved" => "performance",
            _ => "correctness",
        };
        if input.wants(aspect) {
            record_warning(&mut warnings, issue.detail.clone());
            coverage.push(issue);
        }
    }
    let mut gitleaks_redaction = None;
    if input.artifact_checks.gitleaks && input.wants("security") {
        match gitleaks::run(input.repo_root, input.source_root, changed_files) {
            Ok(mut scan) => {
                scan.redact_excerpts(&mut findings);
                findings.append(&mut scan.findings);
                for issue in scan.coverage.drain(..) {
                    record_warning(&mut warnings, issue.detail.clone());
                    coverage.push(issue);
                }
                gitleaks_redaction = Some(scan);
            }
            Err(error) => record_tool_issue(
                &mut warnings,
                &mut coverage,
                "gitleaks",
                "tool_failed",
                format!("Gitleaks scan failed: {error:#}"),
            ),
        }
    }
    Collected {
        findings,
        warnings,
        coverage,
        credential_redaction: CredentialRedaction {
            framework,
            gitleaks: gitleaks_redaction,
        },
    }
}

fn record_warning(warnings: &mut Vec<String>, message: String) {
    println!("  [warn] {message}");
    warnings.push(message);
}

pub(super) fn record_tool_issue(
    warnings: &mut Vec<String>,
    coverage: &mut Vec<AnalysisCoverageIssue>,
    tool: &str,
    reason: &str,
    message: String,
) {
    record_coverage_issue(warnings, coverage, (tool, reason), None, message);
}

fn record_coverage_issue(
    warnings: &mut Vec<String>,
    coverage: &mut Vec<AnalysisCoverageIssue>,
    tool_and_reason: (&str, &str),
    path: Option<&str>,
    message: String,
) {
    record_warning(warnings, message.clone());
    let (tool, reason) = tool_and_reason;
    coverage.push(AnalysisCoverageIssue {
        analyzer: tool.into(),
        reason: reason.into(),
        scope: if path.is_some() { "file" } else { "analyzer" }.into(),
        path: path.map(str::to_owned),
        line: None,
        rule: None,
        detail: message,
    });
}

fn container_configuration_findings(
    input: &ReviewInput<'_>,
    paths: &[String],
    warnings: &mut Vec<String>,
    coverage: &mut Vec<AnalysisCoverageIssue>,
) -> Vec<AgentFinding> {
    let root = input.source_root;
    let checks = input.artifact_checks;
    let mut findings = Vec::new();
    if input.wants("security") || input.wants("correctness") || input.wants("design") {
        match autoreview_core::analyzers::dockerfile::run_with_config(root, paths, checks) {
            Ok(review) => {
                findings.extend(
                    review
                        .findings
                        .into_iter()
                        .filter(|finding| input.wants(&finding.category)),
                );
                for issue in review.coverage {
                    record_warning(warnings, issue.detail.clone());
                    coverage.push(issue);
                }
            }
            Err(error) => record_tool_issue(
                warnings,
                coverage,
                "autoreview-dockerfile",
                "parser_unavailable",
                format!("Dockerfile checks failed: {error:#}"),
            ),
        }
    }
    if input.wants("security") || input.wants("design") {
        findings.extend(
            autoreview_core::analyzers::nginx::run(root, paths)
                .into_iter()
                .filter(|finding| input.wants(&finding.category)),
        );
        match autoreview_core::analyzers::docker_compose::run_with_config(root, paths, checks) {
            Ok(review) => {
                findings.extend(
                    review
                        .findings
                        .into_iter()
                        .filter(|finding| input.wants(&finding.category)),
                );
                for issue in review.coverage {
                    record_warning(warnings, issue.detail.clone());
                    coverage.push(issue);
                }
            }
            Err(error) => record_tool_issue(
                warnings,
                coverage,
                "autoreview-docker-compose",
                "snapshot_unavailable",
                format!("Docker Compose checks failed: {error:#}"),
            ),
        }
    }
    findings
}

fn artifact_findings(
    input: &ReviewInput<'_>,
    paths: &[String],
    warnings: &mut Vec<String>,
    coverage: &mut Vec<AnalysisCoverageIssue>,
) -> Vec<AgentFinding> {
    let checks = input.artifact_checks;
    let root = input.source_root;
    let mut findings = Vec::new();
    if input.wants("correctness") || input.wants("performance") {
        let semgrep_policies = if input.wants("correctness") {
            &checks.semgrep_authoring[..]
        } else {
            &[]
        };
        let review = autoreview_core::analyzers::semgrep_config_checks::run_with_policy(
            root,
            paths,
            semgrep_policies,
        );
        findings.extend(
            review
                .findings
                .into_iter()
                .filter(|finding| input.wants(&finding.category)),
        );
        for issue in review.coverage {
            record_warning(warnings, issue.detail.clone());
            coverage.push(issue);
        }
    }
    if input.wants("correctness") {
        match autoreview_core::analyzers::templates::run_jsp_scripting_policy(root, paths) {
            Ok(review) => {
                findings.extend(review.findings);
                for issue in review.coverage {
                    record_warning(warnings, issue.detail.clone());
                    coverage.push(issue);
                }
            }
            Err(error) => record_tool_issue(
                warnings,
                coverage,
                "autoreview-templates",
                "snapshot_unavailable",
                format!("JSP scripting policy could not run: {error:#}"),
            ),
        }
        findings.extend(autoreview_core::analyzers::hugo::run(root, paths));
        findings.extend(autoreview_core::analyzers::hugo::public_production(
            root,
            paths,
            &checks.hugo_public_production_sites,
        ));
        findings.extend(autoreview_core::analyzers::gitlab_ci::run(root, paths));
        if !checks.react_localization.is_empty() {
            match autoreview_core::run_react_localization(root, paths, &checks.react_localization) {
                Ok(hits) => findings.extend(hits),
                Err(error) => record_tool_issue(
                    warnings,
                    coverage,
                    "autoreview-react-localization",
                    "policy_invalid",
                    format!("React localization policy could not run: {error:#}"),
                ),
            }
        }
    }
    if input.wants("security") && !checks.pyramid_cookies.is_empty() {
        match autoreview_core::run_pyramid_cookie_policy(root, paths, &checks.pyramid_cookies) {
            Ok(hits) => findings.extend(hits),
            Err(error) => record_tool_issue(
                warnings,
                coverage,
                "autoreview-pyramid-cookies",
                "policy_invalid",
                format!("Pyramid cookie policy could not run: {error:#}"),
            ),
        }
    }
    if input.wants("security") && !checks.pyramid_csrf.is_empty() {
        match autoreview_core::run_pyramid_csrf_policy(root, paths, &checks.pyramid_csrf) {
            Ok(hits) => findings.extend(hits),
            Err(error) => record_tool_issue(
                warnings,
                coverage,
                "autoreview-pyramid-csrf",
                "policy_invalid",
                format!("Pyramid CSRF policy could not run: {error:#}"),
            ),
        }
    }
    if input.wants("security") || input.wants("correctness") {
        use autoreview_core::analyzers::templates;
        let documents = paths
            .iter()
            .filter(|path| templates::is_html_document(path) && !deleted_in_snapshot(root, path))
            .cloned()
            .collect::<Vec<_>>();
        match templates::run_html_with_config(
            root,
            &documents,
            input.wants("correctness"),
            input.wants("security"),
            checks,
        ) {
            Ok(review) => {
                findings.extend(review.findings);
                for issue in review.coverage {
                    record_warning(warnings, issue.detail.clone());
                    coverage.push(issue);
                }
            }
            Err(error) => record_tool_issue(
                warnings,
                coverage,
                "autoreview-templates",
                "parser_unavailable",
                format!("HTML document checks failed: {error:#}"),
            ),
        }
    }
    findings.extend(container_configuration_findings(
        input, paths, warnings, coverage,
    ));
    if input.wants("security") && !checks.visualforce_csp_paths.is_empty() {
        match autoreview_core::analyzers::templates::run_visualforce_csp_policy(
            root,
            paths,
            &checks.visualforce_csp_paths,
        ) {
            Ok(review) => {
                findings.extend(review.findings);
                for issue in review.coverage {
                    record_warning(warnings, issue.detail.clone());
                    coverage.push(issue);
                }
            }
            Err(error) => record_tool_issue(
                warnings,
                coverage,
                "autoreview-templates",
                "policy_invalid",
                format!("Visualforce CSP policy could not run: {error:#}"),
            ),
        }
    }
    if input.wants("security") {
        findings.extend(autoreview_core::analyzers::pnpm_workspace::run_with_minimum_age(
            root,
            paths,
            checks.dependency_release_age.pnpm_minimum_days,
        ));
        findings.extend(autoreview_core::analyzers::renovate::run(root, paths));
        findings.extend(autoreview_core::analyzers::yarn::run_with_minimum_age(
            root,
            paths,
            checks.dependency_release_age.yarn_minimum_days,
        ));
        findings.extend(
            autoreview_core::analyzers::package_release_age::run_with_config(
                root,
                paths,
                &checks.dependency_release_age,
            ),
        );
        findings.extend(autoreview_core::analyzers::aws_json::run(root, paths));
        let openapi = autoreview_core::analyzers::openapi_security::run_with_config(
            root, paths, checks,
        );
        findings.extend(openapi.findings);
        for issue in openapi.coverage {
            record_warning(warnings, issue.detail.clone());
            coverage.push(issue);
        }
        use autoreview_core::analyzers::aspnet_web_config;
        let web_configs = paths
            .iter()
            .filter(|path| aspnet_web_config::is_target(path) && !deleted_in_snapshot(root, path))
            .cloned()
            .collect::<Vec<_>>();
        match aspnet_web_config::run(root, &web_configs) {
            Ok(review) => {
                findings.extend(review.findings);
                for issue in review.coverage {
                    record_warning(warnings, issue.detail.clone());
                    coverage.push(issue);
                }
            }
            Err(error) => record_tool_issue(
                warnings,
                coverage,
                "autoreview-aspnet-web-config",
                "snapshot_unavailable",
                format!("ASP.NET Web.config checks failed: {error:#}"),
            ),
        }
        match autoreview_core::analyzers::android_xml::run_with_pin_expiration_policy(
            root,
            paths,
            &checks.android_pin_expiration_paths,
        ) {
            Ok(review) => {
                findings.extend(review.findings);
                for issue in review.coverage {
                    record_warning(warnings, issue.detail.clone());
                    coverage.push(issue);
                }
            }
            Err(error) => record_tool_issue(
                warnings,
                coverage,
                "autoreview-android-config",
                "snapshot_unavailable",
                format!("Android XML checks failed: {error:#}"),
            ),
        }
        match autoreview_core::analyzers::servlet_descriptor::run(root, paths) {
            Ok(review) => {
                findings.extend(review.findings);
                for issue in review.coverage {
                    record_warning(warnings, issue.detail.clone());
                    coverage.push(issue);
                }
            }
            Err(error) => record_tool_issue(
                warnings,
                coverage,
                "autoreview-servlet-descriptor",
                "snapshot_unavailable",
                format!("Servlet descriptor checks failed: {error:#}"),
            ),
        }
        match autoreview_core::analyzers::templates::run(root, paths) {
            Ok(review) => {
                findings.extend(review.findings);
                for issue in review.coverage {
                    record_warning(warnings, issue.detail.clone());
                    coverage.push(issue);
                }
            }
            Err(error) => record_tool_issue(
                warnings,
                coverage,
                "autoreview-templates",
                "parser_unavailable",
                format!("Template checks failed: {error:#}"),
            ),
        }
        if let Some(minimum) = checks.go_tls_minimum_version {
            findings.extend(autoreview_core::run_go_tls_minimum_policy(
                root, paths, minimum,
            ));
        }
        findings.extend(autoreview_core::run_spring_session_policy(root, paths));
        findings
            .extend(autoreview_core::analyzers::spring_actuator::run_spring_actuator(root, paths));
        match autoreview_core::run_express_route_policy(root, paths, &checks.express_route_policies)
        {
            Ok(items) => findings.extend(items),
            Err(error) => record_tool_issue(
                warnings,
                coverage,
                "autoreview-express-route-policy",
                "policy_invalid",
                format!("Express route policy failed: {error}"),
            ),
        }
        if checks.immutable_github_action_refs {
            findings.extend(autoreview_core::run_workflow_policy(root, paths));
        }
        findings.extend(autoreview_core::run_workflow_security(root, paths, checks));
        let review = autoreview_core::run_github_ci_declarations(root, paths, checks);
        findings.extend(review.findings);
        for issue in review.coverage {
            record_warning(warnings, issue.detail.clone());
            coverage.push(issue);
        }
    }
    if input.wants("correctness")
        || input.wants("performance")
        || input.wants("maintainability")
        || input.wants("security")
    {
        let ocaml_paths = paths
            .iter()
            .filter(|path| {
                autoreview_core::analyzers::ocaml::is_target(path)
                    && !deleted_in_snapshot(root, path)
            })
            .cloned()
            .collect::<Vec<_>>();
        let portability = if input.wants("correctness") {
            checks.ocaml_portability.as_slice()
        } else {
            &[]
        };
        let structural_equality = if input.wants("correctness") {
            checks.ocaml_structural_equality.as_slice()
        } else {
            &[]
        };
        let input_security = if input.wants("security") {
            checks.ocaml_input_security.as_slice()
        } else {
            &[]
        };
        match autoreview_core::analyzers::ocaml::run_with_policies(
            root,
            &ocaml_paths,
            portability,
            input_security,
            structural_equality,
        ) {
            Ok(review) => {
                findings.extend(
                    review
                        .findings
                        .into_iter()
                        .filter(|finding| input.wants(&finding.category)),
                );
                for issue in review.coverage {
                    record_warning(warnings, issue.detail.clone());
                    coverage.push(issue);
                }
            }
            Err(error) => record_tool_issue(
                warnings,
                coverage,
                "autoreview-ocaml",
                "parser_unavailable",
                format!("OCaml syntax checks failed: {error:#}"),
            ),
        }
    }
    if !input.wants("correctness") && !input.wants("security") {
        return findings;
    }
    let bash_paths = paths
        .iter()
        .filter(|path| {
            autoreview_core::analyzers::bash::is_target(path) && !deleted_in_snapshot(root, path)
        })
        .cloned()
        .collect::<Vec<_>>();
    match autoreview_core::analyzers::bash::run(root, &bash_paths) {
        Ok((results, issues)) => {
            findings.extend(
                results
                    .into_iter()
                    .filter(|finding| input.wants(&finding.category)),
            );
            for issue in issues {
                record_warning(warnings, issue.detail.clone());
                coverage.push(issue);
            }
        }
        Err(error) => record_tool_issue(
            warnings,
            coverage,
            "autoreview-bash",
            "parser_unavailable",
            format!("Bash syntax checks failed: {error:#}"),
        ),
    }
    if !input.wants("correctness") {
        return findings;
    }
    if checks.github_actions_workflow_contracts {
        match autoreview_core::run_workflow_contracts(root, input.workflow_paths.unwrap_or(paths)) {
            Ok(result) => {
                findings.extend(result.findings);
                for issue in result.coverage {
                    record_warning(warnings, issue.detail.clone());
                    coverage.push(issue);
                }
            }
            Err(error) => record_tool_issue(
                warnings,
                coverage,
                "actionlint",
                "tool_failed",
                format!("GitHub Actions workflow contract check unavailable: {error:#}"),
            ),
        }
    }
    match autoreview_core::run_npm_package_completeness(
        root,
        paths,
        &checks.npm_package_completeness,
    ) {
        Ok(result) => {
            findings.extend(result.findings);
            for issue in result.coverage {
                record_warning(warnings, issue.detail.clone());
                coverage.push(issue);
            }
        }
        Err(error) => record_tool_issue(
            warnings,
            coverage,
            "autoreview-npm-package",
            "policy_failed",
            format!("npm package completeness failed: {error:#}"),
        ),
    }
    findings.extend(autoreview_core::run_locale_catalog_policy(
        root,
        paths,
        &checks.locale_catalogs,
    ));
    match autoreview_core::run_mybatis_mapper_policy(
        root,
        paths,
        &checks.mybatis_named_record_arguments,
    ) {
        Ok(items) => findings.extend(items),
        Err(error) => record_tool_issue(
            warnings,
            coverage,
            "autoreview-mybatis",
            "policy_failed",
            format!("MyBatis mapper policy failed: {error:#}"),
        ),
    }
    for (name, result) in [
        (
            "PostgreSQL migration",
            autoreview_core::run_postgres_migration_policy(
                root,
                paths,
                &checks.transactional_postgres_migrations,
            ),
        ),
        (
            "Outbox",
            autoreview_core::run_outbox_policy(root, paths, &checks.outbox_operations),
        ),
    ] {
        match result {
            Ok(result) => findings.extend(result),
            Err(error) => record_warning(warnings, format!("{name} policy failed: {error}")),
        }
    }
    findings
}

fn binary_available(binary: &str) -> bool {
    Command::new(binary)
        .arg("--version")
        .output()
        .is_ok_and(|output| output.status.success())
}

fn lint(
    root: &Path,
    files: &[String],
    packs: &[ResolvedRulePack],
    pack_exclusions: &HashMap<String, Vec<String>>,
    warnings: &mut Vec<String>,
    coverage: &mut Vec<AnalysisCoverageIssue>,
) -> Vec<AgentFinding> {
    let languages = autoreview_langsupport::languages_present(
        files
            .iter()
            .filter(|path| root.join(path).is_file())
            .map(String::as_str),
    );
    if languages.contains(&Language::Go) && !binary_available("golangci-lint") {
        record_tool_issue(
            warnings,
            coverage,
            "golangci-lint",
            "tool_unavailable",
            "golangci-lint is unavailable. Go linter checks were skipped.".into(),
        );
    }
    let mut findings = Vec::new();
    match run_ast_grep_scoped(root, files, packs, pack_exclusions) {
        Ok(result) => {
            findings.extend(result.findings);
            for issue in result.coverage {
                let warning = if issue.scope == "analyzer" {
                    issue.detail.clone()
                } else {
                    format!(
                        "{} [{}]: {}",
                        issue.path.as_deref().unwrap_or("ast-grep"),
                        issue.rule.as_deref().unwrap_or("pattern"),
                        issue.detail
                    )
                };
                record_warning(warnings, warning);
                coverage.push(issue);
            }
        }
        Err(err) => record_tool_issue(
            warnings,
            coverage,
            "ast-grep",
            "tool_failed",
            format!("ast-grep run failed: {err}"),
        ),
    }
    match run_golangci_lint(root, files) {
        Ok(items) => findings.extend(items),
        Err(err) => record_tool_issue(
            warnings,
            coverage,
            "golangci-lint",
            "tool_failed",
            format!("golangci-lint run failed: {err}"),
        ),
    }
    match autoreview_core::run_clippy_with_status(root, files) {
        Ok(result) => {
            findings.extend(result.findings);
            for failure in result.failures {
                record_tool_issue(warnings, coverage, "clippy", "tool_failed", failure);
            }
        }
        Err(error) => record_tool_issue(
            warnings,
            coverage,
            "clippy",
            "tool_failed",
            format!("clippy run failed: {error}"),
        ),
    }
    findings.extend(autoreview_core::run_rust_review(root, files));
    findings
}

fn audit_dependencies(
    root: &Path,
    paths: &[String],
    warnings: &mut Vec<String>,
    coverage: &mut Vec<AnalysisCoverageIssue>,
) -> Vec<AgentFinding> {
    let mut findings = Vec::new();
    for path in paths.iter().filter(|path| {
        Path::new(path)
            .file_name()
            .is_some_and(|name| name == "Cargo.lock")
    }) {
        match autoreview_core::run_cargo_audit(root, path) {
            Ok(items) => findings.extend(items),
            Err(err) => record_coverage_issue(
                warnings,
                coverage,
                ("cargo-audit", "tool_failed"),
                Some(path),
                format!("cargo audit failed for {path}: {err:#}"),
            ),
        }
    }
    findings
}

fn audit_npm(
    input: &ReviewInput<'_>,
    paths: &[String],
    snapshot: &str,
    warnings: &mut Vec<String>,
    coverage: &mut Vec<AnalysisCoverageIssue>,
) -> Vec<AgentFinding> {
    let tool = "autoreview-npm-osv";
    let paths: Vec<_> = paths
        .iter()
        .filter(|path| {
            Path::new(path)
                .file_name()
                .is_some_and(|name| name == "package-lock.json")
        })
        .collect();
    if paths.is_empty() {
        return Vec::new();
    }
    let advisories = match autoreview_core::NpmAdvisories::load(&input.repo_root.join(snapshot)) {
        Ok(advisories) => advisories,
        Err(error) => {
            record_tool_issue(
                warnings,
                coverage,
                tool,
                "advisory_snapshot_unavailable",
                format!("npm advisory coverage unavailable: {error:#}"),
            );
            return Vec::new();
        }
    };
    let mut findings = Vec::new();
    for path in paths {
        match autoreview_core::audit_npm_lock(input.source_root, path, &advisories) {
            Ok(items) => findings.extend(items),
            Err(error) => record_coverage_issue(
                warnings,
                coverage,
                (tool, "lockfile_unavailable"),
                Some(path),
                format!("npm advisory coverage unavailable for {path}: {error:#}"),
            ),
        }
    }
    findings
}

fn structural(
    source_root: &Path,
    changed_files: &[String],
    registered_packs: &[ResolvedRulePack],
    languages_present: &HashSet<Language>,
    design: bool,
) -> Vec<AgentFinding> {
    let mut findings = Vec::new();
    // Lockfiles and generated files are not hand-written, so duplicate-block
    // and size advice about them is noise.
    let hand_written: Vec<String> = changed_files
        .iter()
        .filter(|path| !autoreview_langsupport::is_lockfile_or_generated(source_root, path))
        .cloned()
        .collect();
    // Duplication detection is deliberately NOT gated by language here: its
    // sliding-window line-hash algorithm is language-agnostic and already
    // fires on non-source text files (.sql/.proto/.md/etc) — gating it to
    // the tracked source-language set would silently drop that coverage,
    // a behavior change, not a speed win. YAML/JSON/TOML are the exception:
    // the detectors skip them, since config repeats keys by design.
    findings.extend(autoreview_core::run_duplication_check(
        source_root,
        &hand_written,
    ));
    findings.extend(autoreview_core::run_cross_file_duplication_check(
        source_root,
        &hand_written,
    ));
    if design {
        findings.extend(autoreview_core::run_normalized_duplication_check(
            source_root,
            &hand_written,
        ));
        findings.extend(autoreview_core::run_complexity_check(
            source_root,
            &hand_written,
            registered_packs,
        ));
    }
    const STRUCTURAL: &[Language] = &[
        Language::Go,
        Language::Java,
        Language::Kotlin,
        Language::TypeScript,
        Language::Tsx,
        Language::JavaScript,
    ];
    let has_structural_language = STRUCTURAL
        .iter()
        .any(|language| languages_present.contains(language));
    if has_structural_language {
        findings.extend(
            autoreview_core::run_practices_check(source_root, changed_files)
                .into_iter()
                // The framework check resolves Java declarations before reporting this rule.
                .filter(|finding| {
                    finding.source.rule_id.as_deref() != Some("unused-private-method")
                        || !finding.location.path.ends_with(".java")
                }),
        );
    }
    findings
}

fn check_layers(
    repo_root: &Path,
    source_root: &Path,
    changed_files: &[String],
    warnings: &mut Vec<String>,
) -> Vec<AgentFinding> {
    let mut findings = Vec::new();
    let architecture = match autoreview_core::load_architecture_config(
        &repo_root.join(".autoreview").join("architecture.yaml"),
    ) {
        Ok(config) => config,
        Err(err) => {
            record_warning(
                warnings,
                format!("failed to parse .autoreview/architecture.yaml: {err}"),
            );
            None
        }
    };
    if let Some(architecture) = architecture.as_ref() {
        findings.extend(autoreview_core::run_architecture_check(
            source_root,
            changed_files,
            architecture,
        ));
    }
    let cargo_review =
        autoreview_core::run_cargo_review(source_root, changed_files, architecture.as_ref());
    findings.extend(cargo_review.findings);
    for warning in cargo_review.warnings {
        record_warning(warnings, format!("Cargo review: {warning}"));
    }
    findings
}

fn cross_file(
    input: &ReviewInput<'_>,
    changed_files: &[String],
    registered_packs: &[ResolvedRulePack],
    warnings: &mut Vec<String>,
    coverage: &mut Vec<AnalysisCoverageIssue>,
) -> Vec<AgentFinding> {
    let ReviewInput {
        repo_root,
        source_root,
        tier4_go,
        ..
    } = *input;
    let mut findings = Vec::new();
    // archgraph (Tier 2): whole-repo import-cycle detection (Go and
    // Java/Kotlin, each its own graph), a no-op for a repo/diff with
    // neither a go.mod nor any .go/.java/.kt files touched.
    findings.extend(autoreview_core::run_archgraph_check(
        source_root,
        changed_files,
    ));
    findings.extend(autoreview_core::run_symindex_check_with_tier4(
        source_root,
        changed_files,
        tier4_go,
    ));
    let dataflow_files: Vec<_> = changed_files
        .iter()
        .filter(|path| !deleted_in_snapshot(source_root, path))
        .cloned()
        .collect();
    let dataflow = autoreview_core::run_dataflow_check_with_coverage(
        repo_root,
        source_root,
        &dataflow_files,
        registered_packs,
    );
    findings.extend(dataflow.findings);
    // The report keeps every gap for tools. People read one warning per
    // file, since a single function can trip every call-sequence rule.
    // Gaps outside the reviewed change are advisory: shown, but not
    // warnings, so they don't fail the review gate.
    let (advisory, blocking): (Vec<_>, Vec<_>) = dataflow.coverage.iter().cloned().partition(|issue| {
        is_advisory_gap(issue, changed_files, input.changed_lines, source_root)
    });
    for (issues, is_advisory) in [(blocking, false), (advisory, true)] {
        for issue in autoreview_core::group_coverage_by_file(issues) {
            let location = issue.path.as_deref().unwrap_or("dataflow");
            let rule = issue
                .rule
                .as_deref()
                .map_or(String::new(), |rule| format!(" [{rule}]"));
            let message = format!("{location}{rule}: {}", issue.detail);
            if is_advisory {
                println!("  [note] {message}");
            } else {
                record_warning(warnings, message);
            }
        }
    }
    coverage.extend(dataflow.coverage);
    findings.extend(autoreview_core::run_divergent_change_check(
        source_root,
        changed_files,
    ));
    findings.extend(autoreview_core::run_bidi_control_character_check(
        source_root,
        changed_files,
    ));
    findings
}

/// A coverage gap that doesn't limit the review of the change: it is in a
/// file the diff didn't change or, with `--changed-lines`, in a function
/// whose lines the diff didn't touch. A gap without a path or line, or
/// outside any function, still counts.
pub(super) fn is_advisory_gap(
    issue: &AnalysisCoverageIssue,
    changed_files: &[String],
    changed_lines: Option<&super::diff_lines::ChangedLines>,
    source_root: &Path,
) -> bool {
    if autoreview_core::is_advisory_coverage(issue, changed_files) {
        return true;
    }
    let (Some(lines), Some(path), Some(line)) = (changed_lines, issue.path.as_deref(), issue.line) else {
        return false;
    };
    let Some(language) = autoreview_langsupport::language_for_path(Path::new(path)) else {
        return false;
    };
    let Ok(source) = std::fs::read_to_string(source_root.join(path)) else {
        return false;
    };
    autoreview_langsupport::enclosing_function_lines(language, &source, line)
        .is_some_and(|(start, end)| !lines.touches_new(path, start, end))
}

// `changed_files` comes from a Git diff, which includes deleted paths. Only
// exclude a missing path when the review snapshot's own HEAD confirms that
// it is absent; an unavailable Git state must not silently hide a skip.
fn deleted_in_snapshot(root: &Path, path: &str) -> bool {
    if root.join(path).symlink_metadata().is_ok() || !root.join(".git").exists() {
        return false;
    }
    Command::new("git")
        .current_dir(root)
        .args(["--literal-pathspecs", "ls-tree", "-z", "HEAD", "--", path])
        .output()
        .is_ok_and(|result| result.status.success() && result.stdout.is_empty())
}

#[cfg(test)]
mod tests {
    use super::{artifact_findings, deleted_in_snapshot, ArtifactChecksConfig, CredentialRedaction, Finding, PatchSafety, ReviewInput};

    #[test]
    fn a_patch_that_shows_a_credential_is_left_out() {
        let dir = tempfile::tempdir().unwrap();
        let secret = format!("client = anthropic.Anthropic(api_key=\"sk-ant-api03-{}\")", "Ab3dEf6hIj9kLm2n".repeat(5) + "xYz12_-AA");
        std::fs::write(dir.path().join("a.py"), format!("import anthropic\n\n{secret}\n\ndef f():\n    return 1\n")).unwrap();
        std::fs::write(dir.path().join("b.py"), "def g():\n    return 1\n").unwrap();
        let framework = super::review_with_cross_file_smells(dir.path(), &["a.py".into(), "b.py".into()], &ArtifactChecksConfig::default());
        let redaction = CredentialRedaction { framework, gitleaks: None };
        let finding = |path: &str, patch: &str| -> Finding {
            serde_json::from_value(serde_json::json!({
                "id": "f1", "fingerprints": {"primary": "p"}, "source": {"kind": "agent", "tool": "claude-code"},
                "category": "correctness", "severity": "low", "confidence": 1.0, "title": "t", "message": "m",
                "location": {"path": path, "range": {"startLine": 6}, "snippet": "", "side": "new"},
                "suggestion": {"description": "d", "patch": patch, "safety": "safe-autofix"},
                "meta": {"fixVerification": {"label": "verified", "checks": []}, "reproduction": 1}
            }))
            .unwrap()
        };
        let edit = "@@ -5,2 +5,2 @@\n def f():\n-    return 1\n+    return 2\n";
        for (path, patch, kept) in [
            ("a.py", format!("--- a/a.py\n+++ b/a.py\n{edit}"), true),
            ("a.py", format!("@@ -80,3 +80,3 @@\n {secret}\n \n{edit}"), false),
            ("a.py", format!("@@ -3 +3 @@\n-{secret}\n+client = anthropic.Anthropic()\n"), false),
            ("b.py", format!("--- a/b.py\n+++ b/b.py\n@@ -1 +1 @@\n-def g():\n+def h():\n--- a/a.py\n+++ b/a.py\n@@ -3 +3 @@\n-{secret}\n+x\n"), false),
        ] {
            let mut findings = [finding(path, &patch)];
            redaction.withhold_patches(dir.path(), findings.iter_mut());
            let [finding] = findings;
            let suggestion = finding.suggestion.unwrap();
            assert_eq!(suggestion.patch.is_some(), kept, "{patch}");
            assert_eq!(suggestion.safety == PatchSafety::SafeAutofix, kept);
            assert_eq!(suggestion.description, if kept { "d" } else { "d (The patch is left out, as it shows a credential.)" });
            let meta = finding.meta.unwrap();
            assert_eq!(meta.contains_key("fixVerification"), kept);
            assert!(meta.contains_key("reproduction"));
        }
    }

    #[test]
    fn routes_semgrep_authoring_checks_by_their_category() {
        let repo = autoreview_test_support::init_repo(&[(
            "rules.yaml",
            r#"rules:
  - id: broad
    languages: [javascript]
    message: Check
    severity: INFO
    pattern: $EXPR
  - id: duplicated
    languages: [javascript]
    message: Check
    severity: INFO
    pattern-either:
      - pattern: run($ITEM)
      - pattern: run($ITEM)
  - id: scalar-proof
    languages: [javascript]
    message: Check
    severity: INFO
    patterns:
      - pattern: |-
          1
      - pattern-not: '1'
"#,
        )]);
        let checks = ArtifactChecksConfig::default();
        let path = "rules.yaml".to_owned();
        for (category, expected) in [
            ("performance", &["semgrep-config-bare-metavariable"][..]),
            (
                "correctness",
                &[
                    "semgrep-config-duplicate-pattern",
                    "semgrep-config-duplicate-pattern",
                ][..],
            ),
        ] {
            let aspects = [category.to_owned()];
            let input = ReviewInput {
                repo_root: repo.path(),
                source_root: repo.path(),
                aspects: Some(&aspects),
                audit_rust_deps: false,
                tier4_go: false,
                artifact_checks: &checks,
                semgrep: None,
                workflow_paths: None,
                spring: &Default::default(),
                changed_lines: None,
            };
            let hits = artifact_findings(
                &input,
                std::slice::from_ref(&path),
                &mut Vec::new(),
                &mut Vec::new(),
            );
            let rules: Vec<_> = hits
                .iter()
                .filter_map(|hit| hit.source.rule_id.as_deref())
                .collect();
            assert_eq!(rules, expected);
        }
    }

    #[test]
    fn deleted_snapshot_paths_are_distinguished_from_missing_tracked_sources() {
        let repo = autoreview_test_support::init_repo(&[
            ("tracked.go", "package example\n"),
            ("present.go", "package example\n"),
        ]);
        assert!(!deleted_in_snapshot(repo.path(), "present.go"));
        std::fs::remove_file(repo.path().join("tracked.go")).unwrap();
        assert!(!deleted_in_snapshot(repo.path(), "tracked.go"));
        assert!(deleted_in_snapshot(repo.path(), "deleted.go"));
        let invalid = tempfile::tempdir().unwrap();
        std::fs::create_dir(invalid.path().join(".git")).unwrap();
        assert!(!deleted_in_snapshot(invalid.path(), "missing.go"));
    }
}
