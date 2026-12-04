use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;

use anyhow::ensure;
use autoreview_core::analyzers::{docker_compose, dockerfile, framework_checks, kubernetes, terraform};
use autoreview_schema::AgentFinding;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(in crate::commands) enum Tool {
    AstGrep,
    AutoreviewArchgraph,
    AutoreviewComplexity,
    AutoreviewDataflow,
    AutoreviewDuplication,
    AutoreviewDockerfile,
    AutoreviewDockerCompose,
    AutoreviewFrameworks,
    AutoreviewKubernetes,
    AutoreviewMybatis,
    AutoreviewNpmPackage,
    AutoreviewRust,
    AutoreviewTerraform,
}

#[derive(Debug)]
pub(super) struct IncompleteAnalysis(pub(super) Vec<autoreview_schema::AnalysisCoverageIssue>);

impl std::fmt::Display for IncompleteAnalysis {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let details = self
            .0
            .iter()
            .map(|issue| {
                let path = issue.path.as_deref().unwrap_or("repository");
                let location = issue
                    .line
                    .map_or_else(|| path.to_owned(), |line| format!("{path}:{line}"));
                format!("{location}: {}", issue.detail)
            })
            .collect::<Vec<_>>()
            .join("; ");
        write!(formatter, "analysis was incomplete: {details}")
    }
}

impl std::error::Error for IncompleteAnalysis {}

impl Tool {
    pub(super) fn scan(
        self,
        source: &Path,
        paths: &[String],
        rules: &BTreeSet<String>,
    ) -> anyhow::Result<Vec<AgentFinding>> {
        self.scan_with_packs(source, paths, rules, &[])
    }

    pub(in crate::commands) fn scan_with_packs(
        self,
        source: &Path,
        paths: &[String],
        rules: &BTreeSet<String>,
        packs: &[autoreview_core::ResolvedRulePack],
    ) -> anyhow::Result<Vec<AgentFinding>> {
        let findings = match self {
            Self::AstGrep => {
                ensure!(
                    Command::new("ast-grep")
                        .arg("--version")
                        .output()
                        .is_ok_and(|output| output.status.success()),
                    "ast-grep is required for this rule"
                );
                let result = autoreview_core::run_ast_grep_with_coverage(source, paths, packs)?;
                completed_findings(result.findings, result.coverage, rules, packs)?
            }
            Self::AutoreviewComplexity => {
                autoreview_core::run_complexity_check(source, paths, packs)
            }
            Self::AutoreviewArchgraph => autoreview_core::run_archgraph_check(source, paths),
            Self::AutoreviewDataflow => {
                let result =
                    autoreview_core::run_dataflow_check_with_coverage(source, source, paths, packs);
                completed_findings(result.findings, result.coverage, rules, packs)?
            }
            Self::AutoreviewDuplication => {
                let mut findings = autoreview_core::run_duplication_check(source, paths);
                if rules.contains("duplicate-code-block-normalized") {
                    findings.extend(autoreview_core::run_normalized_duplication_check(
                        source, paths,
                    ));
                }
                findings
            }
            Self::AutoreviewFrameworks => {
                let config = if rules.iter().any(|rule| framework_checks::reads_repository_policy(rule)) {
                    snapshot_config(source)?.artifact_checks
                } else {
                    Default::default()
                };
                let result = framework_checks::review_with_cross_file_smells(source, paths, &config);
                completed_findings(result.findings, result.coverage, rules, packs)?
            }
            Self::AutoreviewMybatis => {
                autoreview_core::run_mybatis_mapper_policy(source, paths, &["**/*.xml".into()])?
            }
            Self::AutoreviewNpmPackage => {
                let result = autoreview_core::run_npm_package_completeness(
                    source,
                    paths,
                    &["**/package.json".into()],
                )?;
                completed_findings(result.findings, result.coverage, rules, packs)?
            }
            Self::AutoreviewRust => autoreview_core::run_rust_review(source, paths),
            Self::AutoreviewDockerCompose => {
                let config = snapshot_config(source)?;
                let result = docker_compose::run_with_config(source, paths, &config.artifact_checks)?;
                completed_findings(result.findings, result.coverage, rules, packs)?
            }
            Self::AutoreviewDockerfile => {
                let config = snapshot_config(source)?;
                let result = dockerfile::run_with_config(source, paths, &config.artifact_checks)?;
                completed_findings(result.findings, result.coverage, rules, packs)?
            }
            Self::AutoreviewKubernetes => {
                let config = snapshot_config(source)?;
                let result = kubernetes::run_with_config(source, paths, &config.artifact_checks)?;
                completed_findings(result.findings, result.coverage, rules, packs)?
            }
            Self::AutoreviewTerraform => {
                let config = snapshot_config(source)?;
                let result = terraform::run_with_config(
                    source,
                    paths,
                    |_| true,
                    &config.artifact_checks,
                )?;
                completed_findings(result.findings, result.coverage, rules, packs)?
            }
        };
        Ok(findings)
    }
}

fn snapshot_config(source: &Path) -> anyhow::Result<autoreview_schema::AutoreviewConfig> {
    let config = source.join(".autoreview/config.yaml");
    match config.symlink_metadata() {
        Ok(metadata) => ensure!(
            metadata.is_file() && config.canonicalize()?.starts_with(source.canonicalize()?),
            "Repository policy must be a regular file in the replay snapshot"
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(autoreview_schema::AutoreviewConfig::default()),
        Err(error) => return Err(error.into()),
    }
    autoreview_core::load_config(&config)
}

fn completed_findings(
    findings: Vec<AgentFinding>,
    coverage: Vec<autoreview_schema::AnalysisCoverageIssue>,
    rules: &BTreeSet<String>,
    packs: &[autoreview_core::ResolvedRulePack],
) -> anyhow::Result<Vec<AgentFinding>> {
    let relevant: Vec<_> = coverage
        .into_iter()
        .filter(|issue| affects_rules(issue, rules, packs))
        .collect();
    if !relevant.is_empty() {
        return Err(IncompleteAnalysis(relevant).into());
    }
    Ok(findings)
}

pub(super) fn validated_source(
    snapshot: &Path,
    name: &str,
    commit: &str,
    tool: Tool,
) -> anyhow::Result<String> {
    let path = Path::new(name);
    let file = snapshot.join(path);
    ensure!(
        file.symlink_metadata().is_ok_and(|meta| meta.is_file())
            && file.canonicalize()?.starts_with(snapshot.canonicalize()?),
        "'{}' must be a regular source file in {commit}",
        name
    );
    let source = std::fs::read_to_string(file)?;
    if tool == Tool::AutoreviewMybatis {
        ensure!(
            path.extension().is_some_and(|extension| extension == "xml"),
            "'{}' must be mapper XML",
            name
        );
    } else if matches!(tool, Tool::AutoreviewDockerCompose | Tool::AutoreviewDockerfile | Tool::AutoreviewKubernetes | Tool::AutoreviewTerraform) {
        let supported = match tool {
            Tool::AutoreviewDockerCompose => docker_compose::supports_path(name),
            Tool::AutoreviewDockerfile => dockerfile::supports_path(name),
            Tool::AutoreviewKubernetes => kubernetes::supports_path(name),
            _ => terraform::supports_path(name),
        };
        ensure!(supported, "'{}' is unsupported for replay with {tool:?}", name);
    } else if tool != Tool::AutoreviewDuplication {
        ensure!(
            autoreview_core::parses_cleanly(path, &source) == Some(true),
            "'{}' must parse successfully in {commit}",
            name
        );
    }
    Ok(source)
}

pub(in crate::commands) fn affects_rules(
    issue: &autoreview_schema::AnalysisCoverageIssue,
    rules: &BTreeSet<String>,
    packs: &[autoreview_core::ResolvedRulePack],
) -> bool {
    if let Some(rule) = &issue.rule {
        return rules.contains(rule);
    }
    issue.analyzer != "call-sequence"
        || rules.iter().any(|id| {
            autoreview_core::find_rule_definition(id, packs)
                .is_some_and(|rule| rule.kind == "call-sequence")
        })
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Rule {
    pub(super) tool: Tool,
    pub(super) id: String,
}

impl Rule {
    pub(super) fn matches(&self, finding: &AgentFinding) -> bool {
        finding.source.rule_id.as_deref() == Some(&self.id)
    }

    pub(super) fn compares_revisions(&self) -> bool {
        self.tool == Tool::AutoreviewFrameworks
            && self.id == "java-new-nullable-return-breaks-caller"
    }

    pub(super) fn validate_custom_language(
        &self,
        path: &Path,
        packs: &[autoreview_core::ResolvedRulePack],
    ) -> anyhow::Result<()> {
        let Some(definition) = autoreview_core::find_rule_definition(&self.id, packs) else {
            return Ok(());
        };
        if definition.source_label != "replay-frozen" {
            return Ok(());
        }
        #[derive(Deserialize)]
        struct RuleLanguage {
            language: String,
        }
        let language: RuleLanguage = serde_yaml::from_str(&definition.yaml)?;
        let declared = autoreview_langsupport::Language::from_rule_name(&language.language);
        let actual = autoreview_langsupport::language_for_path(path);
        ensure!(
            declared
                .zip(actual)
                .is_some_and(|(declared, actual)| actual.matches_rule_language(declared)),
            "custom replay rule '{}' does not apply to '{}'",
            self.id,
            path.display()
        );
        Ok(())
    }

    pub(super) fn check_replay_support(
        &self,
        packs: &[autoreview_core::ResolvedRulePack],
    ) -> anyhow::Result<()> {
        let definition = autoreview_core::find_rule_definition(&self.id, packs);
        let kind = definition.as_ref().map(|rule| rule.kind.as_str());
        let supported = match self.tool {
            Tool::AstGrep => kind == Some("pattern"),
            Tool::AutoreviewArchgraph => {
                matches!(self.id.as_str(), "import-cycle" | "web-import-cycle")
            }
            Tool::AutoreviewComplexity => kind == Some("threshold"),
            Tool::AutoreviewDataflow => {
                matches!(kind, Some("taint" | "call-sequence"))
                    || matches!(
                        self.id.as_str(),
                        "typed-nil-interface-return"
                            | "append-shared-backing-array"
                            | "npe-risk-from-helper-return"
                            | "loopvar-capture-pre-1.22"
                            | "loopvar-address-pre-1.22"
                    )
            }
            Tool::AutoreviewDuplication => matches!(
                self.id.as_str(),
                "duplicate-code-block" | "duplicate-code-block-normalized"
            ),
            Tool::AutoreviewFrameworks => kind == Some("framework"),
            Tool::AutoreviewMybatis => self.id == "mybatis-record-constructor-argument-unnamed",
            Tool::AutoreviewNpmPackage => self.id == "npm-package-missing-entry-dependency",
            Tool::AutoreviewRust => autoreview_core::rust_review_rule(&self.id).is_some(),
            Tool::AutoreviewDockerCompose => docker_compose::supports_rule(&self.id),
            Tool::AutoreviewDockerfile => dockerfile::supports_rule(&self.id),
            Tool::AutoreviewKubernetes => kubernetes::supports_rule(&self.id),
            Tool::AutoreviewTerraform => terraform::supports_rule(&self.id),
        };
        ensure!(
            supported,
            "rule '{}' is unavailable for replay with {:?}",
            self.id,
            self.tool
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn go_permission_replay_applies_the_snapshot_policy() {
        let dir = tempfile::tempdir().unwrap();
        let path = "private.go";
        std::fs::write(
            dir.path().join(path),
            "package sample\nimport \"os\"\nfunc store() error { return os.Mkdir(\"private/cache\", 0770) }\n",
        )
        .unwrap();
        let id = "go-private-path-permissions";
        let rules = BTreeSet::from([id.to_owned()]);
        let scan = || {
            Tool::AutoreviewFrameworks
                .scan(dir.path(), &[path.to_owned()], &rules)
                .unwrap()
                .into_iter()
                .filter(|finding| finding.source.rule_id.as_deref() == Some(id))
                .count()
        };
        assert_eq!(scan(), 0);
        let settings = dir.path().join(".autoreview");
        std::fs::create_dir(&settings).unwrap();
        std::fs::write(
            settings.join("config.yaml"),
            "artifactChecks:\n  goPrivatePathPermissions:\n    - paths: [private.go]\n      destinations: ['private/**']\n",
        )
        .unwrap();
        assert_eq!(scan(), 1);
    }

    #[test]
    fn go_listener_replay_loads_policy_for_each_selected_rule() {
        let dir = tempfile::tempdir().unwrap();
        let path = "listener.go";
        std::fs::write(
            dir.path().join(path),
            r#"package service
import (
    "net"
    "net/http"
    "google.golang.org/grpc"
)
func httpService() error { return http.ListenAndServe(":8080", nil) }
func grpcService() error {
    listener, err := net.Listen("tcp", ":7443")
    if err != nil { return err }
    server := grpc.NewServer()
    return server.Serve(listener)
}
"#,
        )
        .unwrap();
        let config = dir.path().join(".autoreview");
        std::fs::create_dir(&config).unwrap();
        for id in [
            "go-listener-wildcard-bind",
            "go-http-listener-requires-tls",
            "go-grpc-listener-requires-tls",
        ] {
            let rules = BTreeSet::from([id.to_owned()]);
            let scan = || {
                Tool::AutoreviewFrameworks
                    .scan(dir.path(), &[path.to_owned()], &rules)
                    .unwrap()
                    .into_iter()
                    .filter(|finding| finding.source.rule_id.as_deref() == Some(id))
                    .count()
            };
            let settings = config.join("config.yaml");
            assert_eq!(scan(), 0, "{id}");
            std::fs::write(
                &settings,
                "artifactChecks:\n  goExplicitListenerBindPaths: [listener.go]\n  goListenerTlsPaths: [listener.go]\n",
            )
            .unwrap();
            assert_eq!(scan(), 1, "{id}");
            std::fs::remove_file(settings).unwrap();
        }
    }

    #[test]
    fn servlet_cookie_replay_applies_the_snapshot_policy() {
        let dir = tempfile::tempdir().unwrap();
        let path = "CookieIssuer.java";
        std::fs::write(
            dir.path().join(path),
            r#"import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletResponse;
class CookieIssuer {
    void issue(HttpServletResponse response, String value) {
        response.addCookie(new Cookie("APP_SESSION", value));
    }
}
"#,
        )
        .unwrap();
        let id = "java-servlet-session-cookie-missing-http-only";
        let rules = BTreeSet::from([id.to_owned()]);
        let scan = || {
            Tool::AutoreviewFrameworks
                .scan(dir.path(), &[path.to_owned()], &rules)
                .unwrap()
                .into_iter()
                .filter(|finding| finding.source.rule_id.as_deref() == Some(id))
                .count()
        };
        assert_eq!(scan(), 0);
        let settings = dir.path().join(".autoreview");
        std::fs::create_dir(&settings).unwrap();
        std::fs::write(
            settings.join("config.yaml"),
            "artifactChecks:\n  javaServletSessionCookieNames: [APP_SESSION]\n",
        )
        .unwrap();
        assert_eq!(scan(), 1);
    }

    #[test]
    fn terraform_replay_applies_each_snapshot_policy_and_reports_invalid_globs() {
        let root = tempfile::tempdir().unwrap();
        let source = root.path();
        std::fs::write(source.join("main.tf"), r#"resource "aws_db_instance" "db" {}"#).unwrap();
        let id = "terraform-aws-rds-multi-az-required";
        let rule = Rule { tool: Tool::AutoreviewTerraform, id: id.into() };
        rule.check_replay_support(&[]).unwrap();
        let paths = ["main.tf".into()];
        let rules = BTreeSet::from([id.to_owned()]);
        let hits = || {
            rule.tool.scan(source, &paths, &rules).map(|findings| {
                findings.into_iter().filter(|finding| rule.matches(finding)).count()
            })
        };
        assert_eq!(hits().unwrap(), 0);
        let directory = source.join(".autoreview");
        std::fs::create_dir(&directory).unwrap();
        let config = directory.join("config.yaml");
        std::fs::write(
            &config,
            "artifactChecks:\n  terraformPolicies:\n    awsRdsMultiAz: ['**/*.tf']\n",
        ).unwrap();
        assert_eq!(hits().unwrap(), 1);
        std::fs::write(
            &config,
            "artifactChecks:\n  terraformPolicies:\n    awsRdsMultiAz: ['[']\n",
        ).unwrap();
        assert!(hits().unwrap_err().downcast_ref::<IncompleteAnalysis>().is_some());
    }

    #[test]
    fn artifact_replay_activates_container_rules_from_snapshot_config() {
        let repo = tempfile::tempdir().unwrap();
        let root = repo.path();
        let settings = root.join(".autoreview");
        std::fs::create_dir(&settings).unwrap();
        let config = settings.join("config.yaml");
        let cases = [
            (
                Tool::AutoreviewDockerfile,
                "dockerfile-package-upgrade-policy",
                "Dockerfile",
                "FROM alpine:3.21\nRUN apk upgrade\n",
                "  dockerfilePackageUpgrades: [{paths: [Dockerfile]}]\n",
            ),
            (
                Tool::AutoreviewKubernetes,
                "kubernetes-run-as-non-root-policy",
                "pod.yaml",
                "apiVersion: v1\nkind: Pod\nspec:\n  containers:\n  - name: app\n    image: example/app:1\n",
                "  kubernetesRunAsNonRoot: [pod.yaml]\n",
            ),
            (
                Tool::AutoreviewDockerCompose,
                "docker-compose-read-only-root-filesystem-policy",
                "compose.yaml",
                "services:\n  app:\n    image: example/app:1\n",
                "  composeReadOnlyRootFilesystem: [compose.yaml]\n",
            ),
        ];
        for (tool, id, path, source, setting) in cases {
            std::fs::write(root.join(path), source).unwrap();
            let rule = Rule { tool, id: id.into() };
            rule.check_replay_support(&[]).unwrap();
            validated_source(root, path, "fixture", tool).unwrap();
            let scan = || {
                tool.scan(root, &[path.into()], &BTreeSet::from([id.into()]))
                    .unwrap().into_iter().filter(|finding| rule.matches(finding)).count()
            };
            std::fs::write(&config, "{}").unwrap();
            assert_eq!(scan(), 0, "{id}");
            std::fs::write(&config, format!("artifactChecks:\n{setting}")).unwrap();
            assert_eq!(scan(), 1, "{id}");
        }
    }

    #[test]
    fn incomplete_analysis_formats_optional_locations() {
        let issue = autoreview_schema::AnalysisCoverageIssue {
            analyzer: "test".into(),
            reason: "skipped".into(),
            scope: "repository".into(),
            path: None,
            line: None,
            rule: None,
            detail: "unavailable".into(),
        };
        let mut located = issue.clone();
        located.path = Some("src/main.ts".into());
        located.line = Some(12);
        let error = IncompleteAnalysis(vec![issue, located]);
        assert_eq!(
            error.to_string(),
            "analysis was incomplete: repository: unavailable; src/main.ts:12: unavailable"
        );
    }

    #[test]
    fn dataflow_replay_rejects_incomplete_analysis() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("main.go"), "package main\nfunc main( {\n").unwrap();
        let error = Tool::AutoreviewDataflow
            .scan(
                root.path(),
                &["main.go".into()],
                &BTreeSet::from(["go-os-rename-discarded-error".into()]),
            )
            .unwrap_err();
        assert!(error.to_string().contains("analysis was incomplete"));
    }

    #[test]
    fn dataflow_replay_rejects_unreadable_go_package_sources() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(
            root.path().join("main.go"),
            "package main\nfunc main() {}\n",
        )
        .unwrap();
        std::fs::write(root.path().join("broken.go"), [0xff, 0xfe]).unwrap();
        let error = Tool::AutoreviewDataflow
            .scan(
                root.path(),
                &["main.go".into()],
                &BTreeSet::from(["go-os-rename-discarded-error".into()]),
            )
            .unwrap_err();
        assert!(error.to_string().contains("broken.go"), "{error}");
        assert!(
            error.to_string().contains("analysis was incomplete"),
            "{error}"
        );
    }

    #[test]
    fn dataflow_replay_rejects_unresolved_local_web_helpers() {
        let root = tempfile::tempdir().unwrap();
        for (path, rule) in [
            ("main.js", "javascript-node-fs-discarded-promise"),
            ("main.ts", "typescript-node-fs-discarded-promise"),
            ("main.tsx", "typescript-node-fs-discarded-promise"),
        ] {
            std::fs::write(
                root.path().join(path),
                "import { run } from './missing';\nexport function main() { run(); }\n",
            )
            .unwrap();
            let error = Tool::AutoreviewDataflow
                .scan(root.path(), &[path.into()], &BTreeSet::from([rule.into()]))
                .unwrap_err();
            assert!(error.to_string().contains("./missing"), "{path}: {error}");
            assert!(
                error.to_string().contains("analysis was incomplete"),
                "{path}: {error}"
            );
        }
    }

    #[test]
    fn custom_call_sequence_replay_rejects_unresolved_dependencies() {
        let root = tempfile::tempdir().unwrap();
        let pack = tempfile::tempdir().unwrap();
        std::fs::write(
            root.path().join("main.js"),
            "import { run } from './missing';\nexport function main() { run(); }\n",
        )
        .unwrap();
        std::fs::write(pack.path().join("rule.yml"), "id: custom-result\nlanguage: JavaScript\ncategory: correctness\nseverity: warning\nkind: call-sequence\nmessage: use result\ncontract:\n  mode: must-use\n  import: node:fs/promises\n  methods: [rename]\n").unwrap();
        let packs = [autoreview_core::ResolvedRulePack {
            id: "custom".into(),
            local_path: pack.path().to_owned(),
            trust: autoreview_schema::RulePackTrust::Full,
        }];
        let error = Tool::AutoreviewDataflow
            .scan_with_packs(
                root.path(),
                &["main.js".into()],
                &BTreeSet::from(["custom-result".into()]),
                &packs,
            )
            .unwrap_err();
        assert!(error.to_string().contains("incomplete"), "{error}");
    }

    #[test]
    fn dataflow_replay_rejects_ambiguous_barrel_helpers() {
        let root = tempfile::tempdir().unwrap();
        let helper = "import { rename } from 'node:fs/promises';\nexport function move(a, b) { return rename(a, b); }\n";
        for path in ["a.js", "b.js"] {
            std::fs::write(root.path().join(path), helper).unwrap();
        }
        std::fs::write(
            root.path().join("index.js"),
            "export * from './a'; export * from './b';\n",
        )
        .unwrap();
        std::fs::write(
            root.path().join("main.js"),
            "import { move } from './index'; function run(a, b) { move(a, b); }\n",
        )
        .unwrap();
        let error = Tool::AutoreviewDataflow
            .scan(
                root.path(),
                &["main.js".into()],
                &BTreeSet::from(["javascript-node-fs-discarded-promise".into()]),
            )
            .unwrap_err();
        assert!(error.to_string().contains("ambiguous"), "{error}");
    }

    #[test]
    fn dataflow_replay_rejects_unresolved_rust_module_alias() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("src")).unwrap();
        std::fs::write(root.path().join("src/lib.rs"), "use crate::missing as helpers;\nfn run() { helpers::discard(std::fs::remove_file(\"file\")); }\n").unwrap();
        let error = Tool::AutoreviewDataflow
            .scan(
                root.path(),
                &["src/lib.rs".into()],
                &BTreeSet::from(["rust-discarded-remove-file-result".into()]),
            )
            .unwrap_err();
        assert!(
            error.to_string().contains("Rust import or associated call"),
            "{error}"
        );
        assert!(error.to_string().contains("incomplete"), "{error}");
    }

    #[test]
    fn dataflow_replay_rejects_unresolved_rust_reexport() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("src")).unwrap();
        std::fs::write(root.path().join("src/lib.rs"), "mod api; mod worker;\n").unwrap();
        std::fs::write(
            root.path().join("src/api.rs"),
            "pub(crate) use crate::missing::*;\n",
        )
        .unwrap();
        std::fs::write(root.path().join("src/worker.rs"), "use crate::api as helpers;\nfn run() { helpers::discard(std::fs::remove_file(\"file\")); }\n").unwrap();
        let error = Tool::AutoreviewDataflow
            .scan(
                root.path(),
                &["src/worker.rs".into()],
                &BTreeSet::from(["rust-discarded-remove-file-result".into()]),
            )
            .unwrap_err();
        assert!(error.to_string().contains("incomplete"), "{error}");
    }

    #[test]
    fn dataflow_replay_rejects_unresolved_rust_relative_function() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("src")).unwrap();
        std::fs::write(root.path().join("src/lib.rs"), "mod worker;\n").unwrap();
        std::fs::write(
            root.path().join("src/worker.rs"),
            "use super::missing::discard;\nfn run() { discard(std::fs::remove_file(\"file\")); }\n",
        )
        .unwrap();
        let error = Tool::AutoreviewDataflow
            .scan(
                root.path(),
                &["src/worker.rs".into()],
                &BTreeSet::from(["rust-discarded-remove-file-result".into()]),
            )
            .unwrap_err();
        assert!(
            error.to_string().contains("Rust import or associated call"),
            "{error}"
        );
    }

    #[test]
    fn rule_specific_limitations_do_not_block_unrelated_rules() {
        let issue = autoreview_schema::AnalysisCoverageIssue {
            analyzer: "call-sequence".into(),
            reason: "path_budget".into(),
            scope: "function".into(),
            path: Some("main.go".into()),
            line: Some(1),
            rule: Some("rule-a".into()),
            detail: "skipped".into(),
        };
        assert!(affects_rules(
            &issue,
            &BTreeSet::from(["rule-a".into()]),
            &[]
        ));
        assert!(!affects_rules(
            &issue,
            &BTreeSet::from(["rule-b".into()]),
            &[]
        ));
    }
}
