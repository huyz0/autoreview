use std::path::Path;

use autoreview_langsupport::Language;
use autoreview_schema::{AgentFinding, AnalysisCoverageIssue};
use tree_sitter::Node;

use super::{
    go_cancel, java, location, php_hash_loose, python, ruby_digest_security, run_sources, Rule,
};
use crate::analyzers::artifact_policy::compile_policy_paths;

pub(super) const SETTING: &str = "artifactChecks.digestMinimum256Paths";

pub(super) const RULE: Rule = Rule {
    id: "crypto-224-bit-digest-disallowed",
    category: "security",
    subcategories: &["crypto.algorithm"],
    title: "224-bit digest is below the configured minimum",
    message:
        "Select a digest with at least 256 output bits that satisfies the protocol in this scope.",
    reference: "https://csrc.nist.gov/pubs/sp/800/131/a/r2/final",
};

pub(super) fn run(
    project: &Path,
    paths: &[String],
    scope: &[String],
    coverage: &mut Vec<AnalysisCoverageIssue>,
) -> Vec<AgentFinding> {
    if scope.is_empty() {
        return Vec::new();
    }
    let selected = match compile_policy_paths(scope) {
        Ok(matcher) => paths
            .iter()
            .filter(|path| matcher.is_match(path))
            .cloned()
            .collect::<Vec<_>>(),
        Err(error) => {
            coverage.push(AnalysisCoverageIssue {
                analyzer: "autoreview-frameworks".into(),
                reason: "invalid_policy_glob".into(),
                scope: "rule".into(),
                path: Some(".autoreview/config.yaml".into()),
                line: None,
                rule: Some(RULE.id.into()),
                detail: format!("Could not apply {SETTING}: {error}"),
            });
            return Vec::new();
        }
    };
    let mut findings = run_sources(
        project,
        &selected,
        |language| {
            matches!(
                language,
                Language::Go | Language::Php | Language::Python | Language::Ruby
            )
        },
        |path, source, root, language| {
            let sites = match language {
                Language::Go => go_cancel::digest_224_sites(root, source),
                Language::Php => php_hash_loose::digest_224_sites(root, source),
                Language::Python => python::digest_224_sites(project, path, root, source),
                Language::Ruby => ruby_digest_security::digest_224_sites(root, source),
                _ => Vec::new(),
            };
            sites
                .into_iter()
                .map(|node| finding(path, source, node))
                .collect()
        },
    );
    findings.extend(java::digest_224_findings(project, &selected));
    findings
}

pub(super) fn finding(path: &str, source: &str, node: Node<'_>) -> AgentFinding {
    let mut anchor = location(path, node, source);
    anchor.snippet = "Digest API selects a 224-bit output".into();
    RULE.finding(anchor, Vec::new())
}

pub(super) fn is_224_algorithm(name: &str) -> bool {
    [
        "SHA224",
        "SHA-224",
        "SHA3-224",
        "SHA3_224",
        "SHA512/224",
        "SHA-512/224",
        "SHA512-224",
    ]
    .into_iter()
    .any(|algorithm| name.eq_ignore_ascii_case(algorithm))
}
