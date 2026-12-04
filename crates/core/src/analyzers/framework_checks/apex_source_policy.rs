use autoreview_schema::{
    artifact_config::ArtifactChecksConfig, AgentFinding, AnalysisCoverageIssue,
};
use globset::GlobSet;
use tree_sitter::Node;

use super::{
    apex_contracts::{
        in_test_scope, named_credential_findings, test_path, NAMED_CREDENTIAL,
        NAMED_CREDENTIAL_SETTING,
    },
    apex_loops::platform_calls::{Owner, PlatformCalls},
    children, descendants, location, Rule,
};
use crate::analyzers::artifact_policy::compile_policy_paths;

pub(super) const GLOBAL_SETTING: &str = "artifactChecks.apexNoGlobalPaths";
pub(super) const SHARING_SETTING: &str = "artifactChecks.apexExplicitSharingPaths";

pub(super) const GLOBAL: Rule = Rule {
    id: "apex-global-visibility-disallowed",
    category: "correctness",
    subcategories: &["api.visibility"],
    title: "Apex global visibility is disallowed in this package source",
    message: "Use the narrowest visibility that meets the package contract.",
    reference: "https://developer.salesforce.com/docs/atlas.en-us.apexcode.meta/apexcode/apex_classes_access_modifiers.htm",
};

pub(super) const SHARING: Rule = Rule {
    id: "apex-class-sharing-mode-required",
    category: "security",
    subcategories: &["authorization.sharing"],
    title: "Apex class lacks the required explicit sharing mode",
    message: "Declare with sharing, without sharing, or inherited sharing according to the class's access requirements.",
    reference: "https://developer.salesforce.com/docs/atlas.en-us.apexcode.meta/apexcode/apex_classes_keywords_sharing.htm",
};

pub(super) struct Policy<'config> {
    no_global: GlobSet,
    sharing: GlobSet,
    named_credentials: Vec<(GlobSet, &'config [String])>,
}

impl<'config> Policy<'config> {
    pub(super) fn compile(
        config: &'config ArtifactChecksConfig,
        coverage: &mut Vec<AnalysisCoverageIssue>,
    ) -> Self {
        Self {
            no_global: scope(
                &config.apex_no_global_paths,
                GLOBAL_SETTING,
                &GLOBAL,
                coverage,
            ),
            sharing: scope(
                &config.apex_explicit_sharing_paths,
                SHARING_SETTING,
                &SHARING,
                coverage,
            ),
            named_credentials: config
                .apex_named_credentials
                .iter()
                .map(|entry| {
                    (
                        scope(
                            &entry.paths,
                            NAMED_CREDENTIAL_SETTING,
                            &NAMED_CREDENTIAL,
                            coverage,
                        ),
                        entry.hosts.as_slice(),
                    )
                })
                .collect(),
        }
    }

    pub(super) fn inspect(
        &self,
        path: &str,
        source: &str,
        root: Node<'_>,
        platform: &PlatformCalls,
    ) -> Vec<AgentFinding> {
        let no_global = self.no_global.is_match(path);
        let sharing = self.sharing.is_match(path);
        if test_path(path) {
            return Vec::new();
        }
        let hosts: Vec<_> = self
            .named_credentials
            .iter()
            .filter(|(scope, _)| scope.is_match(path))
            .flat_map(|(_, hosts)| hosts.iter().map(String::as_str))
            .collect();
        let mut findings = if hosts.is_empty() {
            Vec::new()
        } else {
            named_credential_findings(path, source, root, platform, &hosts)
        };
        if !no_global && !sharing {
            return findings;
        }
        for node in descendants(root).filter(|node| {
            matches!(
                node.kind(),
                "class_declaration"
                    | "interface_declaration"
                    | "enum_declaration"
                    | "constructor_declaration"
                    | "method_declaration"
                    | "field_declaration"
                    | "property_declaration"
                    | "constant_declaration"
            ) && !in_test_scope(*node, source)
        }) {
            let flags: Vec<_> = children(node)
                .find(|child| child.kind() == "modifiers")
                .into_iter()
                .flat_map(children)
                .filter(|child| child.kind() == "modifier")
                .flat_map(children)
                .collect();
            if no_global {
                if let Some(global) = flags.iter().find(|flag| flag.kind() == "global") {
                    findings.push(GLOBAL.finding(location(path, *global, source), Vec::new()));
                }
            }
            if sharing
                && node.kind() == "class_declaration"
                && !flags.iter().any(|flag| {
                    matches!(
                        flag.kind(),
                        "with_sharing" | "without_sharing" | "inherited_sharing"
                    )
                })
                && !node
                    .child_by_field_name("superclass")
                    .and_then(|superclass| children(superclass).find(|part| !part.is_extra()))
                    .is_some_and(|parent| {
                        platform.type_owner(parent, source) == Some(Owner::Exception)
                    })
            {
                if let Some(name) = node.child_by_field_name("name") {
                    findings.push(SHARING.finding(location(path, name, source), Vec::new()));
                }
            }
        }
        findings
    }
}

fn scope(
    paths: &[String],
    setting: &str,
    rule: &Rule,
    coverage: &mut Vec<AnalysisCoverageIssue>,
) -> GlobSet {
    compile_policy_paths(paths).unwrap_or_else(|error| {
        coverage.push(AnalysisCoverageIssue {
            analyzer: "autoreview-frameworks".into(),
            reason: "invalid_policy_glob".into(),
            scope: "rule".into(),
            path: Some(".autoreview/config.yaml".into()),
            line: None,
            rule: Some(rule.id.into()),
            detail: format!("Could not apply {setting}: {error}"),
        });
        GlobSet::empty()
    })
}
