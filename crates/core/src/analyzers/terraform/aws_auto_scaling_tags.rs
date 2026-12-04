use std::collections::BTreeSet;

use autoreview_schema::{
    artifact_config::TerraformRequiredTagScope, AgentFinding, AnalysisCoverageIssue,
};
use globset::GlobSet;
use tree_sitter::Node;

use super::super::artifact_policy::match_policy_paths;
use super::syntax::{Resource, Source};
use super::{resource_finding, Rule, TOOL};

pub(in crate::analyzers) const RULE: Rule = Rule {
    id: "terraform-aws-autoscaling-required-tags",
    category: "correctness",
    subcategory: "configuration.cloud-policy",
    tool: TOOL,
    title: "AWS Auto Scaling group omits required tag keys",
    reference: "https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/autoscaling_group#tag",
    enabled_by: "artifactChecks.terraformPolicies.awsAutoScalingRequiredTags",
};

#[derive(Default)]
pub(super) struct TagPolicies(Vec<(GlobSet, BTreeSet<String>)>);

impl TagPolicies {
    pub(super) fn compile(
        scopes: &[TerraformRequiredTagScope],
        coverage: &mut Vec<AnalysisCoverageIssue>,
    ) -> Self {
        Self(
            scopes
                .iter()
                .map(|scope| {
                    (
                        match_policy_paths(&scope.paths, &RULE, coverage),
                        scope
                            .required_keys
                            .iter()
                            .filter(|key| !key.is_empty())
                            .cloned()
                            .collect(),
                    )
                })
                .collect(),
        )
    }

    pub(super) fn inspect(
        &self,
        path: &str,
        source: &Source<'_>,
        resource: &Resource<'_>,
    ) -> Option<AgentFinding> {
        let required: BTreeSet<_> = self
            .0
            .iter()
            .filter(|(paths, _)| paths.is_match(path))
            .flat_map(|(_, keys)| keys.iter().map(String::as_str))
            .collect();
        if required.is_empty() {
            return None;
        }
        let keys = declared_keys(source, resource.body)?;
        let missing: Vec<_> = required
            .into_iter()
            .filter(|key| !keys.contains(*key))
            .collect();
        if missing.is_empty() {
            return None;
        }
        Some(resource_finding(
            &RULE,
            path,
            resource,
            resource.site,
            "AWS Auto Scaling group",
            &format!(
                "Declare the tag keys required for this Auto Scaling group: {}.",
                missing.join(", ")
            ),
        ))
    }
}

fn declared_keys(source: &Source<'_>, body: Node<'_>) -> Option<BTreeSet<String>> {
    let tags = source.complete_blocks(body, "tag")?;
    let legacy = source.field(body, "tags");
    if let Some(legacy) = legacy {
        if !source.is_null(legacy.value) {
            if !tags.is_empty() {
                return None;
            }
            return source
                .sequence(legacy.value)?
                .into_iter()
                .map(|tag| source.string(source.direct_map_field(tag, "key")??.value))
                .collect();
        }
    } else if source.has_field(body, "tags") {
        return None;
    }
    tags.into_iter()
        .map(|tag| source.string(source.field(tag, "key")?.value))
        .collect()
}
