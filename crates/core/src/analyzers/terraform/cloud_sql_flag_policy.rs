use std::collections::BTreeSet;

use autoreview_schema::{
    artifact_config::TerraformPostgresFlagPolicy, AgentFinding, AnalysisCoverageIssue,
};
use globset::GlobSet;
use tree_sitter::Node;

use super::{
    super::artifact_policy::match_policy_paths as matcher,
    gcp_exposure::{postgres_settings, DatabaseFlags},
    resource_finding,
    syntax::{Resource, Source},
    Rule, TOOL,
};

pub(in crate::analyzers) const GCP_POSTGRES_FLAG_POLICY: Rule = Rule {
    id: "terraform-gcp-cloud-sql-postgres-flag-policy",
    category: "security",
    subcategory: "configuration.cloud-policy",
    tool: TOOL,
    title: "Cloud SQL PostgreSQL flag violates repository policy",
    reference: "https://cloud.google.com/sql/docs/postgres/flags",
    enabled_by: "artifactChecks.terraformPolicies.gcpPostgresDatabaseFlags",
};

struct ScopedFlags {
    paths: GlobSet,
    policy: TerraformPostgresFlagPolicy,
}

#[derive(Default)]
pub(super) struct PostgresFlagPolicies(Vec<ScopedFlags>);

impl PostgresFlagPolicies {
    pub(super) fn compile(
        config: &[TerraformPostgresFlagPolicy],
        coverage: &mut Vec<AnalysisCoverageIssue>,
    ) -> Self {
        Self(
            config
                .iter()
                .map(|policy| ScopedFlags {
                    paths: matcher(&policy.paths, &GCP_POSTGRES_FLAG_POLICY, coverage),
                    policy: policy.clone(),
                })
                .collect(),
        )
    }

    pub(super) fn inspect(
        &self,
        path: &str,
        source: &Source<'_>,
        resource: &Resource<'_>,
        findings: &mut Vec<AgentFinding>,
    ) {
        let mut scopes = self
            .0
            .iter()
            .filter(|scope| scope.paths.is_match(path))
            .peekable();
        if scopes.peek().is_none() {
            return;
        }
        let Some(flags) = postgres_settings(source, resource)
            .and_then(|settings| DatabaseFlags::read(source, settings))
        else {
            return;
        };
        let mut reported = BTreeSet::new();
        for scope in scopes {
            for (name, expected) in &scope.policy.required_values {
                let site = match flags.value(name) {
                    Some(None) => resource.name,
                    Some(Some(field))
                        if flag_value(source, field.value)
                            .is_some_and(|value| value != *expected) =>
                    {
                        field.site
                    }
                    _ => continue,
                };
                if reported.insert(name) {
                    findings.push(flag_finding(path, resource, site, name));
                }
            }
            for (name, forbidden) in &scope.policy.forbidden_values {
                let Some(Some(field)) = flags.value(name) else {
                    continue;
                };
                if flag_value(source, field.value).is_some_and(|value| forbidden.contains(&value))
                    && reported.insert(name)
                {
                    findings.push(flag_finding(path, resource, field.site, name));
                }
            }
        }
    }
}

fn flag_value(source: &Source<'_>, value: Node<'_>) -> Option<String> {
    // The Google provider declares database_flags.value as a string, so a
    // literal integer is converted to its decimal spelling by Terraform.
    source.string(value).or_else(|| {
        source
            .signed_integer(value)
            .map(|number| number.to_string())
    })
}

fn flag_finding(
    path: &str,
    resource: &Resource<'_>,
    site: tree_sitter::Node<'_>,
    name: &str,
) -> AgentFinding {
    resource_finding(
        &GCP_POSTGRES_FLAG_POLICY,
        path,
        resource,
        site,
        name,
        "Apply the repository's allowed value for this PostgreSQL database flag.",
    )
}
