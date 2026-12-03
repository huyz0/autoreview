use autoreview_schema::{artifact_config::TerraformPolicies, AgentFinding, AnalysisCoverageIssue};
use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use tree_sitter::Node;

use super::{
    resource_finding,
    syntax::{Resource, Source},
    Rule, TOOL,
};

pub(in crate::analyzers) const AWS_RDS_MULTI_AZ: Rule = Rule {
    id: "terraform-aws-rds-multi-az-required",
    category: "security",
    subcategory: "data-protection.availability",
    tool: TOOL,
    title: "Repository policy requires Multi-AZ for this RDS instance",
    reference: "https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/db_instance#multi_az",
    enabled_by: "artifactChecks.terraformPolicies.awsRdsMultiAz",
};

pub(in crate::analyzers) const AWS_LOAD_BALANCER_DELETION_PROTECTION: Rule = Rule {
    id: "terraform-aws-load-balancer-deletion-protection-required",
    title: "Repository policy requires deletion protection for this AWS load balancer",
    reference: "https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/lb#enable_deletion_protection",
    enabled_by: "artifactChecks.terraformPolicies.awsLoadBalancerDeletionProtection",
    ..AWS_RDS_MULTI_AZ
};

pub(in crate::analyzers) const GCP_BUCKET_VERSIONING: Rule = Rule {
    id: "terraform-gcp-storage-bucket-versioning-required",
    subcategory: "data-protection.recovery",
    title: "Repository policy requires versioning for this Cloud Storage bucket",
    reference: "https://registry.terraform.io/providers/hashicorp/google/latest/docs/resources/storage_bucket#versioning",
    enabled_by: "artifactChecks.terraformPolicies.gcpStorageVersioning",
    ..AWS_RDS_MULTI_AZ
};

#[derive(Default)]
pub(super) struct Policies {
    rds_multi_az: GlobSet,
    load_balancer_deletion_protection: GlobSet,
    gcp_bucket_versioning: GlobSet,
}

impl Policies {
    pub(super) fn compile(
        config: &TerraformPolicies,
        coverage: &mut Vec<AnalysisCoverageIssue>,
    ) -> Self {
        Self {
            rds_multi_az: matcher(&config.aws_rds_multi_az, &AWS_RDS_MULTI_AZ, coverage),
            load_balancer_deletion_protection: matcher(
                &config.aws_load_balancer_deletion_protection,
                &AWS_LOAD_BALANCER_DELETION_PROTECTION,
                coverage,
            ),
            gcp_bucket_versioning: matcher(
                &config.gcp_storage_versioning,
                &GCP_BUCKET_VERSIONING,
                coverage,
            ),
        }
    }

    pub(super) fn for_path(&self, path: &str) -> ActivePolicies {
        ActivePolicies {
            rds_multi_az: self.rds_multi_az.is_match(path),
            load_balancer_deletion_protection: self
                .load_balancer_deletion_protection
                .is_match(path),
            gcp_bucket_versioning: self.gcp_bucket_versioning.is_match(path),
        }
    }
}

fn matcher(patterns: &[String], rule: &Rule, coverage: &mut Vec<AnalysisCoverageIssue>) -> GlobSet {
    let build = || {
        let mut globs = GlobSetBuilder::new();
        for pattern in patterns {
            globs.add(GlobBuilder::new(pattern).literal_separator(true).build()?);
        }
        globs.build()
    };
    match build() {
        Ok(globs) => globs,
        Err(error) => {
            coverage.push(AnalysisCoverageIssue {
                analyzer: TOOL.into(),
                reason: "invalid_policy_glob".into(),
                scope: "rule".into(),
                path: Some(".autoreview/config.yaml".into()),
                line: None,
                rule: Some(rule.id.into()),
                detail: format!("Could not apply {}: {error}", rule.enabled_by),
            });
            GlobSet::empty()
        }
    }
}

pub(super) struct ActivePolicies {
    rds_multi_az: bool,
    load_balancer_deletion_protection: bool,
    gcp_bucket_versioning: bool,
}

impl ActivePolicies {
    pub(super) fn inspect(
        &self,
        path: &str,
        source: &Source<'_>,
        kind: &str,
        resource: &Resource<'_>,
    ) -> Option<AgentFinding> {
        let body = resource.body;
        let (rule, site, snippet, message) = match kind {
            "aws_db_instance" if self.rds_multi_az => (
                &AWS_RDS_MULTI_AZ,
                omitted_or_false(source, body, "multi_az", resource.name)?,
                "multi_az is disabled or omitted",
                "Enable Multi-AZ for RDS instances covered by the repository's availability policy.",
            ),
            "aws_lb" | "aws_alb" if self.load_balancer_deletion_protection => {
                match source.field(body, "load_balancer_type") {
                    Some(field)
                        if matches!(
                            source.string(field.value).as_deref(),
                            Some("application" | "network")
                        ) => {}
                    None if !source.has_field(body, "load_balancer_type") => {}
                    _ => return None,
                }
                (
                    &AWS_LOAD_BALANCER_DELETION_PROTECTION,
                    omitted_or_false(source, body, "enable_deletion_protection", resource.name)?,
                    "enable_deletion_protection is disabled or omitted",
                    "Enable deletion protection on AWS load balancers covered by this repository policy.",
                )
            }
            "google_storage_bucket" if self.gcp_bucket_versioning => {
                let blocks = source.complete_blocks(body, "versioning")?;
                let site = match blocks.as_slice() {
                    [] => resource.name,
                    [block] => {
                        let field = source.field(*block, "enabled")?;
                        if source.boolean(field.value) != Some(false) {
                            return None;
                        }
                        field.site
                    }
                    _ => return None,
                };
                (
                    &GCP_BUCKET_VERSIONING,
                    site,
                    "versioning is disabled or omitted",
                    "Enable object versioning for Cloud Storage buckets covered by the repository's recovery policy.",
                )
            }
            _ => return None,
        };
        Some(resource_finding(
            rule, path, resource, site, snippet, message,
        ))
    }
}

fn omitted_or_false<'tree>(
    source: &Source<'_>,
    body: Node<'tree>,
    setting: &str,
    omitted_site: Node<'tree>,
) -> Option<Node<'tree>> {
    match source.field(body, setting) {
        Some(field) if source.boolean(field.value) == Some(false) => Some(field.site),
        None if !source.has_field(body, setting) => Some(omitted_site),
        _ => None,
    }
}
