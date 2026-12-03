use autoreview_schema::{artifact_config::TerraformPolicies, AgentFinding, AnalysisCoverageIssue};
use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use tree_sitter::Node;

use super::{
    cloud_sql_flag_policy::PostgresFlagPolicies,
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

pub(in crate::analyzers) const AZURE_DEFENDER_STANDARD_PRICING: Rule = Rule {
    id: "terraform-azure-defender-standard-pricing-required",
    subcategory: "configuration.cloud-policy",
    title: "Repository policy requires Standard pricing for this Azure Defender plan",
    reference: "https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/security_center_subscription_pricing",
    enabled_by: "artifactChecks.terraformPolicies.azureDefenderStandardPricing",
    ..AWS_RDS_MULTI_AZ
};

struct DefenderPricingScope {
    paths: GlobSet,
    resource_types: Vec<String>,
}

#[derive(Default)]
pub(super) struct Policies {
    rds_multi_az: GlobSet,
    load_balancer_deletion_protection: GlobSet,
    gcp_bucket_versioning: GlobSet,
    azure_defender_pricing: Vec<DefenderPricingScope>,
    gcp_postgres_flags: PostgresFlagPolicies,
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
            azure_defender_pricing: config
                .azure_defender_standard_pricing
                .iter()
                .map(|scope| DefenderPricingScope {
                    paths: matcher(&scope.paths, &AZURE_DEFENDER_STANDARD_PRICING, coverage),
                    resource_types: scope.resource_types.clone(),
                })
                .collect(),
            gcp_postgres_flags: PostgresFlagPolicies::compile(
                &config.gcp_postgres_database_flags,
                coverage,
            ),
        }
    }

    pub(super) fn for_path(&self, path: &str) -> ActivePolicies<'_> {
        ActivePolicies {
            rds_multi_az: self.rds_multi_az.is_match(path),
            load_balancer_deletion_protection: self
                .load_balancer_deletion_protection
                .is_match(path),
            gcp_bucket_versioning: self.gcp_bucket_versioning.is_match(path),
            azure_defender_pricing: &self.azure_defender_pricing,
            gcp_postgres_flags: &self.gcp_postgres_flags,
        }
    }
}

pub(super) fn matcher(
    patterns: &[String],
    rule: &Rule,
    coverage: &mut Vec<AnalysisCoverageIssue>,
) -> GlobSet {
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

pub(super) struct ActivePolicies<'policy> {
    rds_multi_az: bool,
    load_balancer_deletion_protection: bool,
    gcp_bucket_versioning: bool,
    azure_defender_pricing: &'policy [DefenderPricingScope],
    gcp_postgres_flags: &'policy PostgresFlagPolicies,
}

impl ActivePolicies<'_> {
    pub(super) fn inspect_postgres_flags(
        &self,
        path: &str,
        source: &Source<'_>,
        resource: &Resource<'_>,
        findings: &mut Vec<AgentFinding>,
    ) {
        self.gcp_postgres_flags
            .inspect(path, source, resource, findings);
    }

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
            "aws_lb" | "aws_alb" if self.load_balancer_deletion_protection => (
                &AWS_LOAD_BALANCER_DELETION_PROTECTION,
                load_balancer_deletion_setting(source, resource)?,
                "enable_deletion_protection is disabled or omitted",
                "Enable deletion protection on AWS load balancers covered by this repository policy.",
            ),
            "google_storage_bucket" if self.gcp_bucket_versioning => (
                &GCP_BUCKET_VERSIONING,
                bucket_versioning_setting(source, resource)?,
                "versioning is disabled or omitted",
                "Enable object versioning for Cloud Storage buckets covered by the repository's recovery policy.",
            ),
            "azurerm_security_center_subscription_pricing" => (
                &AZURE_DEFENDER_STANDARD_PRICING,
                defender_pricing_setting(self.azure_defender_pricing, path, source, resource)?,
                "tier is omitted or is not Standard",
                "Select the Standard tier for this Azure Defender plan as required by repository policy.",
            ),
            _ => return None,
        };
        Some(resource_finding(
            rule, path, resource, site, snippet, message,
        ))
    }
}

fn defender_pricing_setting<'tree>(
    scopes: &[DefenderPricingScope],
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'tree>,
) -> Option<Node<'tree>> {
    let body = resource.body;
    let resource_type = match source.field(body, "resource_type") {
        Some(field) => source.string(field.value),
        None if !source.has_field(body, "resource_type") => Some("VirtualMachines".into()),
        _ => None,
    };
    let applies = scopes.iter().any(|scope| {
        scope.paths.is_match(path)
            && (scope.resource_types.is_empty()
                || resource_type
                    .as_ref()
                    .is_some_and(|name| scope.resource_types.contains(name)))
    });
    if !applies {
        return None;
    }
    match source.field(body, "tier") {
        Some(field)
            if source
                .string(field.value)
                .is_some_and(|tier| tier != "Standard") =>
        {
            Some(field.site)
        }
        None if !source.has_field(body, "tier") => Some(resource.name),
        _ => None,
    }
}

fn load_balancer_deletion_setting<'tree>(
    source: &Source<'_>,
    resource: &Resource<'tree>,
) -> Option<Node<'tree>> {
    let body = resource.body;
    match source.field(body, "load_balancer_type") {
        Some(field)
            if matches!(
                source.string(field.value).as_deref(),
                Some("application" | "network")
            ) => {}
        None if !source.has_field(body, "load_balancer_type") => {}
        _ => return None,
    }
    omitted_or_false(source, body, "enable_deletion_protection", resource.name)
}

fn bucket_versioning_setting<'tree>(
    source: &Source<'_>,
    resource: &Resource<'tree>,
) -> Option<Node<'tree>> {
    let blocks = source.complete_blocks(resource.body, "versioning")?;
    match blocks.as_slice() {
        [] => Some(resource.name),
        [block] => {
            let field = source.field(*block, "enabled")?;
            (source.boolean(field.value) == Some(false)).then_some(field.site)
        }
        _ => None,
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
