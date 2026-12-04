use autoreview_schema::{artifact_config::AwsServiceCheck, AgentFinding};
use tree_sitter::Node;

use super::resource_policy::{nested_body, omitted_or_false, AWS_RDS_MULTI_AZ};
use super::syntax::{Resource, Source};
use super::{resource_finding, Rule};

mod observability;

pub(in crate::analyzers) const RULE: Rule = Rule {
    id: "terraform-aws-service-requirements",
    subcategory: "configuration.cloud-policy",
    title: "Repository policy requires an AWS service setting",
    reference: "https://registry.terraform.io/providers/hashicorp/aws/latest/docs",
    enabled_by: "artifactChecks.terraformPolicies.awsServiceRequirements",
    ..AWS_RDS_MULTI_AZ
};

pub(super) fn supports(kind: &str) -> bool {
    matches!(
        kind,
        "aws_ecr_repository"
            | "aws_db_instance"
            | "aws_rds_cluster"
            | "aws_lb"
            | "aws_alb"
            | "aws_config_configuration_aggregator"
            | "aws_kms_key"
            | "aws_s3_bucket"
            | "aws_s3_bucket_cors_configuration"
    ) || observability::supports(kind)
}

pub(super) fn inspect<'tree>(
    path: &str,
    source: &Source<'_>,
    kind: &str,
    resource: &Resource<'tree>,
    check: AwsServiceCheck,
) -> Option<AgentFinding> {
    let (site, setting, message) = match (check, kind) {
        (AwsServiceCheck::EcrScanOnPush, "aws_ecr_repository") => (
            missing_enabled_block(
                source,
                resource,
                "image_scanning_configuration",
                "scan_on_push",
            )?,
            "image_scanning_configuration.scan_on_push",
            "Enable image scanning on push in this ECR repository configuration.",
        ),
        (AwsServiceCheck::EcrImmutableTags, "aws_ecr_repository") => (
            mutable_ecr_tags(source, resource)?,
            "image_tag_mutability",
            "Configure this ECR repository to make image tags immutable by default.",
        ),
        (AwsServiceCheck::RdsIamAuthentication, "aws_db_instance" | "aws_rds_cluster") => (
            disabled_rds_iam(source, kind, resource)?,
            "iam_database_authentication_enabled",
            "Enable IAM database authentication for this eligible RDS resource.",
        ),
        (AwsServiceCheck::LoadBalancerAccessLogs, "aws_lb" | "aws_alb") => (
            disabled_access_logs(source, resource)?,
            "access_logs.enabled",
            "Enable access logs for this AWS load balancer.",
        ),
        (AwsServiceCheck::ConfigAllRegions, "aws_config_configuration_aggregator") => (
            missing_all_regions(source, resource)?,
            "all_regions",
            "Configure this AWS Config aggregation source to cover all regions.",
        ),
        (
            AwsServiceCheck::S3RestrictedCorsOrigins,
            "aws_s3_bucket" | "aws_s3_bucket_cors_configuration",
        ) => (
            s3_wildcard_origin(source, resource)?,
            "cors_rule.allowed_origins",
            "Replace the all-origins wildcard with explicit trusted origins in this S3 CORS rule.",
        ),
        (AwsServiceCheck::KmsAutomaticRotation, "aws_kms_key") => (
            disabled_automatic_rotation(source, resource)?,
            "enable_key_rotation",
            "Enable automatic rotation for this eligible symmetric KMS key.",
        ),
        _ => observability::inspect(source, kind, resource, check)?,
    };
    Some(resource_finding(
        &RULE, path, resource, site, setting, message,
    ))
}

fn s3_wildcard_origin<'tree>(source: &Source<'_>, resource: &Resource<'tree>) -> Option<Node<'tree>> {
    source
        .complete_blocks(resource.body, "cors_rule")?
        .into_iter()
        .filter_map(|block| source.field(block, "allowed_origins"))
        .find(|origins| source.sequence_contains_string(origins.value, "*"))
        .map(|origins| origins.site)
}

fn missing_enabled_block<'tree>(
    source: &Source<'_>,
    resource: &Resource<'tree>,
    block: &str,
    setting: &str,
) -> Option<Node<'tree>> {
    match nested_body(source, resource.body, &[block])? {
        Some(body) => omitted_or_false(source, body, setting, block_site(body)),
        None => Some(resource.name),
    }
}

fn block_site(body: Node<'_>) -> Node<'_> {
    body.parent()
        .filter(|parent| parent.kind() == "block")
        .unwrap_or(body)
}

fn mutable_ecr_tags<'tree>(source: &Source<'_>, resource: &Resource<'tree>) -> Option<Node<'tree>> {
    let setting = "image_tag_mutability";
    match source.field(resource.body, setting) {
        Some(field)
            if source.string(field.value).is_some_and(|mode| {
                matches!(mode.as_str(), "MUTABLE" | "MUTABLE_WITH_EXCLUSION")
            }) =>
        {
            Some(field.site)
        }
        None if !source.has_field(resource.body, setting) => Some(resource.name),
        _ => None,
    }
}

fn disabled_rds_iam<'tree>(
    source: &Source<'_>,
    kind: &str,
    resource: &Resource<'tree>,
) -> Option<Node<'tree>> {
    let engine = source.string(source.field(resource.body, "engine")?.value)?;
    let eligible = if kind == "aws_rds_cluster" {
        matches!(engine.as_str(), "aurora-mysql" | "aurora-postgresql")
    } else {
        matches!(engine.as_str(), "mysql" | "postgres" | "mariadb")
    };
    if !eligible {
        return None;
    }
    omitted_or_false(
        source,
        resource.body,
        "iam_database_authentication_enabled",
        resource.name,
    )
}

fn disabled_access_logs<'tree>(
    source: &Source<'_>,
    resource: &Resource<'tree>,
) -> Option<Node<'tree>> {
    let setting = "load_balancer_type";
    match source.field(resource.body, setting) {
        Some(field)
            if matches!(
                source.string(field.value).as_deref(),
                Some("application" | "network")
            ) => {}
        None if !source.has_field(resource.body, setting) => {}
        _ => return None,
    }
    missing_enabled_block(source, resource, "access_logs", "enabled")
}

fn missing_all_regions<'tree>(
    source: &Source<'_>,
    resource: &Resource<'tree>,
) -> Option<Node<'tree>> {
    let account = nested_body(source, resource.body, &["account_aggregation_source"])?;
    let organization = nested_body(source, resource.body, &["organization_aggregation_source"])?;
    let body = match (account, organization) {
        (Some(body), None) | (None, Some(body)) => body,
        _ => return None,
    };
    omitted_or_false(source, body, "all_regions", block_site(body))
}

fn disabled_automatic_rotation<'tree>(
    source: &Source<'_>,
    resource: &Resource<'tree>,
) -> Option<Node<'tree>> {
    for (field, expected) in [
        ("customer_master_key_spec", "SYMMETRIC_DEFAULT"),
        ("key_usage", "ENCRYPT_DECRYPT"),
    ] {
        match source.field(resource.body, field) {
            Some(setting) if source.string(setting.value).as_deref() == Some(expected) => {}
            None if !source.has_field(resource.body, field) => {}
            _ => return None,
        }
    }
    let custom_store = "custom_key_store_id";
    match source.field(resource.body, custom_store) {
        Some(field) if source.is_null(field.value) => {}
        None if !source.has_field(resource.body, custom_store) => {}
        _ => return None,
    }
    omitted_or_false(source, resource.body, "enable_key_rotation", resource.name)
}
