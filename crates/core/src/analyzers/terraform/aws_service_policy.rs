use autoreview_schema::{artifact_config::AwsServiceCheck, AgentFinding};
use serde::Deserialize;
use tree_sitter::Node;

use super::resource_policy::{nested_body, omitted_or_false, AWS_RDS_MULTI_AZ};
use super::syntax::{Resource, Source};
use super::{resource_finding, Rule};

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
            | "aws_eks_cluster"
            | "aws_lambda_function"
            | "aws_ssm_document"
    )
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
        (AwsServiceCheck::KmsAutomaticRotation, "aws_kms_key") => (
            disabled_automatic_rotation(source, resource)?,
            "enable_key_rotation",
            "Enable automatic rotation for this eligible symmetric KMS key.",
        ),
        (AwsServiceCheck::RdsLogExports, "aws_db_instance") => (
            missing_rds_log_exports(source, resource)?,
            "enabled_cloudwatch_logs_exports",
            "Configure at least one CloudWatch Logs export supported by this RDS DB instance engine.",
        ),
        (AwsServiceCheck::EksControlPlaneLogs, "aws_eks_cluster") => (
            missing_eks_logs(source, resource)?,
            "enabled_cluster_log_types",
            "Enable both the API server and audit control-plane logs for this EKS cluster.",
        ),
        (AwsServiceCheck::LambdaActiveTracing, "aws_lambda_function") => (
            passive_lambda_tracing(source, resource)?,
            "tracing_config.mode",
            "Set X-Ray tracing to Active for this Lambda function.",
        ),
        (AwsServiceCheck::SsmSessionLogProtection, "aws_ssm_document") => {
            ssm_session_log_issue(source, resource)?
        }
        _ => return None,
    };
    Some(resource_finding(
        &RULE, path, resource, site, setting, message,
    ))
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

fn missing_rds_log_exports<'tree>(
    source: &Source<'_>,
    resource: &Resource<'tree>,
) -> Option<Node<'tree>> {
    let body = resource.body;
    let engine = source.string(source.field(body, "engine")?.value)?;
    if !matches!(
        engine.as_str(),
        "mysql"
            | "mariadb"
            | "postgres"
            | "db2-se"
            | "db2-ae"
            | "oracle-ee"
            | "oracle-ee-cdb"
            | "oracle-se2"
            | "oracle-se2-cdb"
            | "sqlserver-ee"
            | "sqlserver-se"
            | "sqlserver-ex"
            | "sqlserver-web"
    ) {
        return None;
    }
    let site = missing_log_exports(
        source,
        resource,
        "enabled_cloudwatch_logs_exports",
        |logs| logs.is_empty(),
    )?;
    // The restore or replica API can derive its initial settings from another database.
    if ["snapshot_identifier", "replicate_source_db"]
        .iter()
        .any(|key| {
            source.has_field(body, key)
                && !source
                    .field(body, key)
                    .is_some_and(|field| source.is_null(field.value))
        })
        || nested_body(source, body, &["restore_to_point_in_time"])?.is_some()
    {
        return None;
    }
    Some(site)
}

fn missing_eks_logs<'tree>(source: &Source<'_>, resource: &Resource<'tree>) -> Option<Node<'tree>> {
    missing_log_exports(source, resource, "enabled_cluster_log_types", |logs| {
        !logs.iter().any(|log| log == "api") || !logs.iter().any(|log| log == "audit")
    })
}

fn missing_log_exports<'tree>(
    source: &Source<'_>,
    resource: &Resource<'tree>,
    setting: &str,
    missing: impl FnOnce(&[String]) -> bool,
) -> Option<Node<'tree>> {
    match source.field(resource.body, setting) {
        Some(field) if source.is_null(field.value) => missing(&[]).then_some(field.site),
        Some(field) => {
            let logs = source
                .literal_sequence(field.value)?
                .into_iter()
                .map(|entry| source.string(entry))
                .collect::<Option<Vec<_>>>()?;
            missing(&logs).then_some(field.site)
        }
        None if !source.has_field(resource.body, setting) => missing(&[]).then_some(resource.name),
        _ => None,
    }
}

fn passive_lambda_tracing<'tree>(
    source: &Source<'_>,
    resource: &Resource<'tree>,
) -> Option<Node<'tree>> {
    let Some(tracing) = nested_body(source, resource.body, &["tracing_config"])? else {
        return Some(resource.name);
    };
    let mode = source.field(tracing, "mode")?;
    (source.string(mode.value).as_deref() == Some("PassThrough")).then_some(mode.site)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SessionDocument {
    schema_version: String,
    session_type: String,
    inputs: SessionInputs,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SessionInputs {
    s3_bucket_name: Option<String>,
    s3_encryption_enabled: Option<bool>,
    cloud_watch_log_group_name: Option<String>,
    cloud_watch_encryption_enabled: Option<bool>,
}

fn ssm_session_log_issue<'tree>(
    source: &Source<'_>,
    resource: &Resource<'tree>,
) -> Option<(Node<'tree>, &'static str, &'static str)> {
    let body = resource.body;
    if source
        .string(source.field(body, "document_type")?.value)
        .as_deref()
        != Some("Session")
    {
        return None;
    }
    let format = match source.field(body, "document_format") {
        Some(field) => source.string(field.value)?,
        None if !source.has_field(body, "document_format") => "JSON".into(),
        _ => return None,
    };
    let content = source.field(body, "content")?;
    let text = source.static_document_text(content.value)?;
    let document: SessionDocument = match format.as_str() {
        "JSON" => serde_json::from_str(&text).ok()?,
        "YAML" => serde_yaml::from_str(&text).ok()?,
        _ => return None,
    };
    if document.schema_version != "1.0" || document.session_type != "Standard_Stream" {
        return None;
    }
    let inputs = document.inputs;
    let s3 = inputs
        .s3_bucket_name
        .is_some_and(|name| !name.trim().is_empty());
    let cloudwatch = inputs
        .cloud_watch_log_group_name
        .is_some_and(|name| !name.trim().is_empty());
    let message = if !s3 && !cloudwatch {
        "Configure an encrypted S3 or CloudWatch Logs destination for this Session Manager document."
    } else if (s3 && inputs.s3_encryption_enabled != Some(true))
        || (cloudwatch && inputs.cloud_watch_encryption_enabled != Some(true))
    {
        "Require encryption for every configured log destination in this Session Manager document."
    } else {
        return None;
    };
    Some((content.site, "content.inputs", message))
}
