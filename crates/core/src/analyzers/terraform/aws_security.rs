use autoreview_schema::AgentFinding;

use super::syntax::{Resource, Source};
use super::{aws_configuration, aws_data_protection, aws_encryption, aws_iam, cloud_transport};
use super::{location, resource_finding, TOOL};
use crate::analyzers::artifact_policy::Rule;

pub(in crate::analyzers) const EC2_OPTIONAL_IMDS_TOKEN: Rule = Rule {
    id: "terraform-aws-ec2-optional-imds-token",
    category: "security",
    subcategory: "access-control.authentication",
    tool: TOOL,
    title: "EC2 configuration makes instance metadata tokens optional",
    reference: "https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-options.html",
    enabled_by: "Terraform AWS EC2 instance and launch template resources",
};

pub(in crate::analyzers) const API_GATEWAY_LEGACY_TLS: Rule = Rule {
    id: "terraform-aws-api-gateway-legacy-tls",
    category: "security",
    subcategory: "transport.tls",
    tool: TOOL,
    title: "API Gateway custom domain uses a TLS 1.0 policy",
    reference: "https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-security-policies.html",
    enabled_by: "Terraform AWS API Gateway REST custom domain resources",
};

pub(in crate::analyzers) const CLOUDFRONT_LEGACY_TLS: Rule = Rule {
    id: "terraform-aws-cloudfront-legacy-viewer-tls",
    category: "security",
    subcategory: "transport.tls",
    tool: TOOL,
    title: "CloudFront distribution permits legacy viewer TLS",
    reference:
        "https://docs.aws.amazon.com/cloudfront/latest/APIReference/API_ViewerCertificate.html",
    enabled_by: "Terraform AWS CloudFront distribution resources",
};

pub(in crate::analyzers) const S3_BUCKET_PUBLIC_ACL: Rule = Rule {
    id: "terraform-aws-s3-bucket-declares-public-acl",
    category: "security",
    subcategory: "access-control.authorization",
    tool: TOOL,
    title: "S3 bucket configuration declares a public canned ACL",
    reference: "https://docs.aws.amazon.com/AmazonS3/latest/userguide/acl-overview.html#canned-acl",
    enabled_by: "Terraform AWS S3 bucket and bucket ACL resources",
};

pub(super) fn inspect(
    path: &str,
    source: &Source<'_>,
    kind: &str,
    resource: &Resource<'_>,
    findings: &mut Vec<AgentFinding>,
) {
    match kind {
        "aws_instance" | "aws_launch_template" => {
            findings.extend(optional_imds(path, source, resource))
        }
        "aws_eks_cluster" => {
            findings.extend(aws_configuration::eks_endpoint(path, source, resource))
        }
        "aws_opensearch_domain" | "aws_elasticsearch_domain" => {
            findings.extend(aws_configuration::search_encryption(path, source, resource));
            cloud_transport::opensearch(path, source, resource, findings);
        }
        "aws_db_instance" | "aws_rds_cluster_instance" | "aws_rds_cluster" => {
            findings.extend(aws_configuration::rds_public_access(path, source, resource));
        }
        "aws_iam_policy"
        | "aws_iam_role_policy"
        | "aws_iam_group_policy"
        | "aws_iam_user_policy"
        | "aws_iam_role"
        | "aws_ssoadmin_permission_set_inline_policy" => {
            aws_iam::resource_policy(path, source, kind, resource, findings);
            if kind == "aws_iam_role" {
                aws_iam::wildcard_resource_principal(path, source, kind, resource, findings);
            }
        }
        "aws_sqs_queue_policy" => {
            aws_iam::sqs_policy(path, source, resource, findings);
        }
        "aws_ecr_repository_policy"
        | "aws_glacier_vault"
        | "aws_kms_key"
        | "aws_kms_key_policy" => {
            aws_iam::wildcard_resource_principal(path, source, kind, resource, findings);
        }
        "aws_cloudwatch_log_group" => {
            findings.extend(aws_data_protection::cloudwatch_retention(
                path, source, resource,
            ));
        }
        "aws_dynamodb_table" => {
            findings.extend(aws_data_protection::dynamodb_restorability(
                path, source, resource,
            ));
        }
        "aws_api_gateway_domain_name" => findings.extend(api_gateway_tls(path, source, resource)),
        "aws_cloudfront_distribution" => findings.extend(cloudfront_tls(path, source, resource)),
        "aws_s3_bucket" | "aws_s3_bucket_acl" => {
            findings.extend(s3_bucket_acl(path, source, kind, resource));
        }
        "aws_codebuild_project" => aws_encryption::codebuild(path, source, resource, findings),
        "aws_ebs_encryption_by_default" => {
            findings.extend(aws_encryption::ebs(path, source, resource))
        }
        "aws_ebs_volume" => findings.extend(aws_encryption::ebs_volume(path, source, resource)),
        "aws_security_group"
        | "aws_security_group_rule"
        | "aws_vpc_security_group_ingress_rule" => {
            super::aws_network::inspect(path, source, kind, resource, findings);
        }
        "aws_launch_configuration" => {
            aws_encryption::ebs_launch_devices(path, source, resource, findings)
        }
        "aws_athena_workgroup" => findings.extend(aws_encryption::athena(path, source, resource)),
        "aws_kinesis_stream" => findings.extend(aws_encryption::kinesis(path, source, resource)),
        "aws_workspaces_workspace" => aws_encryption::workspaces(path, source, resource, findings),
        _ => {}
    }
}

fn s3_bucket_acl(
    path: &str,
    source: &Source<'_>,
    kind: &str,
    resource: &Resource<'_>,
) -> Option<AgentFinding> {
    let field = source.field(resource.body, "acl")?;
    let acl = source.string(field.value)?;
    let grant = match acl.as_str() {
        "public-read" => "anyone can list objects in the bucket",
        "public-read-write" => "anyone can list or create objects in the bucket",
        "authenticated-read" => "any AWS account can list objects in the bucket",
        _ => return None,
    };
    let conflicting_block = if kind == "aws_s3_bucket" {
        "grant"
    } else {
        "access_control_policy"
    };
    if !source.blocks(resource.body, conflicting_block).is_empty() {
        return None;
    }
    Some(resource_finding(
        &S3_BUCKET_PUBLIC_ACL,
        path,
        resource,
        field.site,
        &format!("acl = \"{acl}\""),
        &format!(
            "When this ACL is effective, {grant}. Review S3 Block Public Access and Object Ownership, and scope access to the intended principals."
        ),
    ))
}

fn api_gateway_tls(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
) -> Option<AgentFinding> {
    let policy = source
        .field(resource.body, "security_policy")
        .filter(|field| source.string(field.value).as_deref() == Some("TLS_1_0"))?;
    Some(resource_finding(
        &API_GATEWAY_LEGACY_TLS,
        path,
        resource,
        policy.site,
        "security_policy = TLS_1_0",
        "This REST custom domain accepts TLS 1.0. Select a supported policy with a minimum of TLS 1.2.",
    ))
}

fn optional_imds(path: &str, source: &Source<'_>, resource: &Resource<'_>) -> Option<AgentFinding> {
    let options = source.block(resource.body, "metadata_options")?;
    let endpoint = source.field(options, "http_endpoint");
    if endpoint
        .and_then(|field| source.string(field.value))
        .as_deref()
        == Some("disabled")
    {
        return None;
    }
    let tokens = source
        .field(options, "http_tokens")
        .filter(|field| source.string(field.value).as_deref() == Some("optional"))?;
    let mut result = resource_finding(
        &EC2_OPTIONAL_IMDS_TOKEN,
        path,
        resource,
        tokens.site,
        "http_tokens = optional",
        "This EC2 configuration permits IMDSv1 when the metadata endpoint is enabled. Require IMDSv2 tokens or disable the metadata endpoint if it is unused.",
    );
    if let Some(endpoint) = endpoint {
        result
            .related_locations
            .get_or_insert_default()
            .push(location(path, endpoint.site, "http_endpoint"));
    }
    Some(result)
}

fn cloudfront_tls(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
) -> Option<AgentFinding> {
    let certificate = source.block(resource.body, "viewer_certificate")?;
    let policy = "minimum_protocol_version";
    let (site, snippet, message) = if let Some(default) = source
        .field(certificate, "cloudfront_default_certificate")
        .filter(|field| source.boolean(field.value) == Some(true))
    {
        (
            default.site,
            "cloudfront_default_certificate = true",
            "The CloudFront default certificate uses TLSv1 regardless of the configured minimum protocol. Use a custom certificate with a viewer policy that requires TLS 1.2 or newer.",
        )
    } else if let Some(field) = source.field(certificate, policy) {
        if !matches!(
            source.string(field.value).as_deref(),
            Some("SSLv3" | "TLSv1" | "TLSv1_2016" | "TLSv1.1_2016")
        ) {
            return None;
        }
        (
            field.site,
            policy,
            "This CloudFront viewer policy permits protocols older than TLS 1.2. Select a policy that requires TLS 1.2 or newer.",
        )
    } else {
        // Duplicate policy fields leave the effective value ambiguous.
        if source.has_field(certificate, policy) {
            return None;
        }
        let custom = source
            .field(certificate, "acm_certificate_arn")
            .or_else(|| source.field(certificate, "iam_certificate_id"))?;
        (
            custom.site,
            "viewer_certificate",
            "This CloudFront viewer certificate omits minimum_protocol_version. The AWS provider defaults to TLSv1. Select a policy that requires TLS 1.2 or newer.",
        )
    };
    Some(resource_finding(
        &CLOUDFRONT_LEGACY_TLS,
        path,
        resource,
        site,
        snippet,
        message,
    ))
}
