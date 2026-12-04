use serde::Deserialize;
use tree_sitter::Node;

use super::{
    resource_policy::{manages_key_argument, nested_body},
    syntax::{Resource, Source},
};

pub(super) const LAMBDA: &str = "aws_lambda_function";
pub(super) const EMR: &str = "aws_emr_security_configuration";
pub(super) const OPENSEARCH: &str = "aws_opensearchserverless_security_policy";

pub(super) fn required_key_site<'tree>(
    source: &Source<'_>,
    kind: &str,
    resource: &Resource<'tree>,
) -> Option<(Node<'tree>, &'static str, &'static str)> {
    let body = resource.body;
    if source.has_field(body, "count") || source.has_field(body, "for_each") {
        return None;
    }
    match kind {
        LAMBDA => Some((
            lambda_environment_key(source, body)?,
            "kms_key_arn",
            "Choose a customer-managed KMS key for the configured Lambda environment variables.",
        )),
        EMR => {
            let setting = source.field(body, "configuration")?;
            (manages_key_argument(source, body, "configuration")?
                && emr_uses_sse_s3(source, setting.value))
                .then_some((
                    setting.site,
                    "S3EncryptionConfiguration.EncryptionMode",
                    "Select a KMS-backed mode and customer-managed key for EMRFS data stored in Amazon S3.",
                ))
        }
        OPENSEARCH => {
            let policy = source.field(body, "policy")?;
            let kind = source.string(source.field(body, "type")?.value)?;
            (kind == "encryption"
                && manages_key_argument(source, body, "policy")?
                && opensearch_uses_aws_key(source, policy.value))
                .then_some((
                    policy.site,
                    "AWSOwnedKey",
                    "Use an approved customer-managed key in this OpenSearch Serverless collection encryption policy.",
                ))
        }
        _ => None,
    }
}

fn lambda_environment_key<'tree>(source: &Source<'_>, body: Node<'tree>) -> Option<Node<'tree>> {
    let environment = nested_body(source, body, &["environment"])??;
    let variables = source.field(environment, "variables")?;
    if !source.is_object(variables.value)
        || !source.map_fields(variables.value).iter().any(|field| {
            source
                .key_name(field.key)
                .is_some_and(|name| !name.is_empty())
        })
        || !manages_key_argument(source, body, "kms_key_arn")?
    {
        return None;
    }
    match source.field(body, "kms_key_arn") {
        Some(key)
            if source.is_null(key.value) || source.string(key.value).as_deref() == Some("") =>
        {
            Some(key.site)
        }
        None if !source.has_field(body, "kms_key_arn") => Some(variables.site),
        _ => None,
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct EmrDocument {
    encryption_configuration: EmrEncryption,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct EmrEncryption {
    enable_at_rest_encryption: bool,
    at_rest_encryption_configuration: EmrAtRest,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct EmrAtRest {
    s3_encryption_configuration: EmrS3,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct EmrS3 {
    encryption_mode: String,
}

fn emr_uses_sse_s3(source: &Source<'_>, expression: Node<'_>) -> bool {
    if let Some(document) = source.call_argument(expression, "jsonencode") {
        return emr_hcl_key_mode(source, document).as_deref() == Some("SSE-S3");
    }
    source
        .static_document_text(expression)
        .is_some_and(|document| {
            serde_json::from_str::<EmrDocument>(&document).is_ok_and(|document| {
                let has = document.encryption_configuration;
                has.enable_at_rest_encryption
                    && has
                        .at_rest_encryption_configuration
                        .s3_encryption_configuration
                        .encryption_mode
                        == "SSE-S3"
            })
        })
}

fn emr_hcl_key_mode(source: &Source<'_>, document: Node<'_>) -> Option<String> {
    let encryption = source
        .direct_map_field(document, "EncryptionConfiguration")??
        .value;
    let enabled = source
        .direct_map_field(encryption, "EnableAtRestEncryption")??
        .value;
    if source.boolean(enabled) != Some(true) {
        return None;
    }
    let rest = source
        .direct_map_field(encryption, "AtRestEncryptionConfiguration")??
        .value;
    let s3 = source
        .direct_map_field(rest, "S3EncryptionConfiguration")??
        .value;
    source.string(source.direct_map_field(s3, "EncryptionMode")??.value)
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct OpenSearchPolicy {
    #[serde(rename = "AWSOwnedKey")]
    aws_owned_key: bool,
    #[serde(rename = "KmsARN")]
    kms_arn: Option<serde::de::IgnoredAny>,
    rules: Vec<CollectionRule>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct CollectionRule {
    resource_type: String,
    resource: Vec<String>,
}

fn collection_resource(resource: &str) -> bool {
    resource.strip_prefix("collection/").is_some_and(|scope| {
        !scope.is_empty()
            && scope.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'*')
            })
    })
}

fn opensearch_uses_aws_key(source: &Source<'_>, expression: Node<'_>) -> bool {
    if let Some(document) = source.call_argument(expression, "jsonencode") {
        return opensearch_hcl_encryption(source, document) == Some(true);
    }
    source
        .static_document_text(expression)
        .is_some_and(|document| {
            serde_json::from_str::<OpenSearchPolicy>(&document).is_ok_and(|policy| {
                policy.aws_owned_key
                    && policy.kms_arn.is_none()
                    && !policy.rules.is_empty()
                    && policy.rules.into_iter().all(|rule| {
                        rule.resource_type == "collection"
                            && !rule.resource.is_empty()
                            && rule
                                .resource
                                .iter()
                                .all(|resource| collection_resource(resource))
                    })
            })
        })
}

fn opensearch_hcl_encryption(source: &Source<'_>, document: Node<'_>) -> Option<bool> {
    let owns = source.direct_map_field(document, "AWSOwnedKey")??.value;
    if source.boolean(owns) != Some(true) || source.direct_map_field(document, "KmsARN")?.is_some()
    {
        return Some(false);
    }
    let rules = source.sequence(source.direct_map_field(document, "Rules")??.value)?;
    if rules.is_empty() {
        return Some(false);
    }
    for rule in rules {
        let kind = source.direct_map_field(rule, "ResourceType")??.value;
        let targets = source.sequence(source.direct_map_field(rule, "Resource")??.value)?;
        if source.string(kind).as_deref() != Some("collection")
            || targets.is_empty()
            || !targets.into_iter().all(|target| {
                source
                    .string(target)
                    .as_deref()
                    .is_some_and(collection_resource)
            })
        {
            return Some(false);
        }
    }
    Some(true)
}
