use autoreview_schema::artifact_config::AwsServiceCheck;
use serde::Deserialize;
use tree_sitter::Node;

use super::super::resource_policy::nested_body;
use super::super::syntax::{Field, Resource, Source};

pub(super) fn supports(kind: &str) -> bool {
    matches!(
        kind,
        "aws_eks_cluster" | "aws_lambda_function" | "aws_ssm_document"
    )
}

pub(super) fn inspect<'tree>(
    source: &Source<'_>,
    kind: &str,
    resource: &Resource<'tree>,
    check: AwsServiceCheck,
) -> Option<(Node<'tree>, &'static str, &'static str)> {
    Some(match (check, kind) {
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
    })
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
    let (content, inputs) = standard_session_inputs(source, resource)?;
    Some((content.site, "content.inputs", inputs.log_issue()?))
}

fn standard_session_inputs<'tree>(
    source: &Source<'_>,
    resource: &Resource<'tree>,
) -> Option<(Field<'tree>, SessionInputs)> {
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
    (document.schema_version == "1.0" && document.session_type == "Standard_Stream")
        .then_some((content, document.inputs))
}

impl SessionInputs {
    fn log_issue(&self) -> Option<&'static str> {
        let s3 = self
            .s3_bucket_name
            .as_ref()
            .is_some_and(|name| !name.trim().is_empty());
        let cloudwatch = self
            .cloud_watch_log_group_name
            .as_ref()
            .is_some_and(|name| !name.trim().is_empty());
        if !s3 && !cloudwatch {
            Some("Configure an encrypted S3 or CloudWatch Logs destination for this Session Manager document.")
        } else if (s3 && self.s3_encryption_enabled != Some(true))
            || (cloudwatch && self.cloud_watch_encryption_enabled != Some(true))
        {
            Some("Require encryption for every configured log destination in this Session Manager document.")
        } else {
            None
        }
    }
}
