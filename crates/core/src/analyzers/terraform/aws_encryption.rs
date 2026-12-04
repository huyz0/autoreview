use std::collections::HashMap;

use autoreview_schema::{AgentFinding, Severity};
use tree_sitter::Node;

use super::module_context::direct_reference;
use super::resource_policy::nested_body;
use super::syntax::{Field, Resource, Source};
use super::{location, resource_finding, TOOL};
use crate::analyzers::artifact_policy::Rule;

pub(in crate::analyzers) const CODEBUILD_S3_ENCRYPTION_DISABLED: Rule = Rule {
    id: "terraform-aws-codebuild-s3-artifact-encryption-disabled",
    category: "security",
    subcategory: "data.encryption",
    tool: TOOL,
    title: "CodeBuild disables its encryption for S3 artifacts",
    reference:
        "https://docs.aws.amazon.com/codebuild/latest/APIReference/API_ProjectArtifacts.html",
    enabled_by: "Terraform AWS CodeBuild project resources",
};

pub(in crate::analyzers) const ATHENA_RESULT_ENCRYPTION_OVERRIDE: Rule = Rule {
    id: "terraform-aws-athena-result-encryption-can-be-overridden",
    category: "security",
    subcategory: "data.encryption",
    tool: TOOL,
    title: "Athena workgroup lets clients choose weaker result encryption",
    reference: "https://docs.aws.amazon.com/athena/latest/ug/workgroups-minimum-encryption.html",
    enabled_by: "Terraform AWS Athena workgroup resources",
};

pub(in crate::analyzers) const ATHENA_RESULT_REQUIREMENTS: Rule = Rule {
    id: "terraform-aws-athena-result-protection-requirements",
    title: "Repository policy requires explicit Athena result encryption",
    reference: "https://docs.aws.amazon.com/athena/latest/ug/encrypting-query-results-stored-in-s3.html",
    enabled_by: "artifactChecks.terraformPolicies.awsAthenaResultRequirements",
    ..ATHENA_RESULT_ENCRYPTION_OVERRIDE
};

pub(in crate::analyzers) const EBS_DEFAULT_ENCRYPTION_DISABLED: Rule = Rule {
    id: "terraform-aws-ebs-default-encryption-disabled",
    category: "security",
    subcategory: "data.encryption",
    tool: TOOL,
    title: "Terraform disables regional EBS encryption by default",
    reference: "https://docs.aws.amazon.com/ebs/latest/userguide/encryption-by-default.html",
    enabled_by: "Terraform AWS EBS encryption-by-default resources",
};

pub(in crate::analyzers) const EBS_EXPLICIT_FALSE: Rule = Rule {
    id: "terraform-aws-ebs-explicitly-does-not-request-encryption",
    title: "Terraform sets EBS encryption to false",
    reference: "https://docs.aws.amazon.com/ebs/latest/userguide/ebs-creating-volume.html",
    enabled_by: "Terraform EBS volumes and launch configuration block devices",
    ..EBS_DEFAULT_ENCRYPTION_DISABLED
};

pub(in crate::analyzers) const DOCDB_STORAGE_ENCRYPTION_DISABLED: Rule = Rule {
    id: "terraform-aws-documentdb-storage-unencrypted",
    category: "security",
    subcategory: "data.encryption",
    tool: TOOL,
    title: "DocumentDB cluster configuration leaves storage encryption disabled",
    reference: "https://docs.aws.amazon.com/documentdb/latest/devguide/encryption-at-rest.html",
    enabled_by: "Terraform AWS DocumentDB clusters without a restore or global cluster source",
};

pub(in crate::analyzers) const KINESIS_UNENCRYPTED_STREAM: Rule = Rule {
    id: "terraform-aws-kinesis-stream-encryption-disabled",
    category: "security",
    subcategory: "data.encryption",
    tool: TOOL,
    title: "Kinesis data stream has server-side encryption disabled",
    reference: "https://docs.aws.amazon.com/streams/latest/dev/what-is-sse.html",
    enabled_by: "Terraform AWS Kinesis Data Streams resources",
};

pub(in crate::analyzers) const WORKSPACES_UNENCRYPTED_ROOT_VOLUME: Rule = Rule {
    id: "terraform-aws-workspaces-unencrypted-root-volume",
    category: "security",
    subcategory: "data.encryption",
    tool: TOOL,
    title: "Amazon WorkSpaces root volume encryption is disabled",
    reference: "https://docs.aws.amazon.com/workspaces/latest/adminguide/encrypt-workspaces.html",
    enabled_by: "Terraform Amazon WorkSpaces resources",
};

pub(in crate::analyzers) const WORKSPACES_UNENCRYPTED_USER_VOLUME: Rule = Rule {
    id: "terraform-aws-workspaces-unencrypted-user-volume",
    title: "Amazon WorkSpaces user volume encryption is disabled",
    ..WORKSPACES_UNENCRYPTED_ROOT_VOLUME
};

pub(in crate::analyzers) const SQS_QUEUE_ENCRYPTION_DISABLED: Rule = Rule {
    id: "terraform-aws-sqs-explicitly-disables-queue-encryption",
    category: "security",
    subcategory: "data.encryption",
    tool: TOOL,
    title: "SQS queue configuration explicitly disables server-side encryption",
    reference: "https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-server-side-encryption.html",
    enabled_by: "Terraform AWS SQS queues",
};

pub(in crate::analyzers) const SNS_TOPIC_ENCRYPTION_OMITTED: Rule = Rule {
    id: "terraform-aws-sns-topic-omits-server-side-encryption",
    title: "SNS topic configuration leaves server-side encryption unset",
    reference: "https://docs.aws.amazon.com/sns/latest/dg/sns-enable-encryption-for-topic.html",
    enabled_by: "Terraform AWS SNS topics",
    ..SQS_QUEUE_ENCRYPTION_DISABLED
};

pub(super) fn docdb_storage(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
) -> Option<AgentFinding> {
    let body = resource.body;
    if ["snapshot_identifier", "global_cluster_identifier"]
        .into_iter()
        .any(|key| {
            source.has_field(body, key)
                && !source
                    .field(body, key)
                    .is_some_and(|field| source.is_null(field.value))
        })
        || source.has_block(body, "restore_to_point_in_time")
        || !source
            .dynamic_blocks(body, "restore_to_point_in_time")
            .is_empty()
    {
        return None;
    }

    let key = "storage_encrypted";
    let site = match source.field(body, key) {
        Some(field)
            if source.coerced_boolean(field.value) == Some(false)
                || source.is_null(field.value) =>
        {
            field.site
        }
        None if !source.has_field(body, key) => resource.site,
        _ => return None,
    };
    Some(resource_finding(
        &DOCDB_STORAGE_ENCRYPTION_DISABLED,
        path,
        resource,
        site,
        key,
        "Set storage_encrypted to true before creating the cluster. Existing DocumentDB clusters require migration to enable encryption at rest.",
    ))
}

pub(super) fn sns_topic(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
) -> Option<AgentFinding> {
    let key = "kms_master_key_id";
    let site = match source.field(resource.body, key) {
        Some(field)
            if source.is_null(field.value) || source.string(field.value).as_deref() == Some("") =>
        {
            field.site
        }
        None if !source.has_field(resource.body, key) => resource.site,
        _ => return None,
    };
    Some(resource_finding(
        &SNS_TOPIC_ENCRYPTION_OMITTED, path, resource, site, key,
        "Configure a supported KMS key for SNS server-side encryption and confirm that the topic's publishers have the required permissions.",
    ))
}

pub(super) fn sqs_queue(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
) -> Option<AgentFinding> {
    let disabled = source.field(resource.body, "sqs_managed_sse_enabled")?;
    if source.coerced_boolean(disabled.value) != Some(false) {
        return None;
    }
    let kms = "kms_master_key_id";
    let no_kms = match source.field(resource.body, kms) {
        Some(field) => source.is_null(field.value),
        None => !source.has_field(resource.body, kms),
    };
    if !no_kms {
        return None;
    }
    Some(resource_finding(
        &SQS_QUEUE_ENCRYPTION_DISABLED, path, resource, disabled.site, "sqs_managed_sse_enabled = false",
        "Use SQS-managed encryption or replace the disabled setting with a supported KMS key configuration.",
    ))
}

pub(super) fn workspaces(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
    findings: &mut Vec<AgentFinding>,
) {
    for (rule, key, message) in [
        (&WORKSPACES_UNENCRYPTED_ROOT_VOLUME, "root_volume_encryption_enabled", "Enable root volume encryption when launching the WorkSpace. AWS does not enable encryption in place on an existing WorkSpace."),
        (&WORKSPACES_UNENCRYPTED_USER_VOLUME, "user_volume_encryption_enabled", "Enable user volume encryption when launching the WorkSpace. AWS does not enable encryption in place on an existing WorkSpace."),
    ] {
        let site = match source.field(resource.body, key) {
            Some(field)
                if source.coerced_boolean(field.value) == Some(false)
                    || source.is_null(field.value) => field.site,
            None if !source.has_field(resource.body, key) => resource.site,
            _ => continue,
        };
        findings.push(resource_finding(rule, path, resource, site, key, message));
    }
}

pub(super) fn codebuild(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
    findings: &mut Vec<AgentFinding>,
) {
    for block in ["artifacts", "secondary_artifacts"] {
        for artifact in source.blocks(resource.body, block) {
            let Some(kind) = source
                .field(artifact, "type")
                .filter(|field| source.string(field.value).as_deref() == Some("S3"))
            else {
                continue;
            };
            let Some(disabled) = source
                .field(artifact, "encryption_disabled")
                .filter(|field| source.boolean(field.value) == Some(true))
            else {
                continue;
            };
            let mut finding = resource_finding(
                &CODEBUILD_S3_ENCRYPTION_DISABLED,
                path,
                resource,
                disabled.site,
                "encryption_disabled = true",
                "This S3 output opts out of CodeBuild's artifact encryption. Remove encryption_disabled or set it to false to retain the project's encryption settings.",
            );
            finding
                .related_locations
                .get_or_insert_default()
                .push(location(path, kind.site, "type = S3"));
            findings.push(finding);
        }
    }
}

pub(super) fn athena(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
) -> Option<AgentFinding> {
    let configuration = source.block(resource.body, "configuration")?;
    let enforce = source
        .field(configuration, "enforce_workgroup_configuration")
        .filter(|field| source.boolean(field.value) == Some(false))?;
    let minimum_key = "enable_minimum_encryption_configuration";
    let minimum = source.field(configuration, minimum_key);
    match minimum {
        Some(field) if source.boolean(field.value) == Some(false) => {}
        None if !source.has_field(configuration, minimum_key) => {}
        _ => return None,
    }
    let managed = source.blocks(configuration, "managed_query_results_configuration");
    if managed.iter().any(|block| {
        source
            .field(*block, "enabled")
            .and_then(|field| source.boolean(field.value))
            != Some(false)
    }) {
        return None;
    }
    let result = source.block(configuration, "result_configuration")?;
    let encryption = source.block(result, "encryption_configuration")?;
    let option = source
        .field(encryption, "encryption_option")
        .filter(|field| {
            matches!(
                source.string(field.value).as_deref(),
                Some("SSE_KMS" | "CSE_KMS")
            )
        })?;
    let mut finding = resource_finding(
        &ATHENA_RESULT_ENCRYPTION_OVERRIDE,
        path,
        resource,
        enforce.site,
        "enforce_workgroup_configuration = false",
        "The workgroup selects KMS encryption for S3 query results but allows clients to choose a weaker setting. Enforce the workgroup settings or enable its minimum encryption configuration.",
    );
    let related = finding.related_locations.get_or_insert_default();
    related.push(location(path, option.site, "encryption_option"));
    if let Some(minimum) = minimum {
        related.push(location(path, minimum.site, minimum_key));
    }
    Some(finding)
}

pub(super) fn explicit_athena_result_encryption(
    path: &str,
    source: &Source<'_>,
    kind: &str,
    resource: &Resource<'_>,
) -> Option<AgentFinding> {
    let (result, destination, label) = match kind {
        "aws_athena_database" => {
            let bucket = source.field(resource.body, "bucket")?;
            let literal = source.string(bucket.value);
            let reference = source.reference_text(bucket.value);
            let is_bucket = literal.as_deref().is_some_and(valid_s3_bucket_name)
                || matches!(
                    reference.as_deref().and_then(direct_reference),
                    Some(("aws_s3_bucket", _, "bucket" | "id"))
                );
            if !is_bucket {
                return None;
            }
            (resource.body, bucket, "bucket")
        }
        "aws_athena_workgroup" => {
            let (result, output) = governed_workgroup_results(source, resource.body)?;
            (result, output, "output_location")
        }
        _ => return None,
    };
    if nested_body(source, result, &["encryption_configuration"])?.is_some() {
        return None;
    }
    Some(resource_finding(
        &ATHENA_RESULT_REQUIREMENTS,
        path,
        resource,
        destination.site,
        label,
        "The Athena declaration selects an S3 result destination without an explicit encryption configuration. Set the encryption option required by this repository. Athena and S3 service settings may already encrypt results.",
    ))
}

fn governed_workgroup_results<'tree>(
    source: &Source<'_>,
    body: Node<'tree>,
) -> Option<(Node<'tree>, Field<'tree>)> {
    if source.has_field(body, "state") {
        let state = source.field(body, "state")?;
        if source.string(state.value)?.as_str() != "ENABLED" {
            return None;
        }
    }
    let configuration = nested_body(source, body, &["configuration"])??;
    if source.has_field(configuration, "enforce_workgroup_configuration") {
        let enforce = source.field(configuration, "enforce_workgroup_configuration")?;
        if source.boolean(enforce.value) != Some(true) {
            return None;
        }
    }
    if let Some(managed) = nested_body(
        source,
        configuration,
        &["managed_query_results_configuration"],
    )? {
        let enabled = source.field(managed, "enabled")?;
        if source.boolean(enabled.value) != Some(false) {
            return None;
        }
    }
    if let Some(engine) = nested_body(source, configuration, &["engine_version"])? {
        let version = source.field(engine, "selected_engine_version")?;
        if !matches!(
            source.string(version.value).as_deref(),
            Some("AUTO" | "Athena engine version 2" | "Athena engine version 3")
        ) {
            return None;
        }
    }
    let result = nested_body(source, configuration, &["result_configuration"])??;
    let output = source.field(result, "output_location")?;
    let location = source.string(output.value)?;
    let bucket = location.strip_prefix("s3://")?.split('/').next()?;
    valid_s3_bucket_name(bucket).then_some((result, output))
}

fn valid_s3_bucket_name(bucket: &str) -> bool {
    (3..=63).contains(&bucket.len())
        && bucket.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
        && bucket.ends_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
        && !bucket.contains("..")
        && bucket.parse::<std::net::Ipv4Addr>().is_err()
        && bucket
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'-' | b'.'))
}

pub(super) fn ebs(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
) -> Option<AgentFinding> {
    let enabled = source
        .field(resource.body, "enabled")
        .filter(|field| source.boolean(field.value) == Some(false))?;
    Some(resource_finding(
        &EBS_DEFAULT_ENCRYPTION_DISABLED,
        path,
        resource,
        enabled.site,
        "enabled = false",
        "This resource turns off encryption by default for EBS volumes and snapshot copies in its AWS Region. Set enabled to true to preserve the regional default.",
    ))
}

pub(super) fn ebs_volume(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
) -> Option<AgentFinding> {
    let body = resource.body;
    if !declares_value(source, body, "availability_zone")
        || !absent_or_null(source, body, "snapshot_id")
        || !absent_or_null(source, body, "kms_key_id")
        || !positive_size(source, body, "size")
    {
        return None;
    }
    ebs_false_setting(path, source, resource, body)
}

pub(super) fn ebs_launch_devices(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
    findings: &mut Vec<AgentFinding>,
) {
    if !declares_value(source, resource.body, "image_id")
        || !declares_value(source, resource.body, "instance_type")
    {
        return;
    }
    if let Some(blocks) = source.complete_blocks(resource.body, "root_block_device") {
        if let [root] = blocks.as_slice() {
            findings.extend(ebs_false_setting(path, source, resource, *root));
        }
    }

    let Some(devices) = source.complete_blocks(resource.body, "ebs_block_device") else {
        return;
    };
    let Some(ephemeral) = source.complete_blocks(resource.body, "ephemeral_block_device") else {
        return;
    };
    let devices: Option<Vec<_>> = devices
        .into_iter()
        .map(|body| (body, true))
        .chain(ephemeral.into_iter().map(|body| (body, false)))
        .map(|(body, is_ebs)| {
            let field = source.field(body, "device_name")?;
            let name = source.string(field.value).filter(|name| !name.is_empty())?;
            Some((name, body, is_ebs))
        })
        .collect();
    let Some(devices) = devices else {
        return;
    };
    let mut counts = HashMap::new();
    for (name, _, _) in &devices {
        *counts.entry(name.as_str()).or_insert(0usize) += 1;
    }
    for (name, body, is_ebs) in &devices {
        if *is_ebs
            && counts[name.as_str()] == 1
            && !source.has_field(*body, "no_device")
            && absent_or_null(source, *body, "snapshot_id")
            && !source.has_field(*body, "virtual_name")
            && positive_size(source, *body, "volume_size")
        {
            findings.extend(ebs_false_setting(path, source, resource, *body));
        }
    }
}

fn declares_value(source: &Source<'_>, body: Node<'_>, key: &str) -> bool {
    source
        .field(body, key)
        .is_some_and(|field| !source.is_null(field.value))
}

fn absent_or_null(source: &Source<'_>, body: Node<'_>, key: &str) -> bool {
    match source.field(body, key) {
        Some(field) => source.is_null(field.value),
        None => !source.has_field(body, key),
    }
}

fn positive_size(source: &Source<'_>, body: Node<'_>, key: &str) -> bool {
    source
        .field(body, key)
        .and_then(|field| source.unsigned_integer(field.value))
        .is_some_and(|size| size > 0)
}

fn ebs_false_setting(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
    body: Node<'_>,
) -> Option<AgentFinding> {
    if source
        .field(resource.body, "count")
        .and_then(|field| source.unsigned_integer(field.value))
        == Some(0)
    {
        return None;
    }
    let setting = source.field(body, "encrypted")?;
    if source.boolean(setting.value) != Some(false) {
        return None;
    }
    let mut finding = resource_finding(
        &EBS_EXPLICIT_FALSE,
        path,
        resource,
        setting.site,
        "encrypted = false",
        "This declaration does not request EBS encryption. Regional defaults and encrypted source images can still produce an encrypted volume. Set encrypted to true to request encryption explicitly.",
    );
    finding.severity = Severity::Info;
    finding
        .related_locations
        .get_or_insert_default()
        .push(location(
            path,
            resource.body,
            "EBS volume or launch configuration",
        ));
    Some(finding)
}

pub(super) fn kinesis(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
) -> Option<AgentFinding> {
    let key = "encryption_type";
    let (site, snippet) = match source.field(resource.body, key) {
        Some(field)
            if source.is_null(field.value)
                || source.string(field.value).as_deref() == Some("NONE") =>
        {
            (field.site, key)
        }
        None if !source.has_field(resource.body, key) => (resource.site, "aws_kinesis_stream"),
        _ => return None,
    };
    Some(resource_finding(
        &KINESIS_UNENCRYPTED_STREAM,
        path,
        resource,
        site,
        snippet,
        "This Kinesis data stream uses the NONE encryption type. Set encryption_type to KMS and configure kms_key_id to encrypt records at rest.",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzers::terraform::run;

    #[test]
    fn checks_explicit_ebs_encryption_without_inferring_effective_state() {
        let source = r#"resource "aws_ebs_volume" "empty" {
  availability_zone = "us-east-1a"
  size = 8
  encrypted = false # finding
}
resource "aws_ebs_volume" "snapshot" {
  availability_zone = "us-east-1a"
  snapshot_id = var.snapshot_id
  encrypted = false
}
resource "aws_ebs_volume" "key" {
  availability_zone = "us-east-1a"
  size = 8
  kms_key_id = var.key
  encrypted = false
}
resource "aws_ebs_volume" "unknown" {
  availability_zone = "us-east-1a"
  size = 8
  encrypted = var.encrypted
}
resource "aws_ebs_volume" "disabled" {
  count = 0
  availability_zone = "us-east-1a"
  size = 8
  encrypted = false
}
resource "aws_launch_configuration" "devices" {
  image_id = "ami-0123456789abcdef0"
  instance_type = "t2.micro"
  root_block_device { encrypted = false } # finding
  ebs_block_device {
    device_name = "/dev/sda"
    volume_size = 8
    encrypted = false # finding
  }
  ebs_block_device {
    device_name = "/dev/sdb"
    volume_size = 8
    encrypted = false
  }
  ebs_block_device {
    device_name = "/dev/sdb"
    volume_size = 8
    encrypted = true
  }
  ebs_block_device {
    device_name = "/dev/sdc"
    volume_size = 8
    no_device = true
    encrypted = false
  }
  ebs_block_device {
    device_name = "/dev/sdd"
    volume_size = 8
    encrypted = false
  }
  ephemeral_block_device {
    device_name = "/dev/sdd"
    virtual_name = "ephemeral0"
  }
}"#;
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(directory.path().join("volume.tf"), source).unwrap();
        let review = run(directory.path(), &["volume.tf".into()], |_| true).unwrap();
        assert!(review.coverage.is_empty(), "{:?}", review.coverage);
        assert!(review.findings.iter().all(|finding| {
            finding.source.rule_id.as_deref() == Some(EBS_EXPLICIT_FALSE.id)
                && finding.severity == Severity::Info
        }));
        let expected: Vec<_> = source
            .lines()
            .enumerate()
            .filter_map(|(line, text)| text.contains("# finding").then_some(line as u32 + 1))
            .collect();
        let found: Vec<_> = review
            .findings
            .iter()
            .map(|finding| finding.location.range.start_line)
            .collect();
        assert_eq!(found, expected);
    }

    #[test]
    fn detects_encryption_opt_outs_in_hcl_without_combining_blocks() {
        let source = r#"resource "aws_codebuild_project" "build" {
  artifacts {
    type = "S3"
    encryption_disabled = (true) # finding terraform-aws-codebuild-s3-artifact-encryption-disabled
  }
  secondary_artifacts {
    type = "S3"
    encryption_disabled = true # finding terraform-aws-codebuild-s3-artifact-encryption-disabled
  }
  secondary_artifacts {
    type = "CODEPIPELINE"
    encryption_disabled = true
  }
  secondary_artifacts {
    type = "S3"
    encryption_disabled = false
  }
  secondary_artifacts {
    type = var.artifact_type
    encryption_disabled = true
  }
  secondary_artifacts { type = "S3" }
}
resource "aws_ebs_encryption_by_default" "regional" {
  enabled = false # finding terraform-aws-ebs-default-encryption-disabled
}
resource "aws_ebs_encryption_by_default" "default" { enabled = true }
resource "aws_ebs_encryption_by_default" "branch" { enabled = var.enabled }
resource "aws_ebs_volume" "unrelated" { encrypted = false }
resource "aws_athena_workgroup" "unprotected" {
  configuration {
    enforce_workgroup_configuration = (false) # finding terraform-aws-athena-result-encryption-can-be-overridden
    result_configuration {
      encryption_configuration {
        encryption_option = "CSE_KMS"
        kms_key_arn = var.key
      }
    }
  }
}
resource "aws_athena_workgroup" "enabled" {
  configuration {
    enforce_workgroup_configuration = true
    result_configuration {
      encryption_configuration { encryption_option = "SSE_KMS" }
    }
  }
}
resource "aws_athena_workgroup" "s3_default" {
  configuration {
    enforce_workgroup_configuration = false
    result_configuration {
      encryption_configuration { encryption_option = "SSE_S3" }
    }
  }
}"#;
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(directory.path().join("encryption.tf"), source).unwrap();
        let review = run(directory.path(), &["encryption.tf".into()], |_| true).unwrap();
        assert!(review.coverage.is_empty(), "{:?}", review.coverage);
        let expected: Vec<_> = source
            .lines()
            .enumerate()
            .filter_map(|(line, text)| Some((line as u32 + 1, text.split_once("# finding ")?.1)))
            .collect();
        let found: Vec<_> = review
            .findings
            .iter()
            .map(|finding| {
                (
                    finding.location.range.start_line,
                    finding.source.rule_id.as_deref().unwrap(),
                )
            })
            .collect();
        assert_eq!(found, expected);
    }

    #[test]
    fn handles_json_artifact_arrays_and_respects_athena_encryption_floors() {
        let source = r#"{
  "resource": {
    "aws_athena_workgroup": {
      "floor": {"configuration": {
        "enforce_workgroup_configuration": false,
        "enable_minimum_encryption_configuration": true,
        "result_configuration": {"encryption_configuration": {"encryption_option": "SSE_KMS"}}
      }},
      "no_floor": {"configuration": {
        "enforce_workgroup_configuration": false,
        "enable_minimum_encryption_configuration": false,
        "result_configuration": {"encryption_configuration": {"encryption_option": "SSE_KMS"}}
      }},
      "unknown_floor": {"configuration": {
        "enforce_workgroup_configuration": false,
        "enable_minimum_encryption_configuration": "${var.minimum}",
        "result_configuration": {"encryption_configuration": {"encryption_option": "SSE_KMS"}}
      }},
      "managed": {"configuration": {
        "enforce_workgroup_configuration": false,
        "managed_query_results_configuration": {"enabled": true},
        "result_configuration": {"encryption_configuration": {"encryption_option": "CSE_KMS"}}
      }}
    },
    "aws_codebuild_project": {
      "build": {
        "artifacts": {"type":"NO_ARTIFACTS"},
        "secondary_artifacts": [
          {"type":"S3","encryption_disabled":true},
          {"type":"S3","encryption_disabled":false}
        ]
      }
    },
    "aws_ebs_encryption_by_default": {
      "regional": {"enabled":false}
    }
  }
}"#;
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(directory.path().join("encryption.tf.json"), source).unwrap();
        let review = run(directory.path(), &["encryption.tf.json".into()], |_| true).unwrap();
        assert!(review.coverage.is_empty(), "{:?}", review.coverage);
        let found: Vec<_> = review
            .findings
            .iter()
            .map(|finding| finding.source.rule_id.as_deref().unwrap())
            .collect();
        assert_eq!(
            found,
            [
                ATHENA_RESULT_ENCRYPTION_OVERRIDE.id,
                CODEBUILD_S3_ENCRYPTION_DISABLED.id,
                EBS_DEFAULT_ENCRYPTION_DISABLED.id,
            ]
        );
        assert_eq!(review.findings[0].location.range.start_line, 10);
        assert_eq!(review.findings[1].location.range.start_line, 29);
        let evidence = review.findings[0].related_locations.as_ref().unwrap();
        assert!(evidence.iter().any(|site| site.range.start_line == 11));
    }
}
