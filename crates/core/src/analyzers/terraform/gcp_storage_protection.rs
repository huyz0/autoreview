use autoreview_schema::{artifact_config::GcpStorageProtectionCheck as Check, AgentFinding};
use tree_sitter::Node;

use super::resource_policy::{nested_body, omitted_or_false, AWS_RDS_MULTI_AZ};
use super::syntax::{Resource, Source};
use super::{resource_finding, Rule};

pub(in crate::analyzers) const RULE: Rule = Rule {
    id: "terraform-gcp-storage-protection-policy",
    subcategory: "configuration.cloud-policy",
    title: "Google Cloud resource violates a repository storage protection requirement",
    reference: "https://registry.terraform.io/providers/hashicorp/google/latest/docs",
    enabled_by: "artifactChecks.terraformPolicies.gcpStorageProtection",
    ..AWS_RDS_MULTI_AZ
};

const INSTANCE: &str = "google_compute_instance";
const DISK: &str = "google_compute_disk";
const REGIONAL_DISK: &str = "google_compute_region_disk";
const BIGTABLE: &str = "google_bigtable_instance";
const KMS: &str = "google_kms_crypto_key";
const BUCKET: &str = "google_storage_bucket";

pub(super) fn supports(kind: &str) -> bool {
    matches!(
        kind,
        INSTANCE | DISK | REGIONAL_DISK | BIGTABLE | KMS | BUCKET
    )
}

pub(super) fn inspect(
    path: &str,
    source: &Source<'_>,
    kind: &str,
    resource: &Resource<'_>,
    check: Check,
) -> Vec<AgentFinding> {
    if (kind, check) == (BIGTABLE, Check::BigtableClusterKmsKey) {
        return missing_bigtable_cluster_keys(path, source, resource);
    }
    single_violation(source, kind, resource, check)
        .map(|(site, setting, message)| {
            resource_finding(&RULE, path, resource, site, setting, message)
        })
        .into_iter()
        .collect()
}

fn single_violation<'tree>(
    source: &Source<'_>,
    kind: &str,
    resource: &Resource<'tree>,
    check: Check,
) -> Option<(Node<'tree>, &'static str, &'static str)> {
    Some(match (kind, check) {
        (INSTANCE, Check::BootDiskCustomerKey) => (
            missing_boot_disk_key(source, resource)?,
            "boot_disk customer encryption",
            "Declare a Cloud KMS or customer-supplied key for the boot disk created by this Compute Engine instance.",
        ),
        (DISK | REGIONAL_DISK, Check::ComputeDiskCustomerKey) => (
            missing_disk_key(source, kind, resource)?,
            "disk_encryption_key",
            "Declare a Cloud KMS or customer-supplied encryption key for this Compute Engine disk.",
        ),
        (KMS, Check::KmsPreventDestroy) => (
            missing_lifecycle_guard(source, resource)?,
            "lifecycle.prevent_destroy",
            "Set lifecycle.prevent_destroy to true on this Cloud KMS key declaration.",
        ),
        (BUCKET, Check::BucketUniformAccess) => (
            missing_uniform_access(source, resource)?,
            "uniform_bucket_level_access",
            "Enable uniform bucket-level access for this Cloud Storage bucket.",
        ),
        _ => return None,
    })
}

fn missing_boot_disk_key<'tree>(
    source: &Source<'_>,
    resource: &Resource<'tree>,
) -> Option<Node<'tree>> {
    let Some(boot_disk) = nested_body(source, resource.body, &["boot_disk"])? else {
        return Some(resource.name);
    };
    // An attached disk may use its own encryption declaration.
    if value_present_or_unresolved(source, boot_disk, "source") {
        return None;
    }
    let settings = [
        "kms_key_self_link",
        "disk_encryption_key_raw",
        "disk_encryption_key_rsa",
    ];
    settings
        .into_iter()
        .all(|key| !value_present_or_unresolved(source, boot_disk, key))
        .then_some(resource.name)
}

fn missing_disk_key<'tree>(
    source: &Source<'_>,
    kind: &str,
    resource: &Resource<'tree>,
) -> Option<Node<'tree>> {
    let Some(encryption) = nested_body(source, resource.body, &["disk_encryption_key"])? else {
        return Some(resource.name);
    };
    let kms_field = if kind == REGIONAL_DISK {
        "kms_key_name"
    } else {
        "kms_key_self_link"
    };
    [kms_field, "raw_key", "rsa_encrypted_key"]
        .into_iter()
        .all(|key| !value_present_or_unresolved(source, encryption, key))
        .then_some(resource.name)
}

fn value_present_or_unresolved(source: &Source<'_>, body: Node<'_>, key: &str) -> bool {
    match source.field(body, key) {
        // Check only syntactic absence. Ownership and key material stay outside the policy.
        Some(field) => {
            !source.is_null(field.value)
                && source.text.get(field.value.byte_range()) != Some("\"\"")
        }
        None => source.has_field(body, key),
    }
}

fn missing_bigtable_cluster_keys(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
) -> Vec<AgentFinding> {
    let Some(clusters) = source.complete_blocks(resource.body, "cluster") else {
        return Vec::new();
    };
    clusters
        .into_iter()
        .filter(|cluster| !value_present_or_unresolved(source, *cluster, "kms_key_name"))
        .filter_map(|cluster| source.field(cluster, "cluster_id"))
        .map(|cluster| {
            resource_finding(
                &RULE,
                path,
                resource,
                cluster.site,
                "cluster.kms_key_name",
                "Declare a regional Cloud KMS key for this Bigtable cluster.",
            )
        })
        .collect()
}

fn missing_lifecycle_guard<'tree>(
    source: &Source<'_>,
    resource: &Resource<'tree>,
) -> Option<Node<'tree>> {
    match nested_body(source, resource.body, &["lifecycle"])? {
        Some(lifecycle) => omitted_or_false(source, lifecycle, "prevent_destroy", resource.name),
        None => Some(resource.name),
    }
}

fn missing_uniform_access<'tree>(
    source: &Source<'_>,
    resource: &Resource<'tree>,
) -> Option<Node<'tree>> {
    let setting = "uniform_bucket_level_access";
    match source.field(resource.body, setting) {
        Some(field) if source.is_null(field.value) => Some(field.site),
        _ => omitted_or_false(source, resource.body, setting, resource.name),
    }
}
