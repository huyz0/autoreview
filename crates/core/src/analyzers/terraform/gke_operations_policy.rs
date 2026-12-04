use autoreview_schema::{artifact_config::GkeOperationCheck as Check, AgentFinding};
use tree_sitter::Node;

use super::gcp_hardening::exposed_vm_metadata;
use super::resource_policy::{nested_body, omitted_or_false, AWS_RDS_MULTI_AZ};
use super::syntax::{Resource, Source};
use super::{resource_finding, Rule};

pub(in crate::analyzers) const RULE: Rule = Rule {
    id: "terraform-gcp-gke-operations-policy",
    subcategory: "configuration.cloud-policy",
    title: "Repository policy requires a GKE operational setting",
    reference: "https://registry.terraform.io/providers/hashicorp/google/latest/docs/resources/container_cluster",
    enabled_by: "artifactChecks.terraformPolicies.gcpGkeOperations",
    ..AWS_RDS_MULTI_AZ
};

type Violation<'tree> = (Node<'tree>, &'static str, &'static str);

pub(super) fn inspect<'tree>(
    path: &str,
    source: &Source<'_>,
    kind: &str,
    resource: &Resource<'tree>,
    check: Check,
) -> Option<AgentFinding> {
    let cluster = kind == "google_container_cluster";
    let (site, setting, message) = match check {
        Check::SecureBoot => (
            disabled_secure_boot(source, resource, cluster)?,
            "node_config.shielded_instance_config.enable_secure_boot",
            "Enable Secure Boot for this GKE node configuration.",
        ),
        Check::MetadataServer => (
            missing_metadata_server(source, resource, cluster)?,
            "node_config.workload_metadata_config",
            "Configure Workload Identity Federation and use the GKE metadata server.",
        ),
        _ if cluster => cluster_violation(source, resource, check)?,
        _ => pool_violation(source, resource.body, check)?,
    };
    Some(resource_finding(
        &RULE, path, resource, site, setting, message,
    ))
}

fn cluster_violation<'tree>(
    source: &Source<'_>,
    resource: &Resource<'tree>,
    check: Check,
) -> Option<Violation<'tree>> {
    Some(match check {
        Check::ResourceLabels => (
            missing_resource_labels(source, resource)?,
            "resource_labels",
            "Declare the cluster labels required by repository policy.",
        ),
        Check::ClusterLogging => (
            disabled_observability(source, resource.body, "logging_service", "logging_config")?,
            "logging_service / logging_config",
            "Enable logging components for this GKE cluster.",
        ),
        Check::ClusterMonitoring => (
            disabled_observability(
                source,
                resource.body,
                "monitoring_service",
                "monitoring_config",
            )?,
            "monitoring_service / monitoring_config",
            "Enable monitoring components for this GKE cluster.",
        ),
        Check::VpcNativeNetworking => (
            routes_based_network(source, resource.body)?,
            "networking_mode",
            "Use VPC-native networking for this GKE cluster.",
        ),
        Check::BinaryAuthorization => (
            disabled_binary_authorization(source, resource)?,
            "binary_authorization",
            "Enable Binary Authorization enforcement for this GKE cluster.",
        ),
        Check::GoogleGroupsRbac => (
            missing_google_groups_rbac(source, resource)?,
            "authenticator_groups_config.security_group",
            "Declare the Google Groups security group for this GKE cluster.",
        ),
        _ => return None,
    })
}

fn pool_violation<'tree>(
    source: &Source<'_>,
    body: Node<'tree>,
    check: Check,
) -> Option<Violation<'tree>> {
    let (setting, message) = match check {
        Check::NodeAutoRepair => (
            "auto_repair",
            "Keep GKE node pool automatic repair enabled.",
        ),
        Check::NodeAutoUpgrade => (
            "auto_upgrade",
            "Keep GKE node pool automatic upgrades enabled.",
        ),
        Check::CosNodes => {
            let node = nested_body(source, body, &["node_config"])??;
            let field = source.field(node, "image_type")?;
            return (!matches!(
                source.string(field.value)?.as_str(),
                "COS" | "COS_CONTAINERD"
            ))
            .then_some((
                field.site,
                "image_type",
                "Use a Container-Optimized OS image for this GKE node pool.",
            ));
        }
        _ => return None,
    };
    let node = nested_body(source, body, &["management"])??;
    let field = source.field(node, setting)?;
    (source.boolean(field.value) == Some(false)).then_some((field.site, setting, message))
}

fn missing_resource_labels<'tree>(
    source: &Source<'_>,
    resource: &Resource<'tree>,
) -> Option<Node<'tree>> {
    match source.field(resource.body, "resource_labels") {
        Some(field)
            if source.is_object(field.value) && source.map_fields(field.value).is_empty() =>
        {
            Some(field.site)
        }
        None if !source.has_field(resource.body, "resource_labels") => Some(resource.name),
        _ => None,
    }
}

fn disabled_secure_boot<'tree>(
    source: &Source<'_>,
    resource: &Resource<'tree>,
    cluster: bool,
) -> Option<Node<'tree>> {
    if cluster
        && (!retained_standard_pool(source, resource.body)
            || !omitted_or_boolean(source, resource.body, "enable_shielded_nodes", true))
    {
        return None;
    }
    match nested_body(
        source,
        resource.body,
        &["node_config", "shielded_instance_config"],
    )? {
        Some(config) => omitted_or_false(source, config, "enable_secure_boot", resource.name),
        None => Some(resource.name),
    }
}

fn disabled_observability<'tree>(
    source: &Source<'_>,
    body: Node<'tree>,
    legacy: &str,
    block: &str,
) -> Option<Node<'tree>> {
    if let Some(configuration) = nested_body(source, body, &[block])? {
        if source.has_field(body, legacy) {
            return None;
        }
        let field = source.field(configuration, "enable_components")?;
        return source
            .literal_sequence(field.value)?
            .is_empty()
            .then_some(field.site);
    }
    let field = source.field(body, legacy)?;
    (source.string(field.value).as_deref() == Some("none")).then_some(field.site)
}

fn retained_standard_pool(source: &Source<'_>, body: Node<'_>) -> bool {
    if !["enable_autopilot", "remove_default_node_pool"]
        .into_iter()
        .all(|flag| omitted_or_boolean(source, body, flag, false))
    {
        return false;
    }
    let version = source
        .field(body, "min_master_version")
        .and_then(|field| source.string(field.value));
    if !version
        .as_deref()
        .and_then(gke_build_version)
        .is_some_and(|version| version >= (1, 36, 4, 1_469_000))
    {
        return true;
    }
    // This GKE release permits a Standard cluster without a default pool.
    // In the absence of both pool blocks, require a statically positive count.
    let pool_blocks_absent = ["node_config", "node_pool"].into_iter().all(|block| {
        source
            .complete_blocks(body, block)
            .is_some_and(|blocks| blocks.is_empty())
    });
    !pool_blocks_absent
        || source
            .field(body, "initial_node_count")
            .and_then(|field| source.unsigned_integer(field.value))
            .is_some_and(|count| count > 0)
}

fn gke_build_version(version: &str) -> Option<(u32, u32, u32, u32)> {
    let (release, build) = version.split_once("-gke.")?;
    let mut release = release.split('.');
    let major = release.next()?.parse().ok()?;
    let minor = release.next()?.parse().ok()?;
    let patch = release.next()?.parse().ok()?;
    if release.next().is_some() {
        return None;
    }
    Some((major, minor, patch, build.parse().ok()?))
}

fn omitted_or_boolean(source: &Source<'_>, body: Node<'_>, name: &str, expected: bool) -> bool {
    match source.field(body, name) {
        Some(field) => source.boolean(field.value) == Some(expected),
        None => !source.has_field(body, name),
    }
}

fn routes_based_network<'tree>(source: &Source<'_>, body: Node<'tree>) -> Option<Node<'tree>> {
    if nested_body(source, body, &["ip_allocation_policy"])?.is_some()
        || source.has_field(body, "use_ip_aliases")
    {
        return None;
    }
    let field = source.field(body, "networking_mode")?;
    (source.string(field.value).as_deref() == Some("ROUTES")).then_some(field.site)
}

fn disabled_binary_authorization<'tree>(
    source: &Source<'_>,
    resource: &Resource<'tree>,
) -> Option<Node<'tree>> {
    let legacy = "enable_binary_authorization";
    if let Some(configuration) = nested_body(source, resource.body, &["binary_authorization"])? {
        if source.has_field(resource.body, legacy) {
            return None;
        }
        let mode = source.field(configuration, "evaluation_mode")?;
        return (source.string(mode.value).as_deref() == Some("DISABLED")).then_some(mode.site);
    }
    omitted_or_false(source, resource.body, legacy, resource.name)
}

fn missing_metadata_server<'tree>(
    source: &Source<'_>,
    resource: &Resource<'tree>,
    cluster: bool,
) -> Option<Node<'tree>> {
    if cluster && !retained_standard_pool(source, resource.body) {
        return None;
    }
    if let Some(metadata) = nested_body(
        source,
        resource.body,
        &["node_config", "workload_metadata_config"],
    )? {
        return exposed_vm_metadata(source, metadata).map(|(_, field)| field.site);
    }
    // Standalone pools can inherit the setting from clusters outside this file.
    if cluster && nested_body(source, resource.body, &["workload_identity_config"])?.is_none() {
        return Some(resource.name);
    }
    None
}

fn missing_google_groups_rbac<'tree>(
    source: &Source<'_>,
    resource: &Resource<'tree>,
) -> Option<Node<'tree>> {
    let Some(config) = nested_body(source, resource.body, &["authenticator_groups_config"])? else {
        return Some(resource.name);
    };
    match source.field(config, "security_group") {
        Some(field) => (source.is_null(field.value)
            || source
                .string(field.value)
                .is_some_and(|group| group.trim().is_empty()))
        .then_some(field.site),
        None if !source.has_field(config, "security_group") => Some(resource.name),
        None => None,
    }
}
