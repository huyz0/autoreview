use autoreview_schema::{artifact_config::GkeOperationCheck, AgentFinding};
use tree_sitter::Node;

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

pub(super) fn inspect<'tree>(
    path: &str,
    source: &Source<'_>,
    kind: &str,
    resource: &Resource<'tree>,
    check: GkeOperationCheck,
) -> Option<AgentFinding> {
    let cluster = kind == "google_container_cluster";
    let (site, setting, message) = match check {
        GkeOperationCheck::NodeAutoRepair | GkeOperationCheck::NodeAutoUpgrade if !cluster => {
            let (setting, message) = if check == GkeOperationCheck::NodeAutoRepair {
                (
                    "auto_repair",
                    "Keep GKE node pool automatic repair enabled.",
                )
            } else {
                (
                    "auto_upgrade",
                    "Keep GKE node pool automatic upgrades enabled.",
                )
            };
            let body = nested_body(source, resource.body, &["management"])??;
            let field = source.field(body, setting)?;
            if source.boolean(field.value) != Some(false) {
                return None;
            }
            (field.site, setting, message)
        }
        GkeOperationCheck::CosNodes if !cluster => {
            let body = nested_body(source, resource.body, &["node_config"])??;
            let field = source.field(body, "image_type")?;
            if matches!(
                source.string(field.value)?.as_str(),
                "COS" | "COS_CONTAINERD"
            ) {
                return None;
            }
            (
                field.site,
                "image_type",
                "Use a Container-Optimized OS image for this GKE node pool.",
            )
        }
        GkeOperationCheck::ResourceLabels if cluster => (
            missing_resource_labels(source, resource)?,
            "resource_labels",
            "Declare the cluster labels required by repository policy.",
        ),
        GkeOperationCheck::SecureBoot => (
            disabled_secure_boot(source, resource, cluster)?,
            "node_config.shielded_instance_config.enable_secure_boot",
            "Enable Secure Boot for this GKE node configuration.",
        ),
        GkeOperationCheck::ClusterLogging if cluster => (
            disabled_observability(source, resource.body, "logging_service", "logging_config")?,
            "logging_service / logging_config",
            "Enable logging components for this GKE cluster.",
        ),
        GkeOperationCheck::ClusterMonitoring if cluster => (
            disabled_observability(
                source,
                resource.body,
                "monitoring_service",
                "monitoring_config",
            )?,
            "monitoring_service / monitoring_config",
            "Enable monitoring components for this GKE cluster.",
        ),
        GkeOperationCheck::VpcNativeNetworking if cluster => (
            routes_based_network(source, resource.body)?,
            "networking_mode",
            "Use VPC-native networking for this GKE cluster.",
        ),
        GkeOperationCheck::BinaryAuthorization if cluster => (
            disabled_binary_authorization(source, resource)?,
            "binary_authorization",
            "Enable Binary Authorization enforcement for this GKE cluster.",
        ),
        GkeOperationCheck::MetadataServer => (
            missing_metadata_server(source, resource, cluster)?,
            "node_config.workload_metadata_config",
            "Configure Workload Identity Federation and use the GKE metadata server.",
        ),
        GkeOperationCheck::GoogleGroupsRbac if cluster => (
            missing_google_groups_rbac(source, resource)?,
            "authenticator_groups_config.security_group",
            "Declare the Google Groups security group for this GKE cluster.",
        ),
        _ => return None,
    };
    Some(resource_finding(
        &RULE, path, resource, site, setting, message,
    ))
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
    ["enable_autopilot", "remove_default_node_pool"]
        .into_iter()
        .all(|flag| omitted_or_boolean(source, body, flag, false))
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
        let field = if source.has_field(metadata, "mode") {
            source.field(metadata, "mode")?
        } else {
            source.field(metadata, "node_metadata")?
        };
        return matches!(
            source.string(field.value)?.as_str(),
            "GCE_METADATA" | "EXPOSE"
        )
        .then_some(field.site);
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
