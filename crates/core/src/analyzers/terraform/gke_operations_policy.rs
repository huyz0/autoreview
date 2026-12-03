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
    if cluster {
        for (name, supported) in [
            ("enable_autopilot", false),
            ("remove_default_node_pool", false),
            ("enable_shielded_nodes", true),
        ] {
            match source.field(resource.body, name) {
                Some(field) if source.boolean(field.value) == Some(supported) => {}
                None if !source.has_field(resource.body, name) => {}
                _ => return None,
            }
        }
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
