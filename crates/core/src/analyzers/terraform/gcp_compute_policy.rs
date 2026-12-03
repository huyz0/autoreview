use std::collections::HashSet;

use autoreview_schema::{artifact_config::GcpComputeCheck, AgentFinding};
use tree_sitter::Node;

use super::gcp_hardening::metadata_boolean;
use super::resource_policy::AWS_RDS_MULTI_AZ;
use super::syntax::{Resource, Source};
use super::{resource_finding, Rule};

pub(in crate::analyzers) const RULE: Rule = Rule {
    id: "terraform-gcp-compute-requirements",
    subcategory: "configuration.cloud-policy",
    title: "Compute Engine resource does not meet the repository policy",
    reference: "https://registry.terraform.io/providers/hashicorp/google/latest/docs/resources/compute_instance",
    enabled_by: "artifactChecks.terraformPolicies.gcpComputeRequirements",
    ..AWS_RDS_MULTI_AZ
};

const OS_LOGIN: &str = "enable-oslogin";

fn compute_instance(kind: &str) -> bool {
    matches!(
        kind,
        "google_compute_instance"
            | "google_compute_instance_from_template"
            | "google_compute_instance_template"
            | "google_compute_region_instance_template"
    )
}

pub(super) fn supports(kind: &str) -> bool {
    compute_instance(kind)
        || matches!(
            kind,
            "google_compute_project_metadata" | "google_compute_project_metadata_item"
        )
}

pub(super) fn inspect(
    path: &str,
    source: &Source<'_>,
    kind: &str,
    resource: &Resource<'_>,
    check: GcpComputeCheck,
    findings: &mut Vec<AgentFinding>,
) {
    match check {
        GcpComputeCheck::DisableIpForwarding if compute_instance(kind) => {
            if let Some(field) = source
                .field(resource.body, "can_ip_forward")
                .filter(|field| source.boolean(field.value) == Some(true))
            {
                findings.push(resource_finding(
                    &RULE,
                    path,
                    resource,
                    field.site,
                    "can_ip_forward",
                    "Disable IP forwarding on Compute Engine resources outside approved routing roles.",
                ));
            }
        }
        GcpComputeCheck::NoExternalIp if compute_instance(kind) => {
            inspect_external_ip(path, source, resource, findings);
        }
        GcpComputeCheck::ProjectOsLogin => {
            if let Some(site) = project_login_site(source, kind, resource) {
                findings.push(resource_finding(
                    &RULE,
                    path,
                    resource,
                    site,
                    OS_LOGIN,
                    "Enable OS Login in this project-level metadata declaration.",
                ));
            }
        }
        _ => {}
    }
}

fn inspect_external_ip(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
    findings: &mut Vec<AgentFinding>,
) {
    let Some(interfaces) = source.complete_blocks(resource.body, "network_interface") else {
        return;
    };
    for interface in interfaces {
        for setting in ["access_config", "ipv6_access_config"] {
            let Some(blocks) = source.complete_blocks(interface, setting) else {
                continue;
            };
            for block in blocks {
                let site = block
                    .parent()
                    .filter(|parent| block.kind() == "body" && parent.kind() == "block")
                    .unwrap_or(block);
                findings.push(resource_finding(
                    &RULE,
                    path,
                    resource,
                    site,
                    setting,
                    "Remove this external IP configuration from the scoped Compute Engine network interface.",
                ));
            }
        }
    }
}

fn project_login_site<'tree>(
    source: &Source<'_>,
    kind: &str,
    resource: &Resource<'tree>,
) -> Option<Node<'tree>> {
    match kind {
        "google_compute_project_metadata" => {
            let metadata = source.field(resource.body, "metadata")?;
            if !source.is_object(metadata.value) {
                return None;
            }
            let mut names = HashSet::new();
            let mut login = None;
            for field in source.map_fields(metadata.value) {
                let key = source.key_name(field.key)?;
                if key == OS_LOGIN {
                    login = Some(field);
                }
                if !names.insert(key) {
                    return None;
                }
            }
            match login {
                Some(field) if metadata_boolean(source, field.value) == Some(false) => {
                    Some(field.site)
                }
                None => Some(metadata.site),
                _ => None,
            }
        }
        "google_compute_project_metadata_item" => {
            let key = source.field(resource.body, "key")?;
            if source.string(key.value).as_deref() != Some(OS_LOGIN) {
                return None;
            }
            let value = source.field(resource.body, "value")?;
            (metadata_boolean(source, value.value) == Some(false)).then_some(value.site)
        }
        _ => None,
    }
}
