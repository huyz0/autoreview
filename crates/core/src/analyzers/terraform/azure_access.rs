use autoreview_schema::AgentFinding;

use super::syntax::{Format, Resource, Source};
use super::{location, resource_finding, Rule, TOOL};

pub(in crate::analyzers) const AZURE_AKS_UNRESTRICTED_API: Rule = Rule {
    id: "terraform-azure-aks-unrestricted-api-server",
    category: "security",
    subcategory: "access-control.network",
    tool: TOOL,
    title: "Azure Kubernetes Service API server has unrestricted public network access",
    reference: "https://learn.microsoft.com/en-us/azure/aks/api-server-authorized-ip-ranges",
    enabled_by: "Terraform Azure Kubernetes Service cluster resources",
};

pub(in crate::analyzers) const AZURE_ROLE_ALL_MANAGEMENT_ACTIONS: Rule = Rule {
    id: "terraform-azure-custom-role-all-management-actions",
    subcategory: "access-control.authorization",
    title: "Azure custom role includes all management-plane actions",
    reference: "https://learn.microsoft.com/en-us/azure/role-based-access-control/custom-roles",
    enabled_by: "Terraform Azure custom role definitions",
    ..AZURE_AKS_UNRESTRICTED_API
};

pub(in crate::analyzers) const AZURE_VMSS_PASSWORD_AUTH: Rule = Rule {
    id: "terraform-azure-linux-scale-set-password-authentication",
    subcategory: "access-control.authentication",
    title: "Azure Linux scale set enables password authentication",
    reference: "https://learn.microsoft.com/en-us/azure/virtual-machines/linux/ssh-from-windows",
    enabled_by: "Terraform Azure Linux virtual machine scale sets",
    ..AZURE_AKS_UNRESTRICTED_API
};

pub(super) fn inspect(
    path: &str,
    source: &Source<'_>,
    kind: &str,
    resource: &Resource<'_>,
) -> Option<AgentFinding> {
    match kind {
        "azurerm_kubernetes_cluster" => unrestricted_aks(path, source, resource),
        "azurerm_role_definition" => wildcard_role(path, source, resource),
        "azurerm_linux_virtual_machine_scale_set" => {
            let field = source
                .field(resource.body, "disable_password_authentication")
                .filter(|field| source.coerced_boolean(field.value) == Some(false))?;
            Some(resource_finding(
                &AZURE_VMSS_PASSWORD_AUTH, path, resource, field.site,
                "disable_password_authentication = false",
                "This Linux scale set enables password-based sign-in. Use SSH keys and disable password authentication for the instances.",
            ))
        }
        _ => None,
    }
}

fn unrestricted_aks(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
) -> Option<AgentFinding> {
    let private = "private_cluster_enabled";
    let private_setting = source.field(resource.body, private);
    match private_setting {
        Some(field)
            if source.coerced_boolean(field.value) == Some(false)
                || source.is_null(field.value) => {}
        None if !source.has_field(resource.body, private) => {}
        _ => return None,
    }

    let profile = "api_server_access_profile";
    let current = "authorized_ip_ranges";
    let legacy = "api_server_authorized_ip_ranges";
    if !source.dynamic_blocks(resource.body, profile).is_empty() {
        return None;
    }
    let (body, key) = match source.blocks(resource.body, profile).as_slice() {
        [block] if source.has_field(*block, current) => {
            if source.has_field(resource.body, legacy) {
                return None;
            }
            (*block, current)
        }
        [_] => (resource.body, legacy),
        [] if matches!(source.format, Format::Hcl) || !source.has_block(resource.body, profile) => {
            (resource.body, legacy)
        }
        _ => return None,
    };
    let site = match source.field(body, key) {
        Some(field) => {
            if !source.is_null(field.value) {
                let ranges = source.literal_sequence(field.value)?;
                if !ranges.is_empty()
                    && !ranges
                        .into_iter()
                        .any(|range| source.string(range).as_deref() == Some("0.0.0.0/0"))
                {
                    return None;
                }
            }
            field.site
        }
        None if !source.has_field(body, key) => resource.site,
        None => return None,
    };
    let mut finding = resource_finding(
        &AZURE_AKS_UNRESTRICTED_API, path, resource, site,
        "AKS API server lacks a network allowlist",
        "This cluster declares a public API server with no effective authorized IP restriction in the configuration. Use a private cluster or limit authorized public IP ranges to the clients that need access.",
    );
    if let Some(field) = private_setting {
        finding
            .related_locations
            .get_or_insert_default()
            .push(location(path, field.site, private));
    }
    Some(finding)
}

fn wildcard_role(path: &str, source: &Source<'_>, resource: &Resource<'_>) -> Option<AgentFinding> {
    if !source
        .dynamic_blocks(resource.body, "permissions")
        .is_empty()
    {
        return None;
    }
    let permissions = source.block(resource.body, "permissions")?;
    let actions = source.field(permissions, "actions")?;
    let has_wildcard = source
        .literal_sequence(actions.value)?
        .into_iter()
        .any(|action| source.string(action).as_deref() == Some("*"));
    if !has_wildcard {
        return None;
    }
    match source.field(permissions, "not_actions") {
        Some(field)
            if source.is_null(field.value)
                || source
                    .literal_sequence(field.value)
                    .is_some_and(|v| v.is_empty()) => {}
        None if !source.has_field(permissions, "not_actions") => {}
        _ => return None,
    }
    Some(resource_finding(
        &AZURE_ROLE_ALL_MANAGEMENT_ACTIONS, path, resource, actions.site,
        "Custom role declares unrestricted management-plane actions",
        "This custom role definition includes every Azure management-plane action at its assignable scopes. List the specific actions the role needs. Permissions apply when the role is assigned.",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzers::terraform::run;

    #[test]
    fn checks_public_aks_allowlists_without_flagging_private_or_unknown_endpoints() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("aks.tf"),
            r#"resource "azurerm_kubernetes_cluster" "default" { name = "default" }
resource "azurerm_kubernetes_cluster" "empty" {
  api_server_access_profile { authorized_ip_ranges = toset([]) }
}
resource "azurerm_kubernetes_cluster" "public" {
  api_server_access_profile { authorized_ip_ranges = ["0.0.0.0/0"] }
}
resource "azurerm_kubernetes_cluster" "load_balancer" {
  api_server_access_profile { authorized_ip_ranges = ["0.0.0.0/32"] }
}
resource "azurerm_kubernetes_cluster" "legacy" {
  api_server_authorized_ip_ranges = ["198.51.100.0/24"]
}
resource "azurerm_kubernetes_cluster" "private" {
  private_cluster_enabled = true
}
resource "azurerm_kubernetes_cluster" "computed_ranges" {
  api_server_access_profile { authorized_ip_ranges = var.ranges }
}
resource "azurerm_kubernetes_cluster" "computed_endpoint" {
  private_cluster_enabled = var.private
}
"#,
        )
        .unwrap();
        let review = run(dir.path(), &["aks.tf".into()], |_| true).unwrap();
        assert!(review.coverage.is_empty());
        assert!(review
            .findings
            .iter()
            .all(|item| item.source.rule_id.as_deref() == Some(AZURE_AKS_UNRESTRICTED_API.id)));
        assert_eq!(
            review
                .findings
                .iter()
                .map(|item| item.location.range.start_line)
                .collect::<Vec<_>>(),
            [1, 3, 6]
        );
    }

    #[test]
    fn checks_literal_password_opt_in_and_roles_without_action_exclusions() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("access.tf.json"),
            r#"{"resource": {
  "azurerm_role_definition": {
    "wide": {"permissions": [{"actions": ["*"], "not_actions": []}]},
    "excluded": {"permissions": {"actions": ["*"], "not_actions": ["Microsoft.Authorization/*"]}},
    "unknown": {"permissions": {"actions": ["*"], "not_actions": "${var.exclusions}"}},
    "data": {"permissions": {"data_actions": ["*"]}}
  },
  "azurerm_linux_virtual_machine_scale_set": {
    "password": {"disable_password_authentication": "false"},
    "ssh": {"disable_password_authentication": true},
    "default": {"name": "default"}
  }
}}"#,
        )
        .unwrap();
        let review = run(dir.path(), &["access.tf.json".into()], |_| true).unwrap();
        assert!(review.coverage.is_empty());
        assert_eq!(
            review
                .findings
                .iter()
                .filter_map(|item| item.source.rule_id.as_deref())
                .collect::<Vec<_>>(),
            [
                AZURE_ROLE_ALL_MANAGEMENT_ACTIONS.id,
                AZURE_VMSS_PASSWORD_AUTH.id
            ]
        );
    }
}
