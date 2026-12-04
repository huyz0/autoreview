use autoreview_schema::{AgentFinding, artifact_config::AzureDeploymentCheck};
use tree_sitter::Node;

use super::resource_policy::{AWS_RDS_MULTI_AZ, nested_body, omitted_or_false};
use super::syntax::{Resource, Source};
use super::{Rule, azure_service_fabric, resource_finding};

pub(in crate::analyzers) const RULE: Rule = Rule {
    id: "terraform-azure-deployment-requirements",
    subcategory: "configuration.cloud-policy",
    title: "Repository policy requires an Azure deployment setting",
    reference: "https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs",
    enabled_by: "artifactChecks.terraformPolicies.azureDeploymentRequirements",
    ..AWS_RDS_MULTI_AZ
};

pub(super) fn supports(kind: &str) -> bool {
    matches!(
        kind,
        "azurerm_kubernetes_cluster"
            | "azurerm_managed_disk"
            | "azurerm_kusto_cluster"
            | "azurerm_virtual_machine_scale_set"
            | "azurerm_windows_virtual_machine_scale_set"
            | "azurerm_linux_virtual_machine_scale_set"
            | "azurerm_synapse_workspace"
            | "azurerm_network_interface"
            | "azurerm_container_group"
            | "azurerm_api_management"
            | "azurerm_automation_variable_string"
            | "azurerm_automation_variable_datetime"
            | "azurerm_automation_variable_int"
            | "azurerm_linux_virtual_machine"
            | "azurerm_windows_virtual_machine"
            | azure_service_fabric::CLASSIC
    )
}

pub(super) fn inspect<'tree>(
    path: &str,
    source: &Source<'_>,
    kind: &str,
    resource: &Resource<'tree>,
    check: AzureDeploymentCheck,
) -> Option<AgentFinding> {
    use AzureDeploymentCheck::{
        AksPolicy, ApiManagementClassicVnetInjection, AutomationVariableEncryption, ContainerGroupPrivateNetwork,
        DataExplorerDiskEncryption, DataExplorerDoubleEncryption, DisableNicForwarding,
        DisableVmExtensionOperations, DiskEncryptionSet, ServiceFabricEntraAuthentication, SynapseManagedNetwork,
        VmssAutomaticImageUpgrade, VmssHostEncryption,
    };

    let (site, setting, message) = match (check, kind) {
        (AksPolicy, "azurerm_kubernetes_cluster") => (
            missing_aks_policy(source, resource)?,
            "azure_policy_enabled",
            "Enable the Azure Policy add-on for this AKS cluster.",
        ),
        (DiskEncryptionSet, "azurerm_kubernetes_cluster" | "azurerm_managed_disk") => (
            missing_disk_encryption_set(source, resource)?,
            "disk_encryption_set_id",
            "Declare the disk encryption set required for this Azure resource.",
        ),
        (DataExplorerDiskEncryption, "azurerm_kusto_cluster") => {
            let (site, field) = switch_requirement(
                source,
                resource.body,
                ["disk_encryption_enabled", "enable_disk_encryption"],
                resource.name,
                true,
            )?;
            (
                site,
                field,
                "Explicitly enable disk encryption for this Azure Data Explorer cluster.",
            )
        }
        (DataExplorerDoubleEncryption, "azurerm_kusto_cluster") => (
            omitted_or_false(
                source,
                resource.body,
                "double_encryption_enabled",
                resource.name,
            )?,
            "double_encryption_enabled",
            "Enable double encryption for this Azure Data Explorer cluster.",
        ),
        (
            VmssHostEncryption,
            "azurerm_windows_virtual_machine_scale_set" | "azurerm_linux_virtual_machine_scale_set",
        ) => (
            omitted_or_false(
                source,
                resource.body,
                "encryption_at_host_enabled",
                resource.name,
            )?,
            "encryption_at_host_enabled",
            "Enable encryption at host for this virtual machine scale set.",
        ),
        (VmssAutomaticImageUpgrade, "azurerm_virtual_machine_scale_set") => (
            omitted_or_false(source, resource.body, "automatic_os_upgrade", resource.name)?,
            "automatic_os_upgrade",
            "Enable automatic OS image upgrades for this virtual machine scale set.",
        ),
        (
            VmssAutomaticImageUpgrade,
            "azurerm_windows_virtual_machine_scale_set" | "azurerm_linux_virtual_machine_scale_set",
        ) => {
            let (site, field) =
                match nested_body(source, resource.body, &["automatic_os_upgrade_policy"])? {
                    Some(body) => switch_requirement(
                        source,
                        body,
                        [
                            "automatic_os_upgrade_enabled",
                            "enable_automatic_os_upgrade",
                        ],
                        resource.name,
                        true,
                    )?,
                    None => (resource.name, "automatic_os_upgrade_policy"),
                };
            (
                site,
                field,
                "Enable automatic OS image upgrades for this virtual machine scale set.",
            )
        }
        (SynapseManagedNetwork, "azurerm_synapse_workspace") => (
            omitted_or_false(
                source,
                resource.body,
                "managed_virtual_network_enabled",
                resource.name,
            )?,
            "managed_virtual_network_enabled",
            "Enable the managed virtual network for this Azure Synapse workspace.",
        ),
        (DisableNicForwarding, "azurerm_network_interface") => {
            let (site, field) = switch_requirement(
                source,
                resource.body,
                ["ip_forwarding_enabled", "enable_ip_forwarding"],
                resource.name,
                false,
            )?;
            (
                site,
                field,
                "Disable IP forwarding for this Azure network interface.",
            )
        }
        (ContainerGroupPrivateNetwork, "azurerm_container_group") => (
            public_container_group(source, resource)?,
            "ip_address_type",
            "This Container Group uses public ingress. Use a private IP and an appropriate delegated subnet, or disable inbound IP access if the workload needs none.",
        ),
        (ApiManagementClassicVnetInjection, "azurerm_api_management") => (
            classic_api_management_without_injection(source, resource)?,
            "virtual_network_type",
            "This classic API Management deployment supports virtual network injection. Select the approved Internal or External mode and configure its subnet.",
        ),
        (
            AutomationVariableEncryption,
            "azurerm_automation_variable_string"
            | "azurerm_automation_variable_datetime"
            | "azurerm_automation_variable_int",
        ) => (
            omitted_or_false(source, resource.body, "encrypted", resource.name)?,
            "encrypted",
            "Declare this Automation variable as encrypted. Changing an existing variable's encryption setting can require replacing it.",
        ),
        (ServiceFabricEntraAuthentication, azure_service_fabric::CLASSIC) => (
            azure_service_fabric::missing_entra(source, resource)?,
            "azure_active_directory",
            "Configure the tenant and application identities for Microsoft Entra client authentication on this classic cluster.",
        ),
        (DisableVmExtensionOperations, "azurerm_linux_virtual_machine" | "azurerm_windows_virtual_machine") => (
            allows_vm_extension_operations(source, resource)?,
            "allow_extension_operations",
            "Set allow_extension_operations to false for this selected extension-free VM role.",
        ),
        _ => return None,
    };
    Some(resource_finding(
        &RULE, path, resource, site, setting, message,
    ))
}

fn allows_vm_extension_operations<'tree>(
    source: &Source<'_>,
    resource: &Resource<'tree>,
) -> Option<Node<'tree>> {
    let body = resource.body;
    if !missing_or_null(source, body, "os_managed_disk_id")
        || !source.could_be_nonempty_string(source.field(body, "admin_username")?.value)
        || nested_body(source, body, &["os_disk"])?.is_none()
    {
        return None;
    }
    if !missing_or_null(source, body, "provision_vm_agent")
        && source.boolean(source.field(body, "provision_vm_agent")?.value) != Some(true)
    {
        return None;
    }
    let field = "allow_extension_operations";
    if missing_or_null(source, body, field) {
        return Some(resource.name);
    }
    let declared = source.field(body, field)?;
    (source.boolean(declared.value) == Some(true)).then_some(declared.site)
}

fn public_container_group<'tree>(
    source: &Source<'_>,
    resource: &Resource<'tree>,
) -> Option<Node<'tree>> {
    let body = resource.body;
    if source.has_field(body, "network_profile_id") || !missing_or_null(source, body, "subnet_ids")
    {
        return None;
    }
    literal_or_default(source, body, "ip_address_type", "Public").then_some(resource.name)
}

fn classic_api_management_without_injection<'tree>(
    source: &Source<'_>,
    resource: &Resource<'tree>,
) -> Option<Node<'tree>> {
    let body = resource.body;
    let sku = source.string(source.field(body, "sku_name")?.value)?;
    let (tier, capacity) = sku.split_once('_')?;
    if !matches!(tier, "Developer" | "Premium")
        || !capacity.parse::<u32>().is_ok_and(|count| count > 0)
        || nested_body(source, body, &["virtual_network_configuration"])?.is_some()
    {
        return None;
    }
    literal_or_default(source, body, "virtual_network_type", "None").then_some(resource.name)
}

fn literal_or_default(source: &Source<'_>, body: Node<'_>, field: &str, expected: &str) -> bool {
    match source.field(body, field) {
        Some(setting) => {
            source.is_null(setting.value)
                || source.string(setting.value).as_deref() == Some(expected)
        }
        None => !source.has_field(body, field),
    }
}

fn missing_or_null(source: &Source<'_>, body: Node<'_>, field: &str) -> bool {
    match source.field(body, field) {
        Some(setting) => source.is_null(setting.value),
        None => !source.has_field(body, field),
    }
}

fn missing_aks_policy<'tree>(
    source: &Source<'_>,
    resource: &Resource<'tree>,
) -> Option<Node<'tree>> {
    let nested = nested_body(source, resource.body, &["addon_profile", "azure_policy"])?;
    if source.has_field(resource.body, "azure_policy_enabled") {
        if nested.is_some() {
            return None;
        }
        return omitted_or_false(source, resource.body, "azure_policy_enabled", resource.name);
    }
    match nested {
        Some(policy) => omitted_or_false(source, policy, "enabled", resource.name),
        None => Some(resource.name),
    }
}

fn missing_disk_encryption_set<'tree>(
    source: &Source<'_>,
    resource: &Resource<'tree>,
) -> Option<Node<'tree>> {
    let name = "disk_encryption_set_id";
    match source.field(resource.body, name) {
        Some(field)
            if source.is_null(field.value)
                || source
                    .string(field.value)
                    .is_some_and(|value| value.trim().is_empty()) =>
        {
            Some(field.site)
        }
        None if !source.has_field(resource.body, name) => Some(resource.name),
        _ => None,
    }
}

fn switch_requirement<'tree>(
    source: &Source<'_>,
    body: Node<'tree>,
    names: [&'static str; 2],
    omitted_site: Node<'tree>,
    wanted: bool,
) -> Option<(Node<'tree>, &'static str)> {
    let mut present = names
        .into_iter()
        .filter(|name| source.has_field(body, name));
    let Some(name) = present.next() else {
        return wanted.then_some((omitted_site, names[0]));
    };
    if present.next().is_some() {
        return None;
    }
    let field = source.field(body, name)?;
    (source.boolean(field.value)? != wanted).then_some((field.site, name))
}
