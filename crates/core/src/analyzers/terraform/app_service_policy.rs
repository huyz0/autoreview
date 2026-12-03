use autoreview_schema::{artifact_config::AzureAppServiceCheck, AgentFinding};
use tree_sitter::Node;

use super::resource_policy::{nested_body, omitted_or_false, AWS_RDS_MULTI_AZ};
use super::syntax::{Resource, Source};
use super::{resource_finding, Rule};

pub(in crate::analyzers) const RULE: Rule = Rule {
    id: "terraform-azure-app-service-requirements",
    subcategory: "configuration.cloud-policy",
    title: "Repository policy requires an Azure App Service setting",
    reference: "https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/linux_web_app",
    enabled_by: "artifactChecks.terraformPolicies.azureAppServiceRequirements",
    ..AWS_RDS_MULTI_AZ
};

pub(super) fn supports(kind: &str) -> bool {
    matches!(
        kind,
        "azurerm_app_service"
            | "azurerm_app_service_slot"
            | "azurerm_function_app"
            | "azurerm_function_app_slot"
            | "azurerm_windows_web_app"
            | "azurerm_windows_web_app_slot"
            | "azurerm_linux_web_app"
            | "azurerm_linux_web_app_slot"
            | "azurerm_windows_function_app"
            | "azurerm_windows_function_app_slot"
            | "azurerm_linux_function_app"
            | "azurerm_linux_function_app_slot"
            | "azurerm_function_app_flex_consumption"
    )
}

pub(super) fn inspect<'tree>(
    path: &str,
    source: &Source<'_>,
    kind: &str,
    resource: &Resource<'tree>,
    check: AzureAppServiceCheck,
) -> Option<AgentFinding> {
    let (site, setting, message) = match check {
        AzureAppServiceCheck::Http2 => (
            match nested_body(source, resource.body, &["site_config"])? {
                Some(site) => omitted_or_false(source, site, "http2_enabled", resource.name)?,
                None => resource.name,
            },
            "site_config.http2_enabled",
            "Enable HTTP/2 in the App Service site configuration.",
        ),
        AzureAppServiceCheck::ClientCertificate => {
            let (site, setting) = certificate_requirement(source, kind, resource)?;
            (
                site,
                setting,
                "Require a client certificate for the App Service endpoint.",
            )
        }
        AzureAppServiceCheck::ManagedIdentity => (
            missing_identity(source, resource, false)?,
            "identity.type",
            "Declare the managed identity required for this App Service resource.",
        ),
        AzureAppServiceCheck::PlatformAuthentication => (
            disabled_authentication(source, resource)?,
            "auth_settings / auth_settings_v2",
            "Enable the Azure App Service platform authentication feature.",
        ),
        AzureAppServiceCheck::SystemAssignedIdentity => (
            missing_identity(source, resource, true)?,
            "identity.type",
            "Enable a system-assigned managed identity for this App Service resource.",
        ),
        AzureAppServiceCheck::RestrictedCorsOrigins => (
            wildcard_origins(source, resource)?,
            "site_config.cors.allowed_origins",
            "Use explicit trusted origins for this App Service CORS configuration.",
        ),
    };
    Some(resource_finding(
        &RULE, path, resource, site, setting, message,
    ))
}

fn certificate_requirement<'tree>(
    source: &Source<'_>,
    kind: &str,
    resource: &Resource<'tree>,
) -> Option<(Node<'tree>, &'static str)> {
    let (enabled, mode, omitted_mode_requires_certificate) = match kind {
        "azurerm_app_service_slot" | "azurerm_function_app_slot" => return None,
        "azurerm_function_app" => (None, "client_cert_mode", false),
        // Old App Service mode is computed when omitted. Do not infer its value.
        "azurerm_app_service" => (Some("client_cert_enabled"), "client_cert_mode", true),
        kind if kind.contains("function_app") => (
            Some("client_certificate_enabled"),
            "client_certificate_mode",
            false,
        ),
        _ => (
            Some("client_certificate_enabled"),
            "client_certificate_mode",
            true,
        ),
    };
    if let Some(setting) = enabled {
        if let Some(site) = omitted_or_false(source, resource.body, setting, resource.name) {
            return Some((site, setting));
        }
        let flag = source.field(resource.body, setting)?;
        if source.boolean(flag.value) != Some(true) {
            return None;
        }
    }
    match source.field(resource.body, mode) {
        Some(field) => {
            let value = source.string(field.value)?;
            matches!(
                value.as_str(),
                "Optional" | "OptionalInteractiveUser" | "OptionalInteractive" | ""
            )
            .then_some((field.site, mode))
        }
        None if !omitted_mode_requires_certificate && !source.has_field(resource.body, mode) => {
            Some((resource.name, mode))
        }
        _ => None,
    }
}

fn missing_identity<'tree>(
    source: &Source<'_>,
    resource: &Resource<'tree>,
    require_system_assigned: bool,
) -> Option<Node<'tree>> {
    let Some(identity) = nested_body(source, resource.body, &["identity"])? else {
        return Some(resource.name);
    };
    match source.field(identity, "type") {
        Some(field) => {
            let kind = source.string(field.value)?;
            (kind == "None" || (require_system_assigned && kind == "UserAssigned"))
                .then_some(field.site)
        }
        None if !source.has_field(identity, "type") => Some(resource.name),
        _ => None,
    }
}

fn wildcard_origins<'tree>(source: &Source<'_>, resource: &Resource<'tree>) -> Option<Node<'tree>> {
    let cors = nested_body(source, resource.body, &["site_config", "cors"])??;
    let origins = source.field(cors, "allowed_origins")?;
    source
        .literal_sequence(origins.value)?
        .into_iter()
        .any(|value| source.string(value).as_deref() == Some("*"))
        .then_some(origins.site)
}

fn disabled_authentication<'tree>(
    source: &Source<'_>,
    resource: &Resource<'tree>,
) -> Option<Node<'tree>> {
    let mut disabled = None;
    for (block, field) in [
        ("auth_settings", "enabled"),
        ("auth_settings_v2", "auth_enabled"),
    ] {
        let Some(body) = nested_body(source, resource.body, &[block])? else {
            continue;
        };
        match source.field(body, field) {
            Some(setting) if source.boolean(setting.value) == Some(false) => {
                disabled = Some(setting.site);
            }
            Some(_) => return None,
            None if source.has_field(body, field) => return None,
            None => {}
        }
    }
    Some(disabled.unwrap_or(resource.name))
}
