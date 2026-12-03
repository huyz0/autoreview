use autoreview_schema::{artifact_config::AzureKeyVaultCheck as Check, AgentFinding};
use tree_sitter::Node;

use super::resource_policy::AWS_RDS_MULTI_AZ;
use super::syntax::{Resource, Source};
use super::{resource_finding, Rule};

pub(in crate::analyzers) const RULE: Rule = Rule {
    id: "terraform-azure-key-vault-requirements",
    subcategory: "configuration.cloud-policy",
    title: "Azure Key Vault object violates a repository requirement",
    reference: "https://learn.microsoft.com/en-us/azure/key-vault/general/overview",
    enabled_by: "artifactChecks.terraformPolicies.azureKeyVaultRequirements",
    ..AWS_RDS_MULTI_AZ
};

const KEY: &str = "azurerm_key_vault_key";
const SECRET: &str = "azurerm_key_vault_secret";

pub(super) fn supports(kind: &str) -> bool {
    matches!(kind, KEY | SECRET)
}

pub(super) fn inspect<'tree>(
    path: &str,
    source: &Source<'_>,
    kind: &str,
    resource: &Resource<'tree>,
    check: Check,
) -> Option<AgentFinding> {
    let (setting, message) = match (kind, check) {
        (SECRET, Check::SecretContentType) => (
            "content_type",
            "Declare a content type for this Key Vault secret.",
        ),
        (SECRET, Check::SecretExpiration) => (
            "expiration_date",
            "Declare the expiration date for this Key Vault secret version.",
        ),
        (KEY, Check::KeyExpiration) => (
            "expiration_date",
            "Declare the expiration date for this Key Vault key version.",
        ),
        (KEY, Check::HardwareBackedKey) => (
            "key_type",
            "Use an HSM-backed key type for this Key Vault key. Plan migration before replacing an existing key.",
        ),
        _ => return None,
    };
    let site = if check == Check::HardwareBackedKey {
        let field = source.field(resource.body, setting)?;
        let key_type = source.string(field.value)?;
        matches!(key_type.as_str(), "EC" | "RSA").then_some(field.site)?
    } else {
        missing_text(source, resource, setting)?
    };
    Some(resource_finding(
        &RULE, path, resource, site, setting, message,
    ))
}

fn missing_text<'tree>(
    source: &Source<'_>,
    resource: &Resource<'tree>,
    setting: &str,
) -> Option<Node<'tree>> {
    match source.field(resource.body, setting) {
        Some(field) => (source.is_null(field.value)
            || source
                .string(field.value)
                .is_some_and(|value| value.trim().is_empty()))
        .then_some(field.site),
        None if !source.has_field(resource.body, setting) => Some(resource.name),
        None => None,
    }
}
