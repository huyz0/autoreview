use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::syntax::{Resource, Source};
use super::{Rule, TOOL, resource_finding};

pub(super) const CLASSIC: &str = "azurerm_service_fabric_cluster";

pub(in crate::analyzers) const TRANSPORT_RULE: Rule = Rule {
    id: "terraform-azure-service-fabric-weak-cluster-protection",
    category: "security",
    subcategory: "transport.tls",
    tool: TOOL,
    title: "Azure Service Fabric cluster declares weak node-to-node protection",
    reference: "https://azure.github.io/PSRule.Rules.Azure/en/rules/Azure.ServiceFabric.ProtectionLevel/",
    enabled_by: "Terraform Azure Service Fabric classic cluster resources",
};

pub(super) fn inspect_transport(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
) -> Option<AgentFinding> {
    let body = classic_body(source, resource)?;
    if !has_cluster_certificate(source, body)? || !has_multiple_nodes(source, body)? {
        return None;
    }
    let security = security_section(source, body)?;
    let parameters = source.field(security, "parameters")?.value;
    let mut protection = None;
    for field in source.map_fields(parameters) {
        let key = source.key_name(field.key)?;
        let value = source.string(field.value)?;
        if key.eq_ignore_ascii_case("ClusterProtectionLevel") {
            if key != "ClusterProtectionLevel" || protection.replace((field.site, value)).is_some()
            {
                return None;
            }
        } else if key.eq_ignore_ascii_case("ClusterCredentialType") {
            if key != "ClusterCredentialType" || value != "X509" {
                return None;
            }
        } else if matches!(key.as_str(), "name" | "value") {
            // ARM settings are name/value entries, while AzureRM requires a parameter map.
            return None;
        }
    }
    let (site, value) = protection?;
    let snippet = match value.as_str() {
        "Sign" => "ClusterProtectionLevel = Sign",
        "None" => "ClusterProtectionLevel = None",
        _ => return None,
    };
    Some(resource_finding(
        &TRANSPORT_RULE,
        path,
        resource,
        site,
        snippet,
        "Set Security.ClusterProtectionLevel to EncryptAndSign to encrypt and sign traffic between the cluster nodes.",
    ))
}

pub(super) fn missing_entra<'tree>(
    source: &Source<'_>,
    resource: &Resource<'tree>,
) -> Option<Node<'tree>> {
    let body = classic_body(source, resource)?;
    if !known_https_endpoint(source, body)?
        || !has_cluster_certificate(source, body)?
        || !complete_blocks(source, body, "azure_active_directory")?.is_empty()
    {
        return None;
    }
    let thumbprints = complete_blocks(source, body, "client_certificate_thumbprint")?;
    let common_names = complete_blocks(source, body, "client_certificate_common_name")?;
    let configured = !thumbprints.is_empty() || !common_names.is_empty();
    let definite = thumbprints
        .into_iter()
        .map(|block| (block, "thumbprint"))
        .chain(common_names.into_iter().map(|block| (block, "common_name")))
        .all(|(block, name)| {
            configured_string(source, block, name)
                && source
                    .field(block, "is_admin")
                    .and_then(|field| source.boolean(field.value))
                    .is_some()
        });
    (configured && definite).then_some(resource.name)
}

fn classic_body<'tree>(source: &Source<'_>, resource: &Resource<'tree>) -> Option<Node<'tree>> {
    let body = resource.body;
    (source.key_name(resource.kind).as_deref() == Some(CLASSIC)
        && !source.has_field(body, "count")
        && !source.has_field(body, "for_each"))
    .then_some(body)
}

fn has_cluster_certificate(source: &Source<'_>, body: Node<'_>) -> Option<bool> {
    let certificate = complete_blocks(source, body, "certificate")?;
    let certificate_names = complete_blocks(source, body, "certificate_common_names")?;
    match (certificate.as_slice(), certificate_names.as_slice()) {
        ([block], []) => Some(
            configured_string(source, *block, "thumbprint")
                && configured_string(source, *block, "x509_store_name"),
        ),
        ([], [block]) => {
            let names = complete_blocks(source, *block, "common_names")?;
            Some(
                configured_string(source, *block, "x509_store_name")
                    && !names.is_empty()
                    && names
                        .into_iter()
                        .all(|name| configured_string(source, name, "certificate_common_name")),
            )
        }
        _ => None,
    }
}

fn has_multiple_nodes(source: &Source<'_>, body: Node<'_>) -> Option<bool> {
    let mut primary_count = None;
    for node_type in complete_blocks(source, body, "node_type")? {
        if source.boolean(source.field(node_type, "is_primary")?.value)? {
            let count =
                source.unsigned_integer(source.field(node_type, "instance_count")?.value)?;
            if primary_count.replace(count).is_some() {
                return None;
            }
        }
    }
    primary_count.map(|count| count > 1)
}

fn security_section<'tree>(source: &Source<'_>, body: Node<'tree>) -> Option<Node<'tree>> {
    let mut security = None;
    for block in complete_blocks(source, body, "fabric_settings")? {
        let name = source.string(source.field(block, "name")?.value)?;
        if name.eq_ignore_ascii_case("Security")
            && (name != "Security" || security.replace(block).is_some())
        {
            return None;
        }
    }
    security
}

fn known_https_endpoint(source: &Source<'_>, body: Node<'_>) -> Option<bool> {
    let endpoint = source.string(source.field(body, "management_endpoint")?.value)?;
    let host = endpoint.strip_prefix("https://")?.split('/').next()?;
    Some(!host.is_empty())
}

fn configured_string(source: &Source<'_>, body: Node<'_>, name: &str) -> bool {
    source
        .field(body, name)
        .is_some_and(|field| source.could_be_nonempty_string(field.value))
}

fn complete_blocks<'tree>(
    source: &Source<'_>,
    body: Node<'tree>,
    name: &str,
) -> Option<Vec<Node<'tree>>> {
    // Require agreement for HCL blocks whose labels or missing bodies make them ambiguous.
    let blocks = source.complete_blocks(body, name)?;
    (source.blocks(body, name).len() == blocks.len()).then_some(blocks)
}
