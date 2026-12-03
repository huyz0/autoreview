use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::syntax::{Resource, Source};
use super::{location, resource_finding, Rule, TOOL};

pub(in crate::analyzers) const AZURE_COSMOSDB_UNRESTRICTED_PUBLIC_ACCESS: Rule = Rule {
    id: "terraform-azure-cosmosdb-unrestricted-public-access",
    category: "security",
    subcategory: "access-control.network",
    tool: TOOL,
    title: "Azure Cosmos DB public endpoint lacks network restrictions",
    reference: "https://learn.microsoft.com/en-us/azure/cosmos-db/how-to-configure-firewall",
    enabled_by: "Terraform Azure Cosmos DB accounts",
};

pub(in crate::analyzers) const AZURE_COSMOSDB_KEY_METADATA_WRITES: Rule = Rule {
    id: "terraform-azure-cosmosdb-account-key-metadata-writes",
    subcategory: "access-control.authorization",
    title: "Azure Cosmos DB account keys can change database metadata",
    reference: "https://learn.microsoft.com/en-us/azure/cosmos-db/audit-control-plane-logs",
    ..AZURE_COSMOSDB_UNRESTRICTED_PUBLIC_ACCESS
};

pub(in crate::analyzers) const AZURE_REDIS_CLEARTEXT: Rule = Rule {
    id: "terraform-azure-redis-allows-cleartext",
    subcategory: "transport.tls",
    title: "Azure Redis accepts unencrypted client connections",
    reference: "https://learn.microsoft.com/en-us/azure/redis/tls-configuration",
    enabled_by: "Terraform Azure Cache for Redis and Azure Managed Redis resources",
    ..AZURE_COSMOSDB_UNRESTRICTED_PUBLIC_ACCESS
};

pub(super) fn inspect_cosmosdb(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
    findings: &mut Vec<AgentFinding>,
) {
    findings.extend(cosmosdb_network(path, source, resource));
    findings.extend(cosmosdb_metadata(path, source, resource));
}

fn cosmosdb_network(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
) -> Option<AgentFinding> {
    let public_key = "public_network_access_enabled";
    let vnet_key = "is_virtual_network_filter_enabled";
    let ip_key = "ip_range_filter";
    let public = enabled_site(source, resource, public_key)?;
    let vnet = source.field(resource.body, vnet_key);
    let vnet_disabled = match vnet {
        Some(field) => {
            source.coerced_boolean(field.value) == Some(false) || source.is_null(field.value)
        }
        None => !source.has_field(resource.body, vnet_key),
    };
    let (site, detail, depends_on_vnet) = match source.field(resource.body, ip_key) {
        Some(field) if !source.is_null(field.value) => match ip_allowlist(source, field.value)? {
            IpAllowlist::Empty if vnet_disabled => {
                (field.site, "No IP or virtual network filter", true)
            }
            IpAllowlist::AllIpv4 => (field.site, "IP allowlist permits every IPv4 address", false),
            _ => return None,
        },
        Some(field) if vnet_disabled => (field.site, "No IP or virtual network filter", true),
        None if vnet_disabled && !source.has_field(resource.body, ip_key) => {
            (public, "No IP or virtual network filter", true)
        }
        _ => return None,
    };
    let mut finding = resource_finding(
        &AZURE_COSMOSDB_UNRESTRICTED_PUBLIC_ACCESS, path, resource, site,
        detail,
        "This account allows requests to its public endpoint without a source-IP restriction. Disable public access or restrict it to the IP ranges and networks that need it.",
    );
    if public != site && public != resource.site {
        finding
            .related_locations
            .get_or_insert_default()
            .push(location(path, public, public_key));
    }
    if let Some(field) = vnet.filter(|_| depends_on_vnet) {
        finding
            .related_locations
            .get_or_insert_default()
            .push(location(path, field.site, vnet_key));
    }
    Some(finding)
}

enum IpAllowlist {
    Empty,
    AllIpv4,
    Restricted,
}

fn ip_allowlist(source: &Source<'_>, value: Node<'_>) -> Option<IpAllowlist> {
    let items = match source.string(value) {
        Some(legacy) => legacy
            .split(',')
            .map(str::trim)
            .filter(|ip| !ip.is_empty())
            .map(str::to_owned)
            .collect(),
        None => source
            .literal_sequence(value)?
            .into_iter()
            .map(|item| source.string(item))
            .collect::<Option<Vec<_>>>()?,
    };
    Some(if items.is_empty() {
        IpAllowlist::Empty
    } else if items.iter().any(|ip| ip == "0.0.0.0/0") {
        IpAllowlist::AllIpv4
    } else {
        IpAllowlist::Restricted
    })
}

fn cosmosdb_metadata(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
) -> Option<AgentFinding> {
    let auth_key = "local_authentication_enabled";
    let metadata_key = "access_key_metadata_writes_enabled";
    let auth = enabled_site(source, resource, auth_key)?;
    let metadata = enabled_site(source, resource, metadata_key)?;
    let primary = if metadata == resource.site {
        auth
    } else {
        metadata
    };
    let mut finding = resource_finding(
        &AZURE_COSMOSDB_KEY_METADATA_WRITES, path, resource, primary,
        "Account-key authentication permits metadata writes",
        "Clients using account keys can make metadata changes such as creating containers or changing throughput. Disable account-key metadata writes and manage metadata through Azure RBAC, or disable local authentication if it is unused.",
    );
    if auth != primary && auth != resource.site {
        finding
            .related_locations
            .get_or_insert_default()
            .push(location(path, auth, auth_key));
    }
    Some(finding)
}

pub(super) fn enabled_site<'tree>(
    source: &Source<'_>,
    resource: &Resource<'tree>,
    key: &str,
) -> Option<Node<'tree>> {
    match source.field(resource.body, key) {
        Some(field)
            if source.coerced_boolean(field.value) == Some(true) || source.is_null(field.value) =>
        {
            Some(field.site)
        }
        None if !source.has_field(resource.body, key) => Some(resource.site),
        _ => None,
    }
}

pub(super) fn redis(
    path: &str,
    source: &Source<'_>,
    kind: &str,
    resource: &Resource<'_>,
) -> Option<AgentFinding> {
    let (site, setting) = match kind {
        "azurerm_redis_cache" => {
            let current = "non_ssl_port_enabled";
            let key = if source.has_field(resource.body, current) {
                current
            } else {
                "enable_non_ssl_port"
            };
            let field = source
                .field(resource.body, key)
                .filter(|field| source.coerced_boolean(field.value) == Some(true))?;
            (field.site, key)
        }
        "azurerm_managed_redis" | "azurerm_redis_enterprise_database" => {
            let settings = if kind == "azurerm_managed_redis" {
                if !source
                    .dynamic_blocks(resource.body, "default_database")
                    .is_empty()
                {
                    return None;
                }
                source.block(resource.body, "default_database")?
            } else {
                resource.body
            };
            let field = source
                .field(settings, "client_protocol")
                .filter(|field| source.string(field.value).as_deref() == Some("Plaintext"))?;
            (field.site, "client_protocol")
        }
        _ => return None,
    };
    Some(resource_finding(
        &AZURE_REDIS_CLEARTEXT, path, resource, site, setting,
        "Redis clients can connect without TLS. Disable the non-SSL port or select the Encrypted client protocol for the database.",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzers::terraform::run;

    #[test]
    fn recognizes_cosmos_ip_filters_separately_from_vnet_and_authentication_settings() {
        let directory = tempfile::tempdir().unwrap();
        let source = r#"resource "azurerm_cosmosdb_account" "default" { name = "default" }
resource "azurerm_cosmosdb_account" "empty" { ip_range_filter = toset([]) }
resource "azurerm_cosmosdb_account" "world" {
  ip_range_filter = ["0.0.0.0/0"]
  is_virtual_network_filter_enabled = true
}
resource "azurerm_cosmosdb_account" "azure_only" { ip_range_filter = ["0.0.0.0"] }
resource "azurerm_cosmosdb_account" "legacy" { ip_range_filter = "198.51.100.3, 203.0.113.4" }
resource "azurerm_cosmosdb_account" "private" { public_network_access_enabled = false }
resource "azurerm_cosmosdb_account" "vnet_filtered" {
  is_virtual_network_filter_enabled = true
  virtual_network_rule { id = var.subnet_id }
}
resource "azurerm_cosmosdb_account" "unknown" { ip_range_filter = var.ranges }
"#;
        std::fs::write(directory.path().join("cosmos.tf"), source).unwrap();
        let review = run(directory.path(), &["cosmos.tf".into()], |_| true).unwrap();
        assert!(review.coverage.is_empty());
        let lines: Vec<_> = review
            .findings
            .iter()
            .filter(|item| {
                item.source.rule_id.as_deref() == Some(AZURE_COSMOSDB_UNRESTRICTED_PUBLIC_ACCESS.id)
            })
            .map(|item| item.location.range.start_line)
            .collect();
        assert_eq!(lines, [1, 2, 4]);
    }

    #[test]
    fn recognizes_account_key_and_redis_settings_in_terraform_json() {
        let directory = tempfile::tempdir().unwrap();
        let source = r#"{"resource": {
  "azurerm_cosmosdb_account": {
    "metadata_default": {"public_network_access_enabled": false, "local_authentication_enabled": true},
    "rbac": {"public_network_access_enabled": false, "local_authentication_enabled": false},
    "metadata_denied": {"public_network_access_enabled": false, "access_key_metadata_writes_enabled": false},
    "unknown": {"public_network_access_enabled": false, "local_authentication_enabled": "${var.keys}"}
  },
  "azurerm_redis_cache": {
    "legacy": {"enable_non_ssl_port": true},
    "current": {"non_ssl_port_enabled": "true"},
    "new_flag_precedence": {"non_ssl_port_enabled": false, "enable_non_ssl_port": true},
    "default": {"name": "default"}
  },
  "azurerm_managed_redis": {
    "plaintext": {"default_database": [{"client_protocol": "Plaintext"}]},
    "tls": {"default_database": [{"client_protocol": "Encrypted"}]},
    "default": {"default_database": [{"name": "default"}]}
  },
  "azurerm_redis_enterprise_database": {
    "plaintext": {"client_protocol": "Plaintext"},
    "client_selected": {"client_protocol": "${var.protocol}"}
  }
}}"#;
        std::fs::write(directory.path().join("services.tf.json"), source).unwrap();
        let review = run(directory.path(), &["services.tf.json".into()], |_| true).unwrap();
        assert!(review.coverage.is_empty());
        let lines: Vec<_> = review
            .findings
            .iter()
            .map(|item| {
                (
                    item.source.rule_id.as_deref().unwrap(),
                    item.location.range.start_line,
                )
            })
            .collect();
        assert_eq!(
            lines,
            [
                (AZURE_COSMOSDB_KEY_METADATA_WRITES.id, 3),
                (AZURE_REDIS_CLEARTEXT.id, 9),
                (AZURE_REDIS_CLEARTEXT.id, 10),
                (AZURE_REDIS_CLEARTEXT.id, 15),
                (AZURE_REDIS_CLEARTEXT.id, 20),
            ]
        );
    }
}
