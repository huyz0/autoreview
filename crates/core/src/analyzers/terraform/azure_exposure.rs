use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

use anyhow::Result;
use autoreview_schema::{AgentFinding, Location};

use super::syntax::{Field, Format, Resource, Source};
use super::{location, read_snapshot_file, resource_finding, Rule, TOOL};

const BLOB_ACCESS: &str =
    "https://learn.microsoft.com/en-us/azure/storage/blobs/anonymous-read-access-configure";

pub(in crate::analyzers) const AZURE_STORAGE_ACCOUNT_ANONYMOUS_ACCESS: Rule = Rule {
    id: "terraform-azure-storage-account-allows-anonymous-blob-access",
    category: "security",
    subcategory: "access-control.authorization",
    tool: TOOL,
    title: "Storage account allows containers to opt into anonymous blob access",
    reference: BLOB_ACCESS,
    enabled_by: "Terraform Azure Storage account resources",
};

pub(in crate::analyzers) const AZURE_STORAGE_CONTAINER_ANONYMOUS_ACCESS: Rule = Rule {
    id: "terraform-azure-storage-container-anonymous-access",
    title: "Storage container declares anonymous read access",
    enabled_by: "Terraform Azure Storage container resources",
    ..AZURE_STORAGE_ACCOUNT_ANONYMOUS_ACCESS
};

pub(in crate::analyzers) const AZURE_STORAGE_FIREWALL_DEFAULT_ALLOW: Rule = Rule {
    id: "terraform-azure-storage-firewall-default-allow",
    subcategory: "access-control.network",
    title: "Storage firewall allows unmatched network traffic",
    reference: "https://learn.microsoft.com/en-us/azure/storage/common/storage-network-security",
    enabled_by: "Terraform Azure Storage account and standalone firewall resources",
    ..AZURE_STORAGE_ACCOUNT_ANONYMOUS_ACCESS
};

pub(in crate::analyzers) const AZURE_FILE_SYNC_PUBLIC_INGRESS: Rule = Rule {
    id: "terraform-azure-file-sync-public-ingress",
    subcategory: "access-control.network",
    title: "Azure File Sync permits inbound traffic from all networks",
    reference:
        "https://learn.microsoft.com/en-us/azure/storage/file-sync/file-sync-networking-overview",
    enabled_by: "Terraform Azure Storage Sync resources",
    ..AZURE_STORAGE_ACCOUNT_ANONYMOUS_ACCESS
};

pub(in crate::analyzers) const AZURE_KEY_VAULT_OPEN_FIREWALL: Rule = Rule {
    id: "terraform-azure-key-vault-open-firewall",
    title: "Azure Key Vault allows unmatched public network requests",
    reference: "https://learn.microsoft.com/en-us/azure/key-vault/general/network-security",
    enabled_by: "Terraform Azure Key Vault resources",
    ..AZURE_FILE_SYNC_PUBLIC_INGRESS
};

pub(in crate::analyzers) const AZURE_KEY_VAULT_PURGE_UNPROTECTED: Rule = Rule {
    id: "terraform-azure-key-vault-purge-protection-disabled",
    subcategory: "data-protection.recovery",
    title: "Azure Key Vault purge protection is disabled",
    reference: "https://learn.microsoft.com/en-us/azure/key-vault/general/soft-delete-overview",
    ..AZURE_KEY_VAULT_OPEN_FIREWALL
};

pub(in crate::analyzers) const AZURE_IOT_HUB_OPEN_FIREWALL: Rule = Rule {
    id: "terraform-azure-iot-hub-open-firewall",
    title: "Azure IoT Hub declares unrestricted public network access",
    reference: "https://learn.microsoft.com/en-us/azure/iot-hub/iot-hub-public-network-access",
    enabled_by: "Terraform Azure IoT Hub resources",
    ..AZURE_FILE_SYNC_PUBLIC_INGRESS
};

const ACCOUNT: &str = "azurerm_storage_account";
const CONTAINER: &str = "azurerm_storage_container";
const FIREWALL: &str = "azurerm_storage_account_network_rules";

pub(super) fn relates_to_storage(kind: &str) -> bool {
    matches!(kind, ACCOUNT | CONTAINER | FIREWALL)
}

#[derive(Default)]
pub(super) struct Module {
    accounts: Vec<Account>,
    dependent_checks: Vec<DependentCheck>,
    relationships_needed: bool,
}

struct Account {
    label: String,
    name: Option<String>,
    changed: bool,
    declaration: Location,
    anonymous: Option<Setting>,
    network: Option<Setting>,
}

struct Setting {
    permits: bool,
    evidence: Location,
}

enum AccountReference {
    Label(String),
    Name(String),
}

enum Access {
    Anonymous,
    Network,
}

struct DependentCheck {
    finding: AgentFinding,
    account: Option<AccountReference>,
    access: Access,
    changed: bool,
}

impl Module {
    pub(super) fn inspect(
        &mut self,
        path: &str,
        source: &Source<'_>,
        kind: &str,
        resource: &Resource<'_>,
        changed: bool,
        findings: &mut Vec<AgentFinding>,
    ) {
        match kind {
            ACCOUNT => {
                let Some(label) = source.key_name(resource.name) else {
                    return;
                };
                let anonymous = anonymous_setting(path, source, resource);
                let network = network_setting(path, source, resource);
                if changed {
                    self.relationships_needed = true;
                    if let Some(field) = anonymous_field(source, resource)
                        .filter(|field| source.boolean(field.value) == Some(true))
                    {
                        findings.push(resource_finding(
                            &AZURE_STORAGE_ACCOUNT_ANONYMOUS_ACCESS, path, resource, field.site,
                            "Storage account allows anonymous blob access",
                            "This account lets containers opt into anonymous reads. Disable anonymous access at the account unless a container intentionally serves public content.",
                        ));
                    }
                    if network.as_ref().is_none_or(|setting| setting.permits) {
                        if let Some(mut finding) = source
                            .block(resource.body, "network_rules")
                            .and_then(|rules| firewall_default(path, source, resource, rules))
                        {
                            if let Some(setting) = &network {
                                finding
                                    .related_locations
                                    .get_or_insert_default()
                                    .push(setting.evidence.clone());
                            }
                            findings.push(finding);
                        }
                    }
                }
                self.accounts.push(Account {
                    label,
                    name: source
                        .field(resource.body, "name")
                        .and_then(|field| source.string(field.value)),
                    changed,
                    declaration: location(path, resource.site, "Storage account declaration"),
                    anonymous,
                    network,
                });
            }
            CONTAINER => {
                let (key, attribute) = if source.has_field(resource.body, "storage_account_id") {
                    ("storage_account_id", "id")
                } else {
                    ("storage_account_name", "name")
                };
                let Some(parent) = source
                    .field(resource.body, key)
                    .filter(|field| !source.is_null(field.value))
                else {
                    return;
                };
                if let Some(field) =
                    source
                        .field(resource.body, "container_access_type")
                        .filter(|field| {
                            matches!(
                                source.string(field.value).as_deref(),
                                Some("blob" | "container")
                            )
                        })
                {
                    let mut finding = resource_finding(
                        &AZURE_STORAGE_CONTAINER_ANONYMOUS_ACCESS, path, resource, field.site,
                        "Container enables anonymous reads",
                        "This container declares an anonymous read access level. Use private access unless the container intentionally serves public content.",
                    );
                    finding
                        .related_locations
                        .get_or_insert_default()
                        .push(location(path, parent.site, key));
                    let account = account_reference(source, parent, attribute).or_else(|| {
                        if attribute == "name" {
                            source.string(parent.value).map(AccountReference::Name)
                        } else {
                            None
                        }
                    });
                    self.relationships_needed |= changed && account.is_some();
                    self.dependent_checks.push(DependentCheck {
                        finding,
                        account,
                        access: Access::Anonymous,
                        changed,
                    });
                }
            }
            FIREWALL => {
                let Some(account) = source
                    .field(resource.body, "storage_account_id")
                    .filter(|value| !source.is_null(value.value))
                else {
                    return;
                };
                if let Some(mut finding) = firewall_default(path, source, resource, resource.body) {
                    finding
                        .related_locations
                        .get_or_insert_default()
                        .push(location(path, account.site, "storage_account_id"));
                    let account = account_reference(source, account, "id");
                    self.relationships_needed |= changed && account.is_some();
                    self.dependent_checks.push(DependentCheck {
                        finding,
                        account,
                        access: Access::Network,
                        changed,
                    });
                }
            }
            _ => {}
        }
    }

    fn complete(self, findings: &mut Vec<AgentFinding>) {
        let Self {
            accounts,
            dependent_checks,
            ..
        } = self;
        for mut check in dependent_checks {
            let account = check
                .account
                .as_ref()
                .and_then(|reference| find_account(&accounts, reference));
            if !check.changed && !account.is_some_and(|account| account.changed) {
                continue;
            }
            if let Some(account) = account {
                let setting = match check.access {
                    Access::Anonymous => account.anonymous.as_ref(),
                    Access::Network => account.network.as_ref(),
                };
                if setting.is_some_and(|setting| !setting.permits) {
                    continue;
                }
                check
                    .finding
                    .related_locations
                    .get_or_insert_default()
                    .push(
                        setting
                            .map_or(&account.declaration, |setting| &setting.evidence)
                            .clone(),
                    );
            }
            findings.push(check.finding);
        }
    }
}

pub(super) fn complete_modules(
    root: &Path,
    selected: &BTreeSet<&str>,
    modules: BTreeMap<PathBuf, Module>,
    findings: &mut Vec<AgentFinding>,
) -> Result<()> {
    let mut hcl = None;
    let mut json = None;
    for (directory, mut module) in modules {
        if module.relationships_needed {
            let mut siblings = std::fs::read_dir(root.join(directory))?
                .filter_map(Result::ok)
                .map(|entry| entry.path())
                .collect::<Vec<_>>();
            siblings.sort();
            for path in siblings {
                let relative = path
                    .strip_prefix(root)?
                    .to_string_lossy()
                    .replace('\\', "/");
                let Some(format) = Format::for_path(&relative) else {
                    continue;
                };
                if selected.contains(relative.as_str()) {
                    continue;
                }
                let Some(text) = read_snapshot_file(root, Path::new(&relative)) else {
                    continue;
                };
                if !text.contains("azurerm_storage") {
                    continue;
                }
                let parser = match format {
                    Format::Hcl => &mut hcl,
                    Format::Json => &mut json,
                };
                if parser.is_none() {
                    *parser = Some(format.parser()?);
                }
                let Some(tree) = parser.as_mut().and_then(|parser| parser.parse(&text, None))
                else {
                    continue;
                };
                let source = Source {
                    format,
                    text: &text,
                };
                let document = tree.root_node();
                if !source.valid_document(document) {
                    continue;
                }
                for resource in source.resources(document) {
                    if let Some(kind) = source
                        .key_name(resource.kind)
                        .filter(|kind| relates_to_storage(kind))
                    {
                        module.inspect(&relative, &source, &kind, &resource, false, findings);
                    }
                }
            }
        }
        module.complete(findings);
    }
    Ok(())
}

pub(super) fn file_sync(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
) -> Option<AgentFinding> {
    let key = "incoming_traffic_policy";
    let setting = source.field(resource.body, key);
    let site = match setting {
        Some(field)
            if source.string(field.value).as_deref() == Some("AllowAllTraffic")
                || source.is_null(field.value) =>
        {
            field.site
        }
        None if !source.has_field(resource.body, key) => resource.site,
        _ => return None,
    };
    Some(resource_finding(
        &AZURE_FILE_SYNC_PUBLIC_INGRESS, path, resource, site,
        "Azure File Sync incoming traffic policy allows all networks",
        "This service declares or defaults to AllowAllTraffic. Use AllowVirtualNetworksOnly when clients connect through private networking.",
    ))
}

pub(super) fn key_vault_firewall(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
) -> Option<AgentFinding> {
    let key = "public_network_access_enabled";
    let public_site = match source.field(resource.body, key) {
        Some(field) if source.boolean(field.value) == Some(true) || source.is_null(field.value) => {
            field.site
        }
        None if !source.has_field(resource.body, key) => resource.site,
        _ => return None,
    };
    let site = open_firewall_site(source, resource, "network_acls", public_site)?;
    let mut finding = resource_finding(
        &AZURE_KEY_VAULT_OPEN_FIREWALL, path, resource, site,
        "Key Vault permits unmatched public network requests",
        "This vault declares or defaults to public network access and its firewall falls back to Allow. Disable the public endpoint or set the ACL fallback to Deny and allow the networks that need access.",
    );
    if site != public_site && public_site != resource.site {
        finding
            .related_locations
            .get_or_insert_default()
            .push(location(path, public_site, key));
    }
    Some(finding)
}

pub(super) fn key_vault_purge_protection(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
) -> Option<AgentFinding> {
    let key = "purge_protection_enabled";
    let site = match source.field(resource.body, key) {
        Some(field)
            if source.coerced_boolean(field.value) == Some(false)
                || source.is_null(field.value) =>
        {
            field.site
        }
        None if !source.has_field(resource.body, key) => resource.site,
        _ => return None,
    };
    Some(resource_finding(
        &AZURE_KEY_VAULT_PURGE_UNPROTECTED, path, resource, site,
        "Key Vault declares or defaults to disabled purge protection",
        "Without purge protection, an authorized principal can permanently delete soft-deleted vaults or objects during the recovery window. Enable purge protection where continued recoverability is required. Azure does not allow you to turn it off after enabling it.",
    ))
}

pub(super) fn iot_hub(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
) -> Option<AgentFinding> {
    let key = "public_network_access_enabled";
    let public = source
        .field(resource.body, key)
        .filter(|field| source.boolean(field.value) == Some(true))?;
    let site = open_firewall_site(source, resource, "network_rule_set", public.site)?;
    let mut finding = resource_finding(
        &AZURE_IOT_HUB_OPEN_FIREWALL, path, resource, site,
        "IoT Hub permits unmatched public network requests",
        "This hub enables public network access and declares no network rule set or an Allow fallback. Disable the public endpoint or set the network fallback to Deny and allow the IP ranges that need access.",
    );
    if site != public.site {
        finding
            .related_locations
            .get_or_insert_default()
            .push(location(path, public.site, key));
    }
    Some(finding)
}

fn open_firewall_site<'tree>(
    source: &Source<'_>,
    resource: &Resource<'tree>,
    block_name: &str,
    fallback_site: tree_sitter::Node<'tree>,
) -> Option<tree_sitter::Node<'tree>> {
    if !source.dynamic_blocks(resource.body, block_name).is_empty() {
        return None;
    }
    match source.block(resource.body, block_name) {
        Some(block) => source
            .field(block, "default_action")
            .filter(|field| source.string(field.value).as_deref() == Some("Allow"))
            .map(|field| field.site),
        None if !source.has_block(resource.body, block_name) => Some(fallback_site),
        None => None,
    }
}

fn find_account<'a>(accounts: &'a [Account], reference: &AccountReference) -> Option<&'a Account> {
    let mut matching = accounts.iter().filter(|account| match reference {
        AccountReference::Label(label) => &account.label == label,
        AccountReference::Name(name) => account.name.as_ref() == Some(name),
    });
    let first = matching.next()?;
    matching.next().is_none().then_some(first)
}

fn account_reference(
    source: &Source<'_>,
    field: Field<'_>,
    attribute: &str,
) -> Option<AccountReference> {
    let text = source.reference_text(field.value)?;
    let mut parts = text.split('.').map(str::trim);
    if parts.next()? != ACCOUNT {
        return None;
    }
    let label = parts.next()?;
    if label.is_empty()
        || !label
            .chars()
            .all(|ch| ch.is_alphanumeric() || matches!(ch, '_' | '-'))
        || parts.next()? != attribute
        || parts.next().is_some()
    {
        return None;
    }
    Some(AccountReference::Label(label.into()))
}

fn anonymous_field<'tree>(source: &Source<'_>, resource: &Resource<'tree>) -> Option<Field<'tree>> {
    let current = "allow_nested_items_to_be_public";
    let legacy = "allow_blob_public_access";
    source.field(
        resource.body,
        if source.has_field(resource.body, current) {
            current
        } else {
            legacy
        },
    )
}

fn anonymous_setting(path: &str, source: &Source<'_>, resource: &Resource<'_>) -> Option<Setting> {
    let field = anonymous_field(source, resource)?;
    Some(Setting {
        permits: source.boolean(field.value)?,
        evidence: location(path, field.site, "Account anonymous access setting"),
    })
}

fn network_setting(path: &str, source: &Source<'_>, resource: &Resource<'_>) -> Option<Setting> {
    let current = "public_network_access";
    let permits;
    let field = if source.has_field(resource.body, current) {
        let field = source.field(resource.body, current)?;
        permits = match source.string(field.value).as_deref() {
            Some("Disabled") => false,
            Some("Enabled" | "SecuredByPerimeter") => true,
            _ => return None,
        };
        field
    } else {
        let field = source.field(resource.body, "public_network_access_enabled")?;
        permits = source.boolean(field.value)?;
        field
    };
    Some(Setting {
        permits,
        evidence: location(path, field.site, "Account public network access setting"),
    })
}

fn firewall_default(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
    body: tree_sitter::Node<'_>,
) -> Option<AgentFinding> {
    let field = source
        .field(body, "default_action")
        .filter(|field| source.string(field.value).as_deref() == Some("Allow"))?;
    Some(resource_finding(
        &AZURE_STORAGE_FIREWALL_DEFAULT_ALLOW, path, resource, field.site,
        "Storage firewall default_action = Allow",
        "This firewall defaults to Allow when traffic reaches the public endpoint. Use Deny and list the networks or identities that require access.",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzers::terraform::{run, Review};

    fn write(root: &Path, name: &str, source: &str) {
        let path = root.join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, source).unwrap();
    }

    fn ids(review: &Review) -> Vec<&str> {
        assert!(review.coverage.is_empty(), "{:?}", review.coverage);
        review
            .findings
            .iter()
            .map(|finding| finding.source.rule_id.as_deref().unwrap())
            .collect()
    }

    #[test]
    fn checks_account_flags_and_both_firewall_forms() {
        let dir = tempfile::tempdir().unwrap();
        let source = r#"resource "azurerm_storage_account" "legacy" {
  allow_blob_public_access = true
  public_network_access_enabled = false
  network_rules { default_action = "Allow" }
}
resource "azurerm_storage_account" "precedence" {
  allow_blob_public_access = true
  allow_nested_items_to_be_public = false
  public_network_access = "Enabled"
  network_rules { default_action = "Allow" }
}
resource "azurerm_storage_account_network_rules" "external" {
  storage_account_id = var.external_account_id
  default_action = "Allow"
}
resource "azurerm_storage_account_network_rules" "incomplete" {
  default_action = "Allow"
}
"#;
        write(dir.path(), "storage.tf", source);
        let result = run(dir.path(), &["storage.tf".into()], |_| true).unwrap();
        assert_eq!(
            ids(&result),
            [
                AZURE_STORAGE_ACCOUNT_ANONYMOUS_ACCESS.id,
                AZURE_STORAGE_FIREWALL_DEFAULT_ALLOW.id,
                AZURE_STORAGE_FIREWALL_DEFAULT_ALLOW.id,
            ]
        );
        assert_eq!(
            result
                .findings
                .iter()
                .map(|f| f.location.range.start_line)
                .collect::<Vec<_>>(),
            [2, 10, 14]
        );
    }

    #[test]
    fn resolves_parent_settings_and_scans_dependents_of_a_changed_account() {
        let dir = tempfile::tempdir().unwrap();
        let account = r#"resource "azurerm_storage_account" "main" {
  name = "fixtureaccount"
  allow_nested_items_to_be_public = false
  public_network_access = "Disabled"
}
"#;
        let dependent = r#"resource "azurerm_storage_container" "first" {
  storage_account_id = azurerm_storage_account.main.id
  container_access_type = "blob"
}
resource "azurerm_storage_container" "legacy" {
  storage_account_name = "fixtureaccount"
  container_access_type = "container"
}
resource "azurerm_storage_account_network_rules" "firewall" {
  storage_account_id = azurerm_storage_account.main.id
  default_action = "Allow"
}
"#;
        write(dir.path(), "one/account.tf", account);
        write(dir.path(), "one/dependent.tf", dependent);
        write(
            dir.path(),
            "two/account.tf",
            &account
                .replace("false", "true")
                .replace("Disabled", "Enabled"),
        );
        assert!(ids(&run(dir.path(), &["one/dependent.tf".into()], |_| true).unwrap()).is_empty());
        write(
            dir.path(),
            "one/account.tf",
            &account
                .replace("false", "true")
                .replace("Disabled", "Enabled"),
        );
        let result = run(dir.path(), &["one/account.tf".into()], |_| true).unwrap();
        assert_eq!(
            ids(&result),
            [
                AZURE_STORAGE_ACCOUNT_ANONYMOUS_ACCESS.id,
                AZURE_STORAGE_CONTAINER_ANONYMOUS_ACCESS.id,
                AZURE_STORAGE_CONTAINER_ANONYMOUS_ACCESS.id,
                AZURE_STORAGE_FIREWALL_DEFAULT_ALLOW.id,
            ]
        );
        for (finding, line) in result.findings[1..].iter().zip([3, 3, 4]) {
            assert_eq!(finding.location.path, "one/dependent.tf");
            assert!(finding
                .related_locations
                .as_ref()
                .unwrap()
                .iter()
                .any(|loc| { loc.path == "one/account.tf" && loc.range.start_line == line }));
        }
    }

    #[test]
    fn reads_terraform_json_and_distinguishes_file_sync_defaults() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "account.tf.json",
            r#"{
  "resource": {"azurerm_storage_account": {"main": {"allow_nested_items_to_be_public": false,
      "public_network_access": "Disabled"}}}
}"#,
        );
        write(
            dir.path(),
            "settings.tf.json",
            r#"{
  "resource": {
    "azurerm_storage_container": {"local": {"storage_account_id": "${azurerm_storage_account.main.id}",
        "container_access_type": "blob"},
      "outside": {"storage_account_id": "${var.account_id}", "container_access_type": "container"}},
    "azurerm_storage_account_network_rules": {"local": {"storage_account_id": "${azurerm_storage_account.main.id}",
        "default_action": "Allow"}},
    "azurerm_storage_sync": {
      "omitted": {"name":"example"},
      "defaulted": {"incoming_traffic_policy":null},
      "public": {"incoming_traffic_policy":"AllowAllTraffic"},
      "private": {"incoming_traffic_policy":"AllowVirtualNetworksOnly"},
      "computed": {"incoming_traffic_policy":"${var.policy}"}
    }
  }
}"#,
        );
        let result = run(dir.path(), &["settings.tf.json".into()], |_| true).unwrap();
        assert_eq!(
            ids(&result),
            [
                AZURE_FILE_SYNC_PUBLIC_INGRESS.id,
                AZURE_FILE_SYNC_PUBLIC_INGRESS.id,
                AZURE_FILE_SYNC_PUBLIC_INGRESS.id,
                AZURE_STORAGE_CONTAINER_ANONYMOUS_ACCESS.id,
            ]
        );
    }

    #[test]
    fn distinguishes_open_key_vault_and_iot_hub_firewalls_from_filtered_endpoints() {
        let dir = tempfile::tempdir().unwrap();
        let source = r#"resource "azurerm_key_vault" "default_public" {
  name = "example"
  purge_protection_enabled = true
}
resource "azurerm_key_vault" "private" {
  purge_protection_enabled = true
  public_network_access_enabled = false
  network_acls { default_action = "Allow" }
}
resource "azurerm_key_vault" "filtered" {
  purge_protection_enabled = true
  network_acls { default_action = "Deny" }
}
resource "azurerm_key_vault" "computed" {
  purge_protection_enabled = true
  public_network_access_enabled = var.public
  network_acls { default_action = "Allow" }
}
resource "azurerm_key_vault" "dynamic" {
  purge_protection_enabled = true
  dynamic "network_acls" {
    for_each = var.restrictions
    content { default_action = "Deny" }
  }
}
resource "azurerm_iothub" "explicit_public" {
  public_network_access_enabled = true
}
resource "azurerm_iothub" "filtered" {
  public_network_access_enabled = true
  network_rule_set { default_action = "Deny" }
}
resource "azurerm_iothub" "default_deny" {
  public_network_access_enabled = true
  network_rule_set {}
}
resource "azurerm_iothub" "unknown_policy" {
  public_network_access_enabled = true
  network_rule_set { default_action = var.default_action }
}
resource "azurerm_iothub" "not_declared" {
  name = "example"
}
"#;
        write(dir.path(), "endpoints.tf", source);
        let review = run(dir.path(), &["endpoints.tf".into()], |_| true).unwrap();
        assert_eq!(
            ids(&review),
            [
                AZURE_KEY_VAULT_OPEN_FIREWALL.id,
                AZURE_IOT_HUB_OPEN_FIREWALL.id,
            ]
        );
        assert_eq!(review.findings[0].location.range.start_line, 1);
        assert_eq!(review.findings[1].location.range.start_line, 27);

        write(
            dir.path(),
            "open.tf.json",
            r#"{
  "resource": {
    "azurerm_key_vault": {"open": {"public_network_access_enabled": true, "purge_protection_enabled": true,
      "network_acls": {"default_action": "Allow"}}},
    "azurerm_iothub": {
      "open": {"public_network_access_enabled": true,
        "network_rule_set": [{"default_action": "Allow"}]},
      "computed": {"public_network_access_enabled": true, "network_rule_set": "${var.network}"}
    }
  }
}"#,
        );
        let review = run(dir.path(), &["open.tf.json".into()], |_| true).unwrap();
        assert_eq!(
            ids(&review),
            [
                AZURE_KEY_VAULT_OPEN_FIREWALL.id,
                AZURE_IOT_HUB_OPEN_FIREWALL.id,
            ]
        );
        assert!(review.findings.iter().all(|finding| {
            finding.related_locations.as_ref().is_some_and(|locations| {
                locations
                    .iter()
                    .any(|location| location.snippet == "public_network_access_enabled")
            })
        }));
    }

    #[test]
    fn reports_disabled_or_default_purge_protection_on_vault_declarations() {
        let dir = tempfile::tempdir().unwrap();
        let hcl = r#"resource "azurerm_key_vault" "explicit" {
  public_network_access_enabled = false
  purge_protection_enabled = false
}
resource "azurerm_key_vault" "default" {
  public_network_access_enabled = false
}
resource "azurerm_key_vault" "protected" {
  public_network_access_enabled = false
  purge_protection_enabled = true
}
resource "azurerm_key_vault" "computed" {
  public_network_access_enabled = false
  purge_protection_enabled = var.protection
}
data "azurerm_key_vault" "existing" {
  name = "existing"
}
"#;
        write(dir.path(), "vault.tf", hcl);
        let hcl_review = run(dir.path(), &["vault.tf".into()], |_| true).unwrap();
        assert_eq!(ids(&hcl_review), [AZURE_KEY_VAULT_PURGE_UNPROTECTED.id; 2]);
        assert_eq!(hcl_review.findings[0].location.range.start_line, 3);
        assert_eq!(hcl_review.findings[1].location.range.start_line, 5);

        write(
            dir.path(),
            "vault.tf.json",
            r#"{
  "resource": {"azurerm_key_vault": {
    "null": {"public_network_access_enabled": false, "purge_protection_enabled": null},
    "unknown": {"public_network_access_enabled": false, "purge_protection_enabled": "${var.protection}"},
    "string": {"public_network_access_enabled": false, "purge_protection_enabled": "false"},
    "enabled": {"public_network_access_enabled": false, "purge_protection_enabled": true}
  }}
}"#,
        );
        let json_review = run(dir.path(), &["vault.tf.json".into()], |_| true).unwrap();
        assert_eq!(ids(&json_review), [AZURE_KEY_VAULT_PURGE_UNPROTECTED.id; 2]);
        assert_eq!(json_review.findings[0].location.range.start_line, 3);
        assert_eq!(json_review.findings[1].location.range.start_line, 5);
    }
}
