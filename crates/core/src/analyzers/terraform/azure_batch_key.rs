use std::collections::{BTreeMap, BTreeSet};

use autoreview_schema::{AgentFinding, Location};
use tree_sitter::Node;

use super::location;
use super::module_context::direct_reference;
use super::resource_policy::{manages_key_argument, nested_body, EXPLICIT_ENCRYPTION_KEY};
use super::syntax::{Resource, Source};

pub(super) const ACCOUNT: &str = "azurerm_batch_account";
const UPDATE: &str = "azapi_update_resource";

#[derive(Default)]
pub(super) struct Module {
    accounts: BTreeMap<String, Option<Account>>,
    declarations: BTreeSet<String>,
    updates: BTreeMap<String, Vec<Update>>,
    unresolved_owner: bool,
}

struct Account {
    site: Location,
    changed: bool,
    manages_key: bool,
    has_explicit_key: bool,
}

struct Update {
    site: Location,
    changed: bool,
    write: Option<KeyWrite>,
}

#[derive(Clone, Copy)]
enum KeyWrite {
    Unrelated,
    Platform,
    OtherKey,
}

pub(super) fn relates_to(kind: &str) -> bool {
    matches!(
        kind,
        ACCOUNT
            | UPDATE
            | "azapi_resource"
            | "azurerm_template_deployment"
            | "azurerm_resource_group_template_deployment"
            | "azurerm_subscription_template_deployment"
            | "azurerm_management_group_template_deployment"
            | "azurerm_tenant_template_deployment"
    )
}

impl Module {
    pub(super) fn inspect(
        &mut self,
        path: &str,
        source: &Source<'_>,
        kind: &str,
        resource: &Resource<'_>,
        selected: bool,
        changed: bool,
    ) {
        let body = resource.body;
        let singleton = !source.has_field(body, "count") && !source.has_field(body, "for_each");
        let label = source.key_name(resource.name);
        if kind == ACCOUNT {
            if let Some(label) = label {
                let account = (singleton && selected)
                    .then(|| inline_account(path, source, resource, changed))
                    .flatten();
                self.accounts
                    .entry(label)
                    .and_modify(|previous| *previous = None)
                    .or_insert(account);
            }
            return;
        }

        if !matches!(kind, "azapi_resource" | UPDATE) {
            self.unresolved_owner = true;
            return;
        }
        let Some(arm_type) = source
            .field(body, "type")
            .and_then(|field| source.string(field.value))
            .and_then(|kind| {
                let (resource_type, version) = kind.split_once('@')?;
                (!version.is_empty()).then(|| resource_type.to_owned())
            })
        else {
            self.unresolved_owner = true;
            return;
        };
        if !arm_type.eq_ignore_ascii_case("Microsoft.Batch/batchAccounts") {
            return;
        }
        let target = source
            .field(body, "resource_id")
            .and_then(|field| source.reference_text(field.value));
        let Some((ACCOUNT, owner, "id")) = target.as_deref().and_then(direct_reference) else {
            self.unresolved_owner = true;
            return;
        };
        if kind != UPDATE
            || source.has_field(body, "parent_id")
            || source.has_field(body, "name")
            || !label.is_some_and(|label| self.declarations.insert(label))
        {
            self.unresolved_owner = true;
            return;
        }
        self.updates.entry(owner.into()).or_default().push(Update {
            site: location(path, resource.site, "Linked Batch account update"),
            changed,
            write: singleton.then(|| update_key(source, body)).flatten(),
        });
    }

    pub(super) fn needs_siblings(&self) -> bool {
        self.accounts
            .values()
            .flatten()
            .any(|account| account.changed)
            || self.updates.values().flatten().any(|update| update.changed)
    }

    pub(super) fn findings(self) -> Vec<AgentFinding> {
        if self.unresolved_owner {
            return Vec::new();
        }
        self.accounts
            .into_iter()
            .filter_map(|(label, account)| {
                let account = account?;
                if account.has_explicit_key {
                    return None;
                }
                let updates = self.updates.get(&label).map_or(&[][..], Vec::as_slice);
                if !account.changed && !updates.iter().any(|update| update.changed) {
                    return None;
                }
                let mut implicit_platform = account.manages_key;
                let mut writer = false;
                for update in updates {
                    match update.write? {
                        KeyWrite::Unrelated => {}
                        KeyWrite::Platform if !writer && !account.manages_key => {
                            implicit_platform = true;
                            writer = true;
                        }
                        KeyWrite::Platform | KeyWrite::OtherKey => return None,
                    }
                }
                if !implicit_platform {
                    return None;
                }
                let mut finding = EXPLICIT_ENCRYPTION_KEY.finding(
                    &account.site.path,
                    account.site.range,
                    &account.site.snippet,
                    "Configure a Key Vault key for Batch account data. Batch data uses a separate key from the allocation vault and storage account encryption.".into(),
                );
                if !updates.is_empty() {
                    finding.related_locations =
                        Some(updates.iter().map(|update| update.site.clone()).collect());
                }
                Some(finding)
            })
            .collect()
    }
}

fn inline_account(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
    changed: bool,
) -> Option<Account> {
    let body = resource.body;
    let manages_key = manages_key_argument(source, body, "encryption")?;
    let has_explicit_key = match nested_body(source, body, &["encryption"])? {
        None => false,
        Some(block) => match source.field(block, "key_vault_key_id") {
            Some(key) => !source.is_null(key.value),
            None if !source.has_field(block, "key_vault_key_id") => false,
            None => return None,
        },
    };
    let site = location(path, resource.site, "Azure Batch account");
    Some(Account {
        site,
        changed,
        manages_key,
        has_explicit_key,
    })
}

fn update_key(source: &Source<'_>, body: Node<'_>) -> Option<KeyWrite> {
    let body = source.field(body, "body")?.value;
    let Some(properties) = object_field(source, body, "properties")? else {
        return Some(KeyWrite::Unrelated);
    };
    let Some(encryption) = object_field(source, properties, "encryption")? else {
        return Some(KeyWrite::Unrelated);
    };
    let key_source = object_field(source, encryption, "keySource")??;
    match source.string(key_source)?.as_str() {
        "Microsoft.Batch" if object_field(source, encryption, "keyVaultProperties")?.is_none() => {
            Some(KeyWrite::Platform)
        }
        "Microsoft.KeyVault" => Some(KeyWrite::OtherKey),
        _ => None,
    }
}

/// A missing field in a literal object is different from unmodeled keys or duplicates.
fn object_field<'tree>(
    source: &Source<'_>,
    object: Node<'tree>,
    name: &str,
) -> Option<Option<Node<'tree>>> {
    if !source.is_object(object) {
        return None;
    }
    let mut value = None;
    for field in source.map_fields(object) {
        if source.key_name(field.key)? == name && value.replace(field.value).is_some() {
            return None;
        }
    }
    Some(value)
}
