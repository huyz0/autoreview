use std::collections::{BTreeMap, BTreeSet};

use autoreview_schema::{AgentFinding, Location};
use tree_sitter::Node;

use super::{
    Rule, TOOL, location,
    module_context::direct_reference,
    syntax::{Resource, Source},
};

pub(super) const ACCOUNT: &str = "azurerm_storage_account";
const MONITOR: &str = "azurerm_monitor_diagnostic_setting";
const CLASSIC: &str = "azurerm_storage_account_queue_properties";
const AZAPI: &str = "azapi_resource";
const AZAPI_UPDATE: &str = "azapi_update_resource";
const QUEUE_SERVICE: &str = "/queueServices/default";
const ALL_OPERATIONS: u8 = 0b111;

pub(in crate::analyzers) const RULE: Rule = Rule {
    id: "terraform-azure-storage-queue-logging-required",
    category: "security",
    subcategory: "configuration.cloud-policy",
    tool: TOOL,
    title: "Azure Storage account lacks complete Queue operation logging",
    reference: "https://learn.microsoft.com/en-us/azure/storage/queues/secure-queues",
    enabled_by: "artifactChecks.terraformPolicies.azureStorageQueueLogging",
};

#[derive(Default)]
pub(super) struct Module {
    accounts: BTreeMap<String, Option<Account>>,
    declarations: BTreeSet<(String, String)>,
    writes: BTreeMap<String, Vec<Write>>,
    unresolved_owner: bool,
}

struct Account {
    site: Location,
    changed: bool,
}

struct Write {
    site: Location,
    changed: bool,
    logging: Option<Logging>,
}

enum Logging {
    Monitor {
        name: String,
        sink: String,
        operations: u8,
    },
    Classic(u8),
}

enum Target {
    Queue(String),
    Other,
    Unknown,
}

pub(super) fn relates_to(kind: &str) -> bool {
    matches!(
        kind,
        ACCOUNT
            | MONITOR
            | CLASSIC
            | AZAPI
            | AZAPI_UPDATE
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
        selected_owner: bool,
        changed: bool,
    ) {
        let body = resource.body;
        let singleton = !source.has_field(body, "count") && !source.has_field(body, "for_each");
        let label = source.key_name(resource.name);
        if kind == ACCOUNT {
            if let Some(label) = label {
                let account = (singleton && selected_owner && standard_queue_account(source, body))
                    .then(|| Account {
                        site: location(
                            path,
                            resource.name,
                            "Storage account selected for Queue operation logging",
                        ),
                        changed,
                    });
                self.accounts
                    .entry(label)
                    .and_modify(|previous| *previous = None)
                    .or_insert(account);
            }
            return;
        }

        let target = match kind {
            MONITOR => queue_target(source, body, "target_resource_id"),
            CLASSIC => classic_target(source, body),
            AZAPI | AZAPI_UPDATE => azapi_target(source, body),
            // Typed expansion of ARM templates is outside the supported ownership inventory.
            _ if relates_to(kind) => Target::Unknown,
            _ => return,
        };
        let owner = match target {
            Target::Other => return,
            Target::Unknown => {
                self.unresolved_owner = true;
                return;
            }
            Target::Queue(owner) => owner,
        };
        if !label.is_some_and(|label| self.declarations.insert((kind.to_owned(), label))) {
            self.unresolved_owner = true;
            return;
        }
        let logging = singleton
            .then(|| match kind {
                CLASSIC => classic_logging(source, body).map(Logging::Classic),
                MONITOR => monitor_logging(source, body),
                _ => None,
            })
            .flatten();
        self.writes.entry(owner).or_default().push(Write {
            site: location(
                path,
                resource.name,
                "Linked Queue service logging declaration",
            ),
            changed,
            logging,
        });
    }

    pub(super) fn needs_siblings(&self) -> bool {
        self.accounts
            .values()
            .flatten()
            .any(|account| account.changed)
            || self.writes.values().flatten().any(|write| write.changed)
    }

    pub(super) fn findings(self) -> Vec<AgentFinding> {
        let Self {
            accounts,
            writes,
            unresolved_owner,
            ..
        } = self;
        if unresolved_owner {
            return Vec::new();
        }
        accounts
            .into_iter()
            .filter_map(|(label, account)| {
                let account = account?;
                let writes = writes.get(&label).map_or(&[][..], Vec::as_slice);
                if !account.changed && !writes.iter().any(|write| write.changed) {
                    return None;
                }
                incomplete_logging(writes)?;
                let mut finding = RULE.finding(
                    &account.site.path,
                    account.site.range,
                    &account.site.snippet,
                    "Configure Queue service diagnostics for StorageRead, StorageWrite, and StorageDelete, or enable all three supported Queue analytics operations.".into(),
                );
                if !writes.is_empty() {
                    finding.related_locations = Some(writes.iter().map(|write| write.site.clone()).collect());
                }
                Some(finding)
            })
            .collect()
    }
}

fn standard_queue_account(source: &Source<'_>, body: Node<'_>) -> bool {
    if source
        .field(body, "account_tier")
        .and_then(|field| source.string(field.value))
        .as_deref()
        != Some("Standard")
        || !source
            .complete_blocks(body, "queue_properties")
            .is_some_and(|blocks| blocks.is_empty())
        || source.has_block(body, "queue_properties")
    {
        return false;
    }
    // Inline Queue properties were removed by AzureRM 5. Their applicable schema
    // depends on the selected Terraform provider version, outside this inventory.
    match source.field(body, "account_kind") {
        Some(field) => {
            source.is_null(field.value)
                || matches!(
                    source.string(field.value).as_deref(),
                    Some("Storage" | "StorageV2")
                )
        }
        None => !source.has_field(body, "account_kind"),
    }
}

fn classic_target(source: &Source<'_>, body: Node<'_>) -> Target {
    let Some(reference) = source
        .field(body, "storage_account_id")
        .and_then(|field| source.reference_text(field.value))
    else {
        return Target::Unknown;
    };
    match direct_reference(&reference) {
        Some((ACCOUNT, label, "id")) => Target::Queue(label.to_owned()),
        _ => Target::Unknown,
    }
}

fn queue_target(source: &Source<'_>, body: Node<'_>, field: &str) -> Target {
    let Some(expression) = source.field(body, field).map(|field| field.value) else {
        return Target::Unknown;
    };
    if let Some((reference, suffix)) = source
        .template_text(expression)
        .as_deref()
        .and_then(|text| text.strip_prefix("${"))
        .and_then(|text| text.split_once('}'))
    {
        return match direct_reference(reference) {
            Some((ACCOUNT, label, "id")) if suffix == QUEUE_SERVICE => {
                Target::Queue(label.to_owned())
            }
            Some((ACCOUNT, _, "id"))
                if matches!(
                    suffix,
                    "" | "/blobServices/default"
                        | "/fileServices/default"
                        | "/tableServices/default"
                ) =>
            {
                Target::Other
            }
            Some((kind, _, "id")) if is_other_azure_target(kind) && suffix.is_empty() => {
                Target::Other
            }
            _ => Target::Unknown,
        };
    }
    if source
        .reference_text(expression)
        .as_deref()
        .and_then(direct_reference)
        .is_some_and(|(kind, _, field)| is_other_azure_target(kind) && field == "id")
    {
        return Target::Other;
    }
    Target::Unknown
}

fn is_other_azure_target(kind: &str) -> bool {
    kind.starts_with("azurerm_") && kind != CLASSIC
}

fn azapi_target(source: &Source<'_>, body: Node<'_>) -> Target {
    let Some(kind) = source
        .field(body, "type")
        .and_then(|field| source.string(field.value))
    else {
        return Target::Unknown;
    };
    let Some((kind, _)) = kind.split_once('@') else {
        return Target::Unknown;
    };
    if !kind.eq_ignore_ascii_case("Microsoft.Insights/diagnosticSettings") {
        return Target::Other;
    }
    if source.has_field(body, "parent_id") {
        queue_target(source, body, "parent_id")
    } else {
        // A resource_id on an AzAPI update can name the extension resource itself.
        Target::Unknown
    }
}

fn classic_logging(source: &Source<'_>, body: Node<'_>) -> Option<u8> {
    let blocks = source.complete_blocks(body, "logging")?;
    let [logging] = blocks.as_slice() else {
        return None;
    };
    let version = source.string(source.field(*logging, "version")?.value)?;
    if version != "1.0" {
        return None;
    }
    let mut operations = 0;
    for (operation, bit) in [("read", 1), ("write", 2), ("delete", 4)] {
        if source.boolean(source.field(*logging, operation)?.value)? {
            operations |= bit;
        }
    }
    Some(operations)
}

fn monitor_logging(source: &Source<'_>, body: Node<'_>) -> Option<Logging> {
    if ["log", "metric"].into_iter().any(|name| {
        source.has_block(body, name)
            || !source
                .complete_blocks(body, name)
                .is_some_and(|blocks| blocks.is_empty())
    }) {
        return None;
    }
    let name = source.string(source.field(body, "name")?.value)?;
    if name.trim().is_empty()
        || [
            "storage_account_id",
            "eventhub_authorization_rule_id",
            "partner_solution_id",
        ]
        .into_iter()
        .any(|field| source.has_field(body, field))
    {
        return None;
    }
    let sink = source
        .string(source.field(body, "log_analytics_workspace_id")?.value)?
        .to_ascii_lowercase();
    if !workspace_id(&sink) {
        return None;
    }

    let mut operations = 0;
    for block in source.complete_blocks(body, "enabled_log")? {
        if source.has_field(block, "category_group") || source.has_field(block, "enabled") {
            return None;
        }
        let category = source.string(source.field(block, "category")?.value)?;
        let bit = match category.as_str() {
            "StorageRead" => 1,
            "StorageWrite" => 2,
            "StorageDelete" => 4,
            _ => return None,
        };
        if operations & bit != 0 {
            return None;
        }
        operations |= bit;
    }
    if operations == 0 {
        let metrics = source.complete_blocks(body, "enabled_metric")?;
        let [metric] = metrics.as_slice() else {
            return None;
        };
        if source
            .string(source.field(*metric, "category")?.value)?
            .as_str()
            != "Transaction"
        {
            return None;
        }
    }
    Some(Logging::Monitor {
        name: name.to_ascii_lowercase(),
        sink,
        operations,
    })
}

fn workspace_id(id: &str) -> bool {
    let parts = id.split('/').collect::<Vec<_>>();
    matches!(
        parts.as_slice(),
        ["", "subscriptions", subscription, "resourcegroups", group,
         "providers", "microsoft.operationalinsights", "workspaces", name]
            if !subscription.is_empty() && !group.is_empty() && !name.is_empty()
    )
}

fn incomplete_logging(writes: &[Write]) -> Option<()> {
    let mut classic = None;
    let mut names = BTreeSet::new();
    let mut operations_by_sink = BTreeMap::new();
    for write in writes {
        match write.logging.as_ref()? {
            Logging::Classic(operations) => {
                if classic.replace(*operations).is_some() {
                    return None;
                }
            }
            Logging::Monitor {
                name,
                sink,
                operations,
            } => {
                if !names.insert(name) {
                    return None;
                }
                *operations_by_sink.entry(sink).or_insert(0) |= *operations;
            }
        }
    }
    (classic != Some(ALL_OPERATIONS)
        && !operations_by_sink
            .into_values()
            .any(|operations| operations == ALL_OPERATIONS))
    .then_some(())
}
