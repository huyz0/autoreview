use std::collections::BTreeMap;

use autoreview_schema::{AgentFinding, Location};
use tree_sitter::Node;

use super::module_context::direct_reference;
use super::syntax::{Resource, Source};
use super::{location, resource_finding, Rule, TOOL};

pub(super) const ACCOUNT: &str = "azurerm_storage_account";
const FIREWALL: &str = "azurerm_storage_account_network_rules";

pub(in crate::analyzers) const RULE: Rule = Rule {
    id: "terraform-azure-storage-trusted-service-bypass-required",
    category: "security",
    subcategory: "access-control.network",
    title: "Selected storage account omits the required Azure trusted-service bypass",
    reference: "https://learn.microsoft.com/en-us/azure/storage/common/storage-network-security-manage-exceptions",
    enabled_by: "artifactChecks.terraformPolicies.azureStorageTrustedServiceBypass",
    tool: TOOL,
};

pub(super) fn relates_to(kind: &str) -> bool {
    matches!(kind, ACCOUNT | FIREWALL)
}

#[derive(Default)]
pub(super) struct Module {
    accounts: BTreeMap<String, Vec<Account>>,
    firewalls: BTreeMap<String, Vec<Firewall>>,
    unresolved_firewall: bool,
}

struct Account {
    selected: bool,
    singleton: bool,
    changed: bool,
    declaration: Location,
    inline: InlineRules,
}

enum InlineRules {
    Absent,
    Present(Option<Box<AgentFinding>>),
    Unresolved,
}

struct Firewall {
    singleton: bool,
    changed: bool,
    finding: Option<AgentFinding>,
}

impl Module {
    pub(super) fn needs_siblings(&self) -> bool {
        !self.accounts.is_empty() || !self.firewalls.is_empty() || self.unresolved_firewall
    }

    pub(super) fn inspect(
        &mut self,
        path: &str,
        source: &Source<'_>,
        kind: &str,
        resource: &Resource<'_>,
        changed: bool,
        selected: bool,
    ) {
        let singleton = ["count", "for_each"]
            .into_iter()
            .all(|key| !source.has_field(resource.body, key));
        match kind {
            ACCOUNT => {
                let Some(name) = source.key_name(resource.name) else {
                    return;
                };
                let inline = match source
                    .complete_blocks(resource.body, "network_rules")
                    .as_deref()
                {
                    Some([]) => InlineRules::Absent,
                    Some([body]) => InlineRules::Present(
                        missing_bypass(path, source, resource, *body).map(Box::new),
                    ),
                    _ => InlineRules::Unresolved,
                };
                self.accounts.entry(name).or_default().push(Account {
                    selected,
                    singleton,
                    changed,
                    declaration: location(
                        path,
                        resource.site,
                        "Selected storage account declaration",
                    ),
                    inline,
                });
            }
            FIREWALL => {
                let owner = source
                    .field(resource.body, "storage_account_id")
                    .and_then(|field| source.reference_text(field.value))
                    .and_then(|reference| match direct_reference(&reference) {
                        Some((ACCOUNT, owner, "id")) => Some(owner.to_owned()),
                        _ => None,
                    });
                let Some(owner) = owner else {
                    self.unresolved_firewall = true;
                    return;
                };
                self.firewalls.entry(owner).or_default().push(Firewall {
                    singleton,
                    changed,
                    finding: missing_bypass(path, source, resource, resource.body),
                });
            }
            _ => {}
        }
    }

    pub(super) fn findings(&self) -> Vec<AgentFinding> {
        if self.unresolved_firewall {
            return Vec::new();
        }
        self.accounts
            .iter()
            .filter_map(|(name, declarations)| {
                let [account] = declarations.as_slice() else {
                    return None;
                };
                if !account.selected || !account.singleton {
                    return None;
                }
                let writers = self.firewalls.get(name).map_or(&[][..], Vec::as_slice);
                match (&account.inline, writers) {
                    (InlineRules::Present(finding), []) if account.changed => {
                        finding.as_deref().cloned()
                    }
                    (InlineRules::Absent, [writer])
                        if writer.singleton && (writer.changed || account.changed) =>
                    {
                        let mut finding = writer.finding.clone()?;
                        finding
                            .related_locations
                            .get_or_insert_default()
                            .push(account.declaration.clone());
                        Some(finding)
                    }
                    _ => None,
                }
            })
            .collect()
    }
}

fn missing_bypass(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
    body: Node<'_>,
) -> Option<AgentFinding> {
    let action = source.field(body, "default_action")?;
    if source.string(action.value).as_deref() != Some("Deny") {
        return None;
    }
    let bypass = source.field(body, "bypass")?;
    let values = source.sequence(bypass.value)?;
    let values: Vec<_> = values
        .into_iter()
        .map(|value| source.string(value))
        .collect::<Option<_>>()?;
    let missing = match values.as_slice() {
        [value] if value == "None" => true,
        [_, ..] => values
            .iter()
            .all(|value| matches!(value.as_str(), "Logging" | "Metrics")),
        [] => false,
    };
    missing.then(|| {
        let mut finding = resource_finding(
            &RULE, path, resource, bypass.site, "bypass",
            "Include AzureServices in bypass for this selected account's required trusted-service integration.",
        );
        finding.related_locations.get_or_insert_default().push(location(path, action.site, "Storage firewall default action is Deny"));
        finding
    })
}
