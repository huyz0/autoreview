use std::collections::BTreeMap;

use autoreview_schema::{AgentFinding, Location};
use tree_sitter::Node;

use super::{
    location,
    module_context::direct_reference,
    syntax::{Resource, Source},
    Rule, TOOL,
};

pub(in crate::analyzers) const RULE: Rule = Rule {
    id: "terraform-azure-perimeter-requirements",
    category: "security",
    subcategory: "access-control.network",
    tool: TOOL,
    title: "Azure gateway does not meet the selected perimeter policy",
    reference:
        "https://learn.microsoft.com/en-us/azure/web-application-firewall/ag/policy-overview",
    enabled_by: "artifactChecks.terraformPolicies.azurePerimeterRequirements",
};

const GATEWAY: &str = "azurerm_application_gateway";
const POLICY: &str = "azurerm_web_application_firewall_policy";

#[derive(Default)]
pub(super) struct Module {
    gateways: BTreeMap<String, Option<Gateway>>,
    disabled_policies: BTreeMap<String, Option<Location>>,
}

struct Gateway {
    type_location: Location,
    protection: Protection,
}

enum Protection {
    StandardTier(Location),
    InlineDisabled(Location),
    Linked(PolicyLink),
}

struct PolicyLink {
    name: String,
    location: Location,
}

pub(super) fn relates_to(kind: &str) -> bool {
    matches!(kind, GATEWAY | POLICY)
}

impl Module {
    pub(super) fn inspect(
        &mut self,
        path: &str,
        source: &Source<'_>,
        kind: &str,
        resource: &Resource<'_>,
        check_gateway: bool,
    ) {
        let Some(name) = source.key_name(resource.name) else {
            return;
        };
        let singleton = !source.has_field(resource.body, "count")
            && !source.has_field(resource.body, "for_each");
        match kind {
            GATEWAY => {
                let gateway = (singleton && check_gateway)
                    .then(|| gateway(path, source, resource))
                    .flatten();
                self.gateways
                    .entry(name)
                    .and_modify(|existing| *existing = None)
                    .or_insert(gateway);
            }
            POLICY => {
                let disabled = singleton
                    .then(|| disabled_policy(path, source, resource.body))
                    .flatten();
                self.disabled_policies
                    .entry(name)
                    .and_modify(|existing| *existing = None)
                    .or_insert(disabled);
            }
            _ => {}
        }
    }

    pub(super) fn needs_siblings(&self) -> bool {
        self.gateways.values().any(Option::is_some)
    }

    pub(super) fn findings(self) -> Vec<AgentFinding> {
        self.gateways
            .into_values()
            .flatten()
            .filter_map(|gateway| {
                let mut related = vec![gateway.type_location];
                let (site, message) = match gateway.protection {
                    Protection::StandardTier(site) => (
                        site,
                        "This Standard_v2 gateway serves a Basic route without WAF. Use WAF_v2 and attach an enabled policy for the selected listener.",
                    ),
                    Protection::InlineDisabled(site) => (
                        site,
                        "The inline WAF configuration for this route explicitly disables WAF. Attach an enabled WAF policy.",
                    ),
                    Protection::Linked(link) => {
                        related.push(self.disabled_policies.get(&link.name)?.as_ref()?.clone());
                        (
                            link.location,
                            "The WAF policy associated with this route is explicitly disabled. Enable the effective policy or attach an enabled policy to the selected listener.",
                        )
                    }
                };
                let mut finding = RULE.finding(&site.path, site.range, &site.snippet, message.into());
                finding.related_locations = Some(related);
                Some(finding)
            })
            .collect()
    }
}

fn gateway(path: &str, source: &Source<'_>, resource: &Resource<'_>) -> Option<Gateway> {
    let body = resource.body;
    let skus = source.complete_blocks(body, "sku")?;
    let [sku] = skus.as_slice() else {
        return None;
    };
    let tier = literal(source, *sku, "tier")?;
    if !matches!(tier.as_str(), "Standard_v2" | "WAF_v2") || literal(source, *sku, "name")? != tier
    {
        return None;
    }
    let listener = basic_listener(source, body)?;
    let inline = source.complete_blocks(body, "waf_configuration")?;
    // The explicit listener binding takes precedence over the gateway binding.
    let link = match policy_link(path, source, listener)? {
        Some(link) => Some(link),
        None => policy_link(path, source, body)?,
    };
    let protection = match (tier.as_str(), inline.as_slice(), link) {
        ("Standard_v2", [], None) => {
            Protection::StandardTier(location(path, resource.site, "Standard_v2 gateway"))
        }
        ("WAF_v2", [inline], None) => {
            Protection::InlineDisabled(disabled_setting(path, source, *inline)?)
        }
        ("WAF_v2", [], Some(link)) => Protection::Linked(link),
        _ => return None,
    };
    Some(Gateway {
        type_location: location(path, resource.kind, "Application Gateway resource"),
        protection,
    })
}

fn basic_listener<'tree>(source: &Source<'_>, body: Node<'tree>) -> Option<Node<'tree>> {
    if !source.complete_blocks(body, "url_path_map")?.is_empty() {
        return None;
    }
    let listeners = source.complete_blocks(body, "http_listener")?;
    let [listener] = listeners.as_slice() else {
        return None;
    };
    let routes = source.complete_blocks(body, "request_routing_rule")?;
    let [route] = routes.as_slice() else {
        return None;
    };
    if literal(source, *route, "rule_type")?.as_str() != "Basic"
        || literal(source, *route, "http_listener_name")? != literal(source, *listener, "name")?
        || source.has_field(*route, "url_path_map_name")
        || source.has_field(*route, "redirect_configuration_name")
    {
        return None;
    }
    for (owner, field, kind) in [
        (
            *listener,
            "frontend_ip_configuration_name",
            "frontend_ip_configuration",
        ),
        (*listener, "frontend_port_name", "frontend_port"),
        (*route, "backend_address_pool_name", "backend_address_pool"),
        (
            *route,
            "backend_http_settings_name",
            "backend_http_settings",
        ),
    ] {
        let name = literal(source, owner, field)?;
        let mut matches = 0;
        for block in source.complete_blocks(body, kind)? {
            if literal(source, block, "name")? == name {
                matches += 1;
            }
        }
        if matches != 1 {
            return None;
        }
    }
    Some(*listener)
}

fn literal(source: &Source<'_>, body: Node<'_>, name: &str) -> Option<String> {
    source
        .string(source.field(body, name)?.value)
        .filter(|value| !value.is_empty())
}

fn policy_link(path: &str, source: &Source<'_>, scope: Node<'_>) -> Option<Option<PolicyLink>> {
    let field = match source.field(scope, "firewall_policy_id") {
        Some(field) if source.is_null(field.value) => return Some(None),
        Some(field) => field,
        None if !source.has_field(scope, "firewall_policy_id") => return Some(None),
        None => return None,
    };
    let reference = source.reference_text(field.value)?;
    let (POLICY, name, "id") = direct_reference(&reference)? else {
        return None;
    };
    Some(Some(PolicyLink {
        name: name.into(),
        location: location(path, field.site, "firewall_policy_id"),
    }))
}

fn disabled_policy(path: &str, source: &Source<'_>, body: Node<'_>) -> Option<Location> {
    let settings = source.complete_blocks(body, "policy_settings")?;
    let [settings] = settings.as_slice() else {
        return None;
    };
    disabled_setting(path, source, *settings)
}

fn disabled_setting(path: &str, source: &Source<'_>, body: Node<'_>) -> Option<Location> {
    let field = source.field(body, "enabled")?;
    (source.coerced_boolean(field.value) == Some(false))
        .then(|| location(path, field.site, "WAF enabled = false"))
}
