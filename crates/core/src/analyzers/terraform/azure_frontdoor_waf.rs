use std::collections::{BTreeMap, BTreeSet};

use autoreview_schema::{AgentFinding, Location};
use tree_sitter::Node;

use super::{
    location,
    module_context::direct_reference,
    syntax::{Resource, Source},
    Rule, TOOL,
};

pub(in crate::analyzers) const RULE: Rule = Rule {
    id: "terraform-azure-front-door-waf-association",
    category: "security",
    subcategory: "access-control.network",
    tool: TOOL,
    title: "Azure Front Door route lacks an enabled WAF association",
    reference: "https://learn.microsoft.com/en-us/azure/frontdoor/secure-front-door",
    enabled_by: "artifactChecks.terraformPolicies.azurePerimeterRequirements",
};

const PROFILE: &str = "azurerm_cdn_frontdoor_profile";
const ENDPOINT: &str = "azurerm_cdn_frontdoor_endpoint";
const CUSTOM: &str = "azurerm_cdn_frontdoor_custom_domain";
const ROUTE: &str = "azurerm_cdn_frontdoor_route";
const CUSTOM_ASSOCIATION: &str = "azurerm_cdn_frontdoor_custom_domain_association";
const SECURITY: &str = "azurerm_cdn_frontdoor_security_policy";
const FIREWALL: &str = "azurerm_cdn_frontdoor_firewall_policy";
const PROFILE_ID: &str = "cdn_frontdoor_profile_id";

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum DomainAddress {
    Endpoint(String),
    Custom(String),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Sku {
    Standard,
    Premium,
}

enum PolicySku {
    Literal(Sku),
    Profile(String),
}

struct Domain {
    profile: String,
    enabled: Option<bool>,
    declaration: Location,
}

struct Route {
    endpoint: String,
    default_domain: bool,
    custom_domains: BTreeSet<String>,
    declaration: Location,
}

struct Firewall {
    sku: PolicySku,
    enabled: bool,
    setting: Location,
}

struct Association {
    firewall: String,
    binding: Location,
}

#[derive(Default)]
pub(super) struct Module {
    profiles: BTreeMap<String, Option<Sku>>,
    domains: BTreeMap<DomainAddress, Option<Domain>>,
    routes: BTreeMap<String, Option<Route>>,
    firewalls: BTreeMap<String, Option<Firewall>>,
    associations: BTreeMap<String, BTreeMap<DomainAddress, Option<Association>>>,
    unresolved_profile_associations: BTreeSet<String>,
    unresolved_association: bool,
    custom_links: BTreeMap<String, Option<BTreeSet<String>>>,
    unresolved_custom_link: bool,
}

pub(super) fn relates_to(kind: &str) -> bool {
    matches!(
        kind,
        PROFILE | ENDPOINT | CUSTOM | ROUTE | CUSTOM_ASSOCIATION | SECURITY | FIREWALL
    )
}

impl Module {
    pub(super) fn inspect(
        &mut self,
        path: &str,
        source: &Source<'_>,
        kind: &str,
        resource: &Resource<'_>,
        selected_route: bool,
    ) {
        let body = resource.body;
        let singleton = !source.has_field(body, "count") && !source.has_field(body, "for_each");
        match kind {
            SECURITY => self.inspect_security(path, source, resource, singleton),
            CUSTOM_ASSOCIATION => self.inspect_custom_link(source, body, singleton),
            _ => {
                let Some(name) = source.key_name(resource.name) else {
                    return;
                };
                match kind {
                    PROFILE => insert_once(
                        &mut self.profiles,
                        name,
                        singleton
                            .then(|| {
                                source
                                    .string(source.field(body, "sku_name")?.value)
                                    .as_deref()
                                    .and_then(sku)
                            })
                            .flatten(),
                    ),
                    ENDPOINT | CUSTOM => {
                        let address = if kind == ENDPOINT {
                            DomainAddress::Endpoint(name)
                        } else {
                            DomainAddress::Custom(name)
                        };
                        let domain = singleton
                            .then(|| {
                                Some(Domain {
                                    profile: reference(source, body, PROFILE_ID, PROFILE)?,
                                    enabled: if kind == ENDPOINT {
                                        default_true(source, body, "enabled")
                                    } else {
                                        Some(true)
                                    },
                                    declaration: location(
                                        path,
                                        resource.site,
                                        "Front Door domain declaration",
                                    ),
                                })
                            })
                            .flatten();
                        insert_once(&mut self.domains, address, domain);
                    }
                    ROUTE => insert_once(
                        &mut self.routes,
                        name,
                        (singleton && selected_route)
                            .then(|| route(path, source, resource))
                            .flatten(),
                    ),
                    FIREWALL => insert_once(
                        &mut self.firewalls,
                        name,
                        singleton
                            .then(|| firewall(path, source, resource))
                            .flatten(),
                    ),
                    _ => {}
                }
            }
        }
    }

    fn inspect_security(
        &mut self,
        path: &str,
        source: &Source<'_>,
        resource: &Resource<'_>,
        singleton: bool,
    ) {
        let body = resource.body;
        if zero_count(source, body) {
            return;
        }
        let Some(profile) = reference(source, body, PROFILE_ID, PROFILE) else {
            self.unresolved_association = true;
            return;
        };
        let Some((domains, binding)) = singleton.then(|| security_domains(source, body)).flatten()
        else {
            self.unresolved_profile_associations.insert(profile);
            return;
        };
        let policies = self.associations.entry(profile).or_default();
        let field = source.field(binding, "cdn_frontdoor_firewall_policy_id");
        let firewall = reference(
            source,
            binding,
            "cdn_frontdoor_firewall_policy_id",
            FIREWALL,
        );
        for domain in domains {
            let association = firewall
                .as_ref()
                .zip(field.as_ref())
                .map(|(firewall, field)| Association {
                    firewall: firewall.clone(),
                    binding: location(path, field.site, "Front Door firewall policy association"),
                });
            insert_once(policies, domain, association);
        }
    }

    fn inspect_custom_link(&mut self, source: &Source<'_>, body: Node<'_>, singleton: bool) {
        if zero_count(source, body) {
            return;
        }
        let Some(routes) = references(source, body, "cdn_frontdoor_route_ids", ROUTE)
            .filter(|routes| !routes.is_empty())
        else {
            self.unresolved_custom_link = true;
            return;
        };
        let domain = singleton
            .then(|| reference(source, body, "cdn_frontdoor_custom_domain_id", CUSTOM))
            .flatten();
        for route in routes {
            let existing = self
                .custom_links
                .entry(route)
                .or_insert_with(|| Some(BTreeSet::new()));
            match (existing.as_mut(), domain.as_ref()) {
                (Some(domains), Some(domain)) => {
                    domains.insert(domain.clone());
                }
                (_, None) => *existing = None,
                (None, Some(_)) => {}
            }
        }
    }

    pub(super) fn needs_siblings(&self) -> bool {
        self.routes.values().any(Option::is_some)
    }

    pub(super) fn findings(mut self) -> Vec<AgentFinding> {
        if self.unresolved_association || self.unresolved_custom_link {
            return Vec::new();
        }
        for (profile, bindings) in &self.associations {
            if bindings.keys().any(|address| {
                self.domains
                    .get(address)
                    .and_then(Option::as_ref)
                    .is_none_or(|domain| domain.profile != *profile)
            }) {
                self.unresolved_profile_associations.insert(profile.clone());
            }
        }
        self.routes
            .iter()
            .filter_map(|(name, route)| self.finding(name, route.as_ref()?))
            .collect()
    }

    fn finding(&self, name: &str, route: &Route) -> Option<AgentFinding> {
        if let Some(linked) = self.custom_links.get(name) {
            if !linked.as_ref()?.is_subset(&route.custom_domains) {
                return None;
            }
        }
        let default = DomainAddress::Endpoint(route.endpoint.clone());
        let endpoint = self.domains.get(&default)?.as_ref()?;
        if endpoint.enabled != Some(true) {
            return None;
        }
        let profile = &endpoint.profile;
        let sku = *self.profiles.get(profile)?.as_ref()?;
        if self.unresolved_profile_associations.contains(profile) {
            return None;
        }
        let domains = route.default_domain.then_some(default).into_iter().chain(
            route
                .custom_domains
                .iter()
                .cloned()
                .map(DomainAddress::Custom),
        );
        let associations = self.associations.get(profile);
        let mut missing = None;
        let mut disabled = None;
        for address in domains {
            let domain = self.domains.get(&address)?.as_ref()?;
            if domain.profile != *profile {
                return None;
            }
            let Some(association) = associations.and_then(|bindings| bindings.get(&address)) else {
                missing.get_or_insert(&domain.declaration);
                continue;
            };
            let association = association.as_ref()?;
            let firewall = self.firewalls.get(&association.firewall)?.as_ref()?;
            let policy_sku = match &firewall.sku {
                PolicySku::Literal(sku) => *sku,
                PolicySku::Profile(name) => *self.profiles.get(name)?.as_ref()?,
            };
            if policy_sku != sku {
                return None;
            }
            if !firewall.enabled {
                disabled.get_or_insert((&association.binding, &firewall.setting));
            }
        }
        let message = match (missing, disabled) {
            (Some(_), Some(_)) => "This route has a domain without a declared WAF association and a domain with an explicitly disabled firewall. Associate an enabled policy with each served domain.",
            (Some(_), None) => "This route has a domain without a matching WAF association declared in the module. Associate an enabled Front Door firewall policy with the domain.",
            (None, Some(_)) => "This route has a domain associated with an explicitly disabled Front Door firewall policy. Enable the policy or associate an enabled one.",
            (None, None) => return None,
        };
        let site = &route.declaration;
        let mut finding = RULE.finding(&site.path, site.range, &site.snippet, message.into());
        let mut related: Vec<_> = missing.cloned().into_iter().collect();
        if let Some((binding, setting)) = disabled {
            related.extend([(*binding).clone(), (*setting).clone()]);
        }
        finding.related_locations = Some(related);
        Some(finding)
    }
}

fn route(path: &str, source: &Source<'_>, resource: &Resource<'_>) -> Option<Route> {
    let body = resource.body;
    if !default_true(source, body, "enabled")? {
        return None;
    }
    let endpoint = reference(source, body, "cdn_frontdoor_endpoint_id", ENDPOINT)?;
    let default_domain = default_true(source, body, "link_to_default_domain")?;
    let custom_domains = references(source, body, "cdn_frontdoor_custom_domain_ids", CUSTOM)?;
    (default_domain || !custom_domains.is_empty()).then(|| Route {
        endpoint,
        default_domain,
        custom_domains,
        declaration: location(path, resource.site, "Front Door route"),
    })
}

fn firewall(path: &str, source: &Source<'_>, resource: &Resource<'_>) -> Option<Firewall> {
    let body = resource.body;
    let value = source.field(body, "sku_name")?.value;
    let sku = match source.string(value).as_deref().and_then(sku) {
        Some(sku) => PolicySku::Literal(sku),
        None => {
            let raw = source.reference_text(value)?;
            let (PROFILE, label, "sku_name") = direct_reference(&raw)? else {
                return None;
            };
            PolicySku::Profile(label.into())
        }
    };
    let enabled = default_true(source, body, "enabled")?;
    let setting = source
        .field(body, "enabled")
        .map_or(resource.site, |field| field.site);
    Some(Firewall {
        sku,
        enabled,
        setting: location(path, setting, "Front Door firewall enabled setting"),
    })
}

fn security_domains<'tree>(
    source: &Source<'_>,
    body: Node<'tree>,
) -> Option<(BTreeSet<DomainAddress>, Node<'tree>)> {
    let security = one_block(source, body, "security_policies")?;
    let firewall = one_block(source, security, "firewall")?;
    let association = one_block(source, firewall, "association")?;
    let patterns =
        source.literal_sequence(source.field(association, "patterns_to_match")?.value)?;
    let [pattern] = patterns.as_slice() else {
        return None;
    };
    if source.string(*pattern).as_deref() != Some("/*") {
        return None;
    }
    let domains: BTreeSet<_> = source
        .complete_blocks(association, "domain")?
        .into_iter()
        .map(|domain| {
            let value = source.field(domain, "cdn_frontdoor_domain_id")?.value;
            let raw = source.reference_text(value)?;
            match direct_reference(&raw)? {
                (ENDPOINT, label, "id") => Some(DomainAddress::Endpoint(label.into())),
                (CUSTOM, label, "id") => Some(DomainAddress::Custom(label.into())),
                _ => None,
            }
        })
        .collect::<Option<_>>()?;
    (!domains.is_empty()).then_some((domains, firewall))
}

fn sku(value: &str) -> Option<Sku> {
    match value {
        "Standard_AzureFrontDoor" => Some(Sku::Standard),
        "Premium_AzureFrontDoor" => Some(Sku::Premium),
        _ => None,
    }
}

fn one_block<'tree>(source: &Source<'_>, body: Node<'tree>, key: &str) -> Option<Node<'tree>> {
    match source.complete_blocks(body, key)?.as_slice() {
        [one] => Some(*one),
        _ => None,
    }
}

fn reference(source: &Source<'_>, body: Node<'_>, key: &str, resource: &str) -> Option<String> {
    identifier(source, source.field(body, key)?.value, resource)
}

fn identifier(source: &Source<'_>, value: Node<'_>, resource: &str) -> Option<String> {
    let raw = source.reference_text(value)?;
    let (kind, label, "id") = direct_reference(&raw)? else {
        return None;
    };
    (kind == resource).then(|| label.into())
}

fn references(
    source: &Source<'_>,
    body: Node<'_>,
    key: &str,
    resource: &str,
) -> Option<BTreeSet<String>> {
    match source.field(body, key) {
        Some(field) if source.is_null(field.value) => Some(BTreeSet::new()),
        Some(field) => source
            .literal_sequence(field.value)?
            .into_iter()
            .map(|item| identifier(source, item, resource))
            .collect(),
        None if !source.has_field(body, key) => Some(BTreeSet::new()),
        None => None,
    }
}

fn default_true(source: &Source<'_>, body: Node<'_>, key: &str) -> Option<bool> {
    match source.field(body, key) {
        Some(field) if source.is_null(field.value) => Some(true),
        Some(field) => source.coerced_boolean(field.value),
        None if !source.has_field(body, key) => Some(true),
        None => None,
    }
}

fn zero_count(source: &Source<'_>, body: Node<'_>) -> bool {
    source
        .field(body, "count")
        .and_then(|field| source.unsigned_integer(field.value))
        == Some(0)
}

fn insert_once<K: Ord, V>(map: &mut BTreeMap<K, Option<V>>, key: K, value: Option<V>) {
    map.entry(key)
        .and_modify(|existing| *existing = None)
        .or_insert(value);
}
