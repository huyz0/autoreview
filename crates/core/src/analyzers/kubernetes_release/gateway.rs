use std::collections::BTreeMap;

use autoreview_schema::{Location, Side};
use serde_json::Value;

use super::{
    inventory::{list, Id, Inventory, Resource},
    rules::GATEWAY_LOSS,
    Review,
};

const GROUP: &str = "gateway.networking.k8s.io";

#[derive(Eq, Ord, PartialEq, PartialOrd)]
enum Link {
    Parent {
        id: Id,
        section: Option<String>,
        port: Option<u64>,
    },
    Backend {
        id: Id,
        port: u64,
    },
}

pub(super) fn check(before: &Inventory<'_>, after: &Inventory<'_>, review: &mut Review<'_>) {
    let scope = review.scope;
    for (id, route) in after.unique().filter(|(id, route)| {
        id.group == GROUP && id.kind == "HTTPRoute" && route.managed_by(&scope.release)
    }) {
        let Some(prior) = before.get(id) else {
            continue;
        };
        let old = links(id, prior);
        let transition = RouteTransition {
            id,
            before,
            after,
            prior,
            route,
        };
        for (link, field) in links(id, route) {
            if let Some(old_field) = old.get(&link) {
                transition.compare_link(&link, old_field, &field, review);
            }
        }
    }
}

struct RouteTransition<'a> {
    id: &'a Id,
    before: &'a Inventory<'a>,
    after: &'a Inventory<'a>,
    prior: &'a Resource,
    route: &'a Resource,
}

impl RouteTransition<'_> {
    fn compare_link(&self, link: &Link, old_field: &str, field: &str, review: &mut Review<'_>) {
        if !review.scope.contracts.complete_gateways {
            if self.route.touches(review.changed)
                || dependency_changed(link, self.id, self.before, self.after, review.changed)
            {
                review.incomplete(
                    &GATEWAY_LOSS,
                    "Gateway, Service, Namespace and ReferenceGrant inventory is incomplete",
                );
            }
            return;
        }
        let previous = verdict(link, self.before, self.id, self.prior, Side::Old);
        if previous.allowed != Some(true) {
            return;
        }
        let current = verdict(link, self.after, self.id, self.route, Side::New);
        match current.allowed {
            Some(false) => {
                let mut related = previous.locations;
                related.extend(current.locations);
                related.push(self.prior.site(old_field, Side::Old));
                let name = link.destination();
                review.report(&GATEWAY_LOSS, self.route.site(field, Side::New), related, format!("HTTPRoute {} can no longer use {} {}/{} under the supplied listener, Service and reference rules.", self.id.name, name.kind, name.namespace, name.name));
            }
            None => review.incomplete(
                &GATEWAY_LOSS,
                "a route reference depends on an unresolved listener, namespace or backend",
            ),
            Some(true) => {}
        }
    }
}

impl Link {
    fn destination(&self) -> &Id {
        match self {
            Self::Parent { id, .. } | Self::Backend { id, .. } => id,
        }
    }
}

fn dependency_changed(
    link: &Link,
    route: &Id,
    before: &Inventory<'_>,
    after: &Inventory<'_>,
    changed: &std::collections::BTreeSet<&str>,
) -> bool {
    [before, after].iter().any(|inventory| {
        let destination = link.destination();
        inventory.unique().any(|(id, resource)| {
            let relevant = id == destination
                || match link {
                    Link::Parent { .. } => {
                        id.group.is_empty() && id.kind == "Namespace" && id.name == route.namespace
                    }
                    Link::Backend { .. } => {
                        id.group == GROUP
                            && id.kind == "ReferenceGrant"
                            && id.namespace == destination.namespace
                            && allows(resource, route, destination)
                    }
                };
            relevant && resource.touches(changed)
        })
    })
}

fn links(route: &Id, resource: &Resource) -> BTreeMap<Link, String> {
    let mut links = BTreeMap::new();
    for (index, parent) in list(resource.field("/spec/parentRefs")).iter().enumerate() {
        let Some(id) = reference_id(parent, route, GROUP, "Gateway") else {
            continue;
        };
        let section = parent["sectionName"].as_str().map(str::to_owned);
        let port = parent["port"].as_u64();
        links.insert(
            Link::Parent { id, section, port },
            format!("/spec/parentRefs/{index}"),
        );
    }
    for (rule_index, rule) in list(resource.field("/spec/rules")).iter().enumerate() {
        for (index, backend) in list(&rule["backendRefs"]).iter().enumerate() {
            let Some(id) = reference_id(backend, route, "", "Service") else {
                continue;
            };
            let Some(port) = backend["port"].as_u64() else {
                continue;
            };
            if backend["weight"].as_u64() != Some(0) {
                links.insert(
                    Link::Backend { id, port },
                    format!("/spec/rules/{rule_index}/backendRefs/{index}"),
                );
            }
        }
    }
    links
}

fn reference_id(
    reference: &Value,
    owner: &Id,
    expected_group: &str,
    expected_kind: &str,
) -> Option<Id> {
    let group = reference["group"].as_str().unwrap_or(expected_group);
    let kind = reference["kind"].as_str().unwrap_or(expected_kind);
    let name = reference["name"].as_str()?;
    (group == expected_group && kind == expected_kind).then(|| {
        Id::new(
            group,
            kind,
            reference["namespace"].as_str().unwrap_or(&owner.namespace),
            name,
        )
    })
}

struct Verdict {
    allowed: Option<bool>,
    locations: Vec<Location>,
}

fn verdict(
    link: &Link,
    inventory: &Inventory<'_>,
    route_id: &Id,
    route: &Resource,
    side: Side,
) -> Verdict {
    let endpoint = link.destination();
    match inventory.candidates(endpoint) {
        [] => Verdict {
            allowed: Some(false),
            locations: Vec::new(),
        },
        [resource] => match link {
            Link::Parent { section, port, .. } => listener(
                inventory,
                (endpoint, resource),
                (route_id, route),
                (section.as_deref(), *port),
                side,
            ),
            Link::Backend { port, .. } => {
                backend(inventory, route_id, (endpoint, resource), *port, side)
            }
        },
        _ => Verdict {
            allowed: None,
            locations: Vec::new(),
        },
    }
}

fn listener(
    inventory: &Inventory<'_>,
    (gateway_id, gateway): (&Id, &Resource),
    (route_id, route): (&Id, &Resource),
    (section, port): (Option<&str>, Option<u64>),
    side: Side,
) -> Verdict {
    let mut allowed = Some(false);
    let mut locations = Vec::new();
    for (index, item) in list(gateway.field("/spec/listeners")).iter().enumerate() {
        if section.is_some_and(|name| item["name"].as_str() != Some(name))
            || port.is_some_and(|port| item["port"].as_u64() != Some(port))
        {
            continue;
        }
        let pointer = format!("/spec/listeners/{index}");
        locations.push(gateway.site(&pointer, side));
        let accepted = listener_accepts(inventory, gateway_id, item, route_id, route);
        if accepted == Some(true) {
            return Verdict {
                allowed: accepted,
                locations,
            };
        }
        if accepted.is_none() {
            allowed = None;
        }
    }
    if locations.is_empty() {
        locations.push(gateway.site("/spec/listeners", side));
    }
    if let Some((_, namespace)) = inventory.unique().find(|(id, _)| {
        id.group.is_empty() && id.kind == "Namespace" && id.name == route_id.namespace
    }) {
        locations.push(namespace.site("/metadata/labels", side));
    }
    Verdict { allowed, locations }
}

fn listener_accepts(
    inventory: &Inventory<'_>,
    gateway: &Id,
    listener: &Value,
    route_id: &Id,
    route: &Resource,
) -> Option<bool> {
    if !matches!(listener["protocol"].as_str()?, "HTTP" | "HTTPS")
        || !hostnames_match(listener, route)
    {
        return Some(false);
    }
    let allowed = &listener["allowedRoutes"];
    let kinds = list(&allowed["kinds"]);
    if !kinds.is_empty()
        && !kinds.iter().any(|kind| {
            kind["group"].as_str().unwrap_or(GROUP) == GROUP
                && kind["kind"].as_str() == Some("HTTPRoute")
        })
    {
        return Some(false);
    }
    let namespaces = &allowed["namespaces"];
    match namespaces["from"].as_str().unwrap_or("Same") {
        "Same" => Some(route_id.namespace == gateway.namespace),
        "All" => Some(true),
        "Selector" => inventory.namespace_matches(&route_id.namespace, &namespaces["selector"]),
        _ => None,
    }
}

fn hostnames_match(listener: &Value, route: &Resource) -> bool {
    let Some(host) = listener["hostname"].as_str() else {
        return true;
    };
    let names = list(route.field("/spec/hostnames"));
    names.is_empty()
        || names
            .iter()
            .filter_map(Value::as_str)
            .any(|name| host == name || wildcard_match(host, name) || wildcard_match(name, host))
}

fn wildcard_match(pattern: &str, name: &str) -> bool {
    pattern
        .strip_prefix('*')
        .is_some_and(|suffix| name.ends_with(suffix) && name.len() > suffix.len())
}

fn backend(
    inventory: &Inventory<'_>,
    route: &Id,
    (target, service): (&Id, &Resource),
    port: u64,
    side: Side,
) -> Verdict {
    let mut locations = vec![service.site("/spec/ports", side)];
    if service.field("/spec/type").as_str() == Some("ExternalName") {
        return Verdict {
            allowed: None,
            locations,
        };
    }
    let exists = list(service.field("/spec/ports"))
        .iter()
        .any(|entry| entry["port"].as_u64() == Some(port));
    let allowed = exists
        && (route.namespace == target.namespace
            || inventory.unique().any(|(id, grant)| {
                if id.group == GROUP
                    && id.kind == "ReferenceGrant"
                    && id.namespace == target.namespace
                    && allows(grant, route, target)
                {
                    locations.push(grant.site("/spec", side));
                    true
                } else {
                    false
                }
            }));
    Verdict {
        allowed: Some(allowed),
        locations,
    }
}

fn allows(grant: &Resource, route: &Id, target: &Id) -> bool {
    list(grant.field("/spec/from")).iter().any(|source| {
        source["group"].as_str() == Some(GROUP)
            && source["kind"].as_str() == Some("HTTPRoute")
            && source["namespace"].as_str() == Some(&route.namespace)
    }) && list(grant.field("/spec/to")).iter().any(|destination| {
        destination["group"].as_str() == Some("")
            && destination["kind"].as_str() == Some("Service")
            && destination["name"]
                .as_str()
                .is_none_or(|name| name == target.name)
    })
}
