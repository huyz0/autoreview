use anyhow::Result;
use autoreview_schema::{Location, Side};
use serde::Deserialize;
use serde_json::Value;

use super::{
    inventory::{list, selector_matches, Id, Inventory, Resource},
    rules::NEW_NETWORK_PATH,
    Review,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Connection {
    source: Id,
    target: Id,
    protocol: Protocol,
    port: u16,
}

#[derive(Clone, Copy, Deserialize)]
enum Protocol {
    #[serde(rename = "TCP")]
    Tcp,
    #[serde(rename = "UDP")]
    Udp,
    #[serde(rename = "SCTP")]
    Sctp,
}

impl Protocol {
    fn api_name(self) -> &'static str {
        match self {
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
            Self::Sctp => "SCTP",
        }
    }
}

impl Connection {
    pub fn validate(&self) -> Result<()> {
        anyhow::ensure!(
            self.port > 0
                && [&self.source, &self.target]
                    .iter()
                    .all(|id| id.group.is_empty()
                        && id.kind == "Pod"
                        && !id.namespace.is_empty()
                        && !id.name.is_empty())
                && self.source != self.target,
            "network evidence requires distinct named Pod endpoints and a positive port"
        );
        Ok(())
    }
}

pub(super) fn check(before: &Inventory<'_>, after: &Inventory<'_>, review: &mut Review<'_>) {
    let scope = review.scope;
    for connection in &scope.contracts.network_paths {
        if !scope.contracts.complete_network_policies {
            review.incomplete(&NEW_NETWORK_PATH, "a connection requires complete endpoint, namespace and effective NetworkPolicy inventory");
            return;
        }
        let (Some(old), Some(new)) = (Pods::get(before, connection), Pods::get(after, connection))
        else {
            review.incomplete(
                &NEW_NETWORK_PATH,
                "a network endpoint is absent, ambiguous or uses hostNetwork",
            );
            continue;
        };
        if !new.source.resource.managed_by(&scope.release)
            && !new.target.resource.managed_by(&scope.release)
        {
            continue;
        }
        let previous = policies(before, &old, connection, Side::Old);
        let current = policies(after, &new, connection, Side::New);
        if previous.allowed.is_none() || current.allowed.is_none() {
            review.incomplete(
                &NEW_NETWORK_PATH,
                "a relevant peer, port or address rule could not be resolved",
            );
        }
        if previous.allowed == Some(false) && current.allowed == Some(true) {
            let mut related = previous.locations;
            related.extend(current.locations);
            related.push(new.source.resource.site("/metadata/labels", Side::New));
            related.push(old.target.resource.site("/metadata/labels", Side::Old));
            related.push(old.source.resource.site("/metadata/labels", Side::Old));
            review.report(&NEW_NETWORK_PATH, new.target.resource.site("/metadata/labels", Side::New), related, format!("The combined ingress and egress policies now allow {} {} from pod {}/{} to pod {}/{}.", connection.protocol.api_name(), connection.port, connection.source.namespace, connection.source.name, connection.target.namespace, connection.target.name));
        }
    }
}

struct Pod<'a> {
    id: &'a Id,
    resource: &'a Resource,
}
struct Pods<'a> {
    source: Pod<'a>,
    target: Pod<'a>,
}

impl<'a> Pods<'a> {
    fn get(inventory: &Inventory<'a>, link: &'a Connection) -> Option<Self> {
        let source = inventory.get(&link.source)?;
        let target = inventory.get(&link.target)?;
        if [source, target].iter().any(|pod| {
            pod.field("/apiVersion").as_str() != Some("v1")
                || pod.field("/spec/hostNetwork").as_bool() == Some(true)
        }) {
            return None;
        }
        Some(Self {
            source: Pod {
                id: &link.source,
                resource: source,
            },
            target: Pod {
                id: &link.target,
                resource: target,
            },
        })
    }
}

#[derive(Clone, Copy)]
enum Direction {
    Ingress,
    Egress,
}

impl Direction {
    fn rule_field(self) -> &'static str {
        match self {
            Self::Ingress => "ingress",
            Self::Egress => "egress",
        }
    }

    fn peer_field(self) -> &'static str {
        match self {
            Self::Ingress => "from",
            Self::Egress => "to",
        }
    }

    fn selects(self, policy: &Resource) -> bool {
        let declared = policy.field("/spec/policyTypes");
        if declared.is_null() || list(declared).is_empty() {
            return matches!(self, Self::Ingress) || !list(policy.field("/spec/egress")).is_empty();
        }
        let api_name = match self {
            Self::Ingress => "Ingress",
            Self::Egress => "Egress",
        };
        list(declared)
            .iter()
            .any(|kind| kind.as_str() == Some(api_name))
    }
}

struct Reachability {
    allowed: Option<bool>,
    locations: Vec<Location>,
}

fn policies(
    inventory: &Inventory<'_>,
    pods: &Pods<'_>,
    link: &Connection,
    side: Side,
) -> Reachability {
    let ingress = direction(inventory, pods, link, Direction::Ingress, side);
    let egress = direction(inventory, pods, link, Direction::Egress, side);
    let mut locations = ingress.locations;
    locations.extend(egress.locations);
    for namespace in [&link.source.namespace, &link.target.namespace] {
        if let Some((_, object)) = inventory
            .unique()
            .find(|(id, _)| id.group.is_empty() && id.kind == "Namespace" && id.name == *namespace)
        {
            locations.extend(object.proof("/metadata/labels", side));
        }
    }
    Reachability {
        allowed: both(ingress.allowed, egress.allowed),
        locations,
    }
}

fn direction(
    inventory: &Inventory<'_>,
    pods: &Pods<'_>,
    link: &Connection,
    direction: Direction,
    side: Side,
) -> Reachability {
    let (subject, peer) = match direction {
        Direction::Ingress => (&pods.target, &pods.source),
        Direction::Egress => (&pods.source, &pods.target),
    };
    let mut isolates = false;
    let mut allowed = Some(false);
    let mut uncertain_selection = false;
    let mut locations = Vec::new();
    for (id, candidates) in inventory.entries() {
        if id.group != "networking.k8s.io"
            || id.kind != "NetworkPolicy"
            || id.namespace != subject.id.namespace
        {
            continue;
        }
        let [policy] = candidates else {
            uncertain_selection = true;
            continue;
        };
        if policy.field("/apiVersion").as_str() != Some("networking.k8s.io/v1") {
            uncertain_selection = true;
            continue;
        }
        if !direction.selects(policy) {
            continue;
        }
        match selector_matches(
            policy.field("/spec/podSelector"),
            subject.resource.field("/metadata/labels"),
        ) {
            Some(true) => isolates = true,
            Some(false) => continue,
            None => {
                uncertain_selection = true;
                continue;
            }
        }
        let field = format!("/spec/{}", direction.rule_field());
        locations.extend(policy.proof(&field, side));
        locations.extend(policy.proof("/spec/podSelector", side));
        locations.extend(policy.proof("/spec/policyTypes", side));
        let accepted = any(list(policy.field(&field)).iter().map(|rule| {
            let peers = list(&rule[direction.peer_field()]);
            let ports = list(&rule["ports"]);
            both(
                if peers.is_empty() {
                    Some(true)
                } else {
                    any(peers
                        .iter()
                        .map(|candidate| peer_matches(candidate, subject, peer, inventory)))
                },
                if ports.is_empty() {
                    Some(true)
                } else {
                    any(ports
                        .iter()
                        .map(|entry| port_matches(entry, &pods.target, link)))
                },
            )
        }));
        allowed = any([allowed, accepted]);
    }
    if uncertain_selection && allowed != Some(true) {
        allowed = None;
    }
    if !isolates && !uncertain_selection {
        allowed = Some(true);
    }
    Reachability { allowed, locations }
}

fn peer_matches(
    candidate: &Value,
    subject: &Pod<'_>,
    peer: &Pod<'_>,
    inventory: &Inventory<'_>,
) -> Option<bool> {
    if !candidate["ipBlock"].is_null() {
        return None;
    }
    let names = &candidate["namespaceSelector"];
    let pods = &candidate["podSelector"];
    if names.is_null() && pods.is_null() {
        return Some(true);
    }
    let namespace_matches = if names.is_null() {
        Some(subject.id.namespace == peer.id.namespace)
    } else {
        inventory
            .namespace_labels(&peer.id.namespace)
            .and_then(|labels| selector_matches(names, labels))
    };
    let pod_matches = if pods.is_null() {
        Some(true)
    } else {
        selector_matches(pods, peer.resource.field("/metadata/labels"))
    };
    both(namespace_matches, pod_matches)
}

fn port_matches(entry: &Value, target: &Pod<'_>, link: &Connection) -> Option<bool> {
    if entry["protocol"].as_str().unwrap_or("TCP") != link.protocol.api_name() {
        return Some(false);
    }
    if entry["port"].is_null() {
        return Some(true);
    }
    if let Some(start) = entry["port"].as_u64() {
        let end = entry["endPort"].as_u64().unwrap_or(start);
        return Some((start..=end).contains(&u64::from(link.port)));
    }
    let name = entry["port"].as_str()?;
    let mut matches = list(target.resource.field("/spec/containers"))
        .iter()
        .flat_map(|container| list(&container["ports"]))
        .filter(|port| {
            port["name"].as_str() == Some(name)
                && port["protocol"].as_str().unwrap_or("TCP") == link.protocol.api_name()
        });
    let Some(port) = matches.next() else {
        return Some(false);
    };
    if matches.next().is_some() {
        return None;
    }
    Some(port["containerPort"].as_u64()? == u64::from(link.port))
}

fn any(values: impl IntoIterator<Item = Option<bool>>) -> Option<bool> {
    let mut result = Some(false);
    for value in values {
        match value {
            Some(true) => return Some(true),
            None => result = None,
            Some(false) => {}
        }
    }
    result
}

fn both(left: Option<bool>, right: Option<bool>) -> Option<bool> {
    match (left, right) {
        (Some(false), _) | (_, Some(false)) => Some(false),
        (Some(true), Some(true)) => Some(true),
        _ => None,
    }
}
