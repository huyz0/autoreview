use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
};

use autoreview_schema::{artifact_config::AwsNetworkAclCheck as Check, AgentFinding, Location};
use tree_sitter::Node;

use super::{
    location,
    module_context::direct_reference,
    syntax::{Resource, Source},
    Rule, SENSITIVE_TCP_PORTS, TOOL,
};

pub(in crate::analyzers) const ALL_PROTOCOLS: Rule = Rule {
    id: "terraform-aws-network-acl-effective-all-protocols",
    category: "security",
    subcategory: "access-control.network",
    tool: TOOL,
    title: "AWS network ACL permits a world prefix on all protocols",
    reference: "https://docs.aws.amazon.com/vpc/latest/userguide/vpc-network-acls.html",
    enabled_by: "artifactChecks.terraformPolicies.awsNetworkAclRequirements",
};

pub(in crate::analyzers) const WORLD_INGRESS: Rule = Rule {
    id: "terraform-aws-network-acl-effective-world-sensitive-ingress",
    title: "AWS network ACL permits world ingress to sensitive TCP ports",
    ..ALL_PROTOCOLS
};

type Address = (String, String);

#[derive(Default)]
pub(super) struct Module {
    resources: BTreeSet<Address>,
    acls: BTreeMap<Address, Acl>,
    subnets: BTreeMap<String, Subnet>,
    associations: Vec<(Address, String, Location)>,
    standalone: BTreeMap<Address, Vec<Option<Entry>>>,
    unknown: bool,
    selected: bool,
}

struct Acl {
    vpc: String,
    subnets: Vec<String>,
    rules: Vec<Entry>,
    declaration: Location,
}

struct Subnet {
    vpc: String,
    ipv4: bool,
    ipv6: bool,
}

struct Entry {
    priority: u16,
    egress: bool,
    allow: bool,
    protocol: Protocol,
    ipv6: bool,
    world: bool,
    span: Location,
    checks: BTreeSet<Check>,
}

#[derive(Clone, Copy)]
enum Protocol {
    All,
    Tcp { from: u16, to: u16 },
    Other,
}

impl Protocol {
    fn includes_tcp_port(self, port: u16) -> bool {
        match self {
            Self::All => true,
            Self::Tcp { from, to } => (from..=to).contains(&port),
            Self::Other => false,
        }
    }
}

pub(super) fn relates_to(kind: &str) -> bool {
    matches!(
        kind,
        "aws_vpc"
            | "aws_subnet"
            | "aws_network_acl"
            | "aws_default_network_acl"
            | "aws_network_acl_rule"
            | "aws_network_acl_association"
    )
}

impl Module {
    pub(super) fn inspect(
        &mut self,
        path: &str,
        source: &Source<'_>,
        kind: &str,
        resource: &Resource<'_>,
        checks: BTreeSet<Check>,
    ) {
        if !relates_to(kind) {
            return;
        }
        let Some(name) = source.key_name(resource.name) else {
            self.unknown = true;
            return;
        };
        let body = resource.body;
        if source
            .field(body, "count")
            .and_then(|count| source.unsigned_integer(count.value))
            == Some(0)
        {
            return;
        }
        let address = (kind.to_owned(), name);
        self.unknown |= !self.resources.insert(address.clone());
        self.selected |= !checks.is_empty();
        let singleton = !source.has_field(body, "count") && !source.has_field(body, "for_each");
        if !singleton {
            // A non-singleton declaration can introduce rules or competing subnet associations.
            self.unknown = true;
            return;
        }
        match kind {
            "aws_subnet" => {
                if let Some(value) = subnet(source, body) {
                    self.subnets.insert(address.1, value);
                }
            }
            "aws_network_acl" | "aws_default_network_acl" => {
                if let Some(acl) = parse_acl(path, source, resource, kind, &checks) {
                    self.acls.insert(address, acl);
                } else {
                    self.unknown = true;
                }
            }
            "aws_network_acl_rule" => {
                let Some(owner) = acl_reference(source, body) else {
                    self.unknown = true;
                    return;
                };
                let entry = standalone_entry(path, source, body, checks);
                self.standalone.entry(owner).or_default().push(entry);
            }
            "aws_network_acl_association" => {
                let owner = acl_reference(source, body);
                let subnet = field_reference(source, body, "subnet_id", "aws_subnet", "id");
                if let (Some(owner), Some(subnet)) = (owner, subnet) {
                    self.associations.push((
                        owner,
                        subnet,
                        location(path, resource.site, "Network ACL subnet association"),
                    ));
                } else {
                    self.unknown = true;
                }
            }
            _ => {}
        }
    }

    pub(super) fn needs_siblings(&self) -> bool {
        self.selected && !self.unknown
    }

    pub(super) fn findings(mut self) -> Vec<AgentFinding> {
        if !self.needs_siblings() {
            return Vec::new();
        }
        let mut owners = BTreeMap::<_, Vec<_>>::new();
        for (address, name, site) in self.associations {
            owners.entry(name).or_default().push((address, site));
        }
        for (address, acl) in &self.acls {
            for name in &acl.subnets {
                owners
                    .entry(name.clone())
                    .or_default()
                    .push((address.clone(), acl.declaration.clone()));
            }
        }
        let mut attached = BTreeMap::<_, Vec<_>>::new();
        for (name, owners) in &owners {
            if let ([(owner, binding)], Some(subnet)) = (owners.as_slice(), self.subnets.get(name))
            {
                attached.entry(owner).or_default().push((subnet, binding));
            }
        }

        let mut findings = Vec::new();
        for (label, acl) in &mut self.acls {
            if !self
                .resources
                .contains(&("aws_vpc".into(), acl.vpc.clone()))
            {
                continue;
            }
            let Some(subnets) = attached.get(label) else {
                continue;
            };
            if let Some(rules) = self.standalone.remove(label) {
                if !acl.rules.is_empty() {
                    continue;
                }
                let Some(rules) = rules.into_iter().collect() else {
                    continue;
                };
                acl.rules = rules;
            }
            acl.rules.sort_by_key(|rule| rule.priority);
            let mut priorities = BTreeSet::new();
            if !acl
                .rules
                .iter()
                .all(|rule| priorities.insert((rule.egress, rule.priority)))
            {
                continue;
            }
            for (index, rule) in acl.rules.iter().enumerate() {
                if !rule.world || !rule.allow || rule.checks.is_empty() {
                    continue;
                }
                let Some((_, binding)) = subnets.iter().find(|(subnet, _)| {
                    subnet.vpc == acl.vpc && if rule.ipv6 { subnet.ipv6 } else { subnet.ipv4 }
                }) else {
                    continue;
                };
                inspect_ordered(
                    rule,
                    &acl.rules[..index],
                    &acl.declaration,
                    binding,
                    &mut findings,
                );
            }
        }
        findings
    }
}

fn inspect_ordered(
    rule: &Entry,
    prior: &[Entry],
    owner: &Location,
    binding: &Location,
    findings: &mut Vec<AgentFinding>,
) {
    let earlier = prior
        .iter()
        .filter(|entry| entry.egress == rule.egress && entry.ipv6 == rule.ipv6);
    let direction = if rule.egress { "egress" } else { "ingress" };
    if rule.checks.contains(&Check::NoEffectiveAllProtocols)
        && matches!(rule.protocol, Protocol::All)
        && earlier.clone().next().is_none()
    {
        findings.push(finding(&ALL_PROTOCOLS, rule, owner, binding, format!(
            "This ordered ACL entry allows {direction} on all IP protocols for this address family. Restrict the protocols and source or destination ranges to the subnet's required traffic."
        )));
    }
    if rule.egress || !rule.checks.contains(&Check::NoWorldSensitiveIngress) {
        return;
    }
    let exposed: Vec<_> = SENSITIVE_TCP_PORTS
        .iter()
        .copied()
        .filter(|port| {
            rule.protocol.includes_tcp_port(*port)
                && !earlier
                    .clone()
                    .any(|entry| entry.protocol.includes_tcp_port(*port))
        })
        .map(|port| port.to_string())
        .collect();
    if !exposed.is_empty() {
        findings.push(finding(&WORLD_INGRESS, rule, owner, binding, format!(
            "This ordered ACL entry allows ingress to TCP ports {} from the world prefix. Limit the source range to the approved clients.",
            exposed.join(", ")
        )));
    }
}

fn finding(
    rule: &Rule,
    entry: &Entry,
    owner: &Location,
    binding: &Location,
    message: String,
) -> AgentFinding {
    let mut finding = rule.finding(
        &entry.span.path,
        entry.span.range.clone(),
        &entry.span.snippet,
        message,
    );
    let mut evidence = vec![owner.clone()];
    if owner != binding {
        evidence.push(binding.clone());
    }
    finding.related_locations = Some(evidence);
    finding
}

fn parse_acl(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
    kind: &str,
    checks: &BTreeSet<Check>,
) -> Option<Acl> {
    let body = resource.body;
    let vpc = if kind == "aws_default_network_acl" {
        field_reference(
            source,
            body,
            "default_network_acl_id",
            "aws_vpc",
            "default_network_acl_id",
        )?
    } else {
        field_reference(source, body, "vpc_id", "aws_vpc", "id")?
    };
    let subnets = if source.has_field(body, "subnet_ids") {
        source
            .sequence(source.field(body, "subnet_ids")?.value)?
            .into_iter()
            .map(|value| reference_label(source, value, "aws_subnet", "id"))
            .collect::<Option<_>>()?
    } else {
        Vec::new()
    };
    let mut rules = Vec::new();
    for (direction, egress) in [("ingress", false), ("egress", true)] {
        for block in source.complete_blocks(body, direction)? {
            rules.push(parse_entry(
                path,
                source,
                block,
                egress,
                false,
                checks.clone(),
            )?);
        }
    }
    Some(Acl {
        vpc,
        subnets,
        rules,
        declaration: location(path, resource.site, "Managed network ACL"),
    })
}

fn subnet(source: &Source<'_>, body: Node<'_>) -> Option<Subnet> {
    let vpc = field_reference(source, body, "vpc_id", "aws_vpc", "id")?;
    let ipv4 = source.field(body, "cidr_block").is_some_and(|field| {
        parse_cidr(source.string(field.value).as_deref()).is_some_and(|(ip, _)| ip.is_ipv4())
    });
    let ipv6 = source.field(body, "ipv6_cidr_block").is_some_and(|field| {
        parse_cidr(source.string(field.value).as_deref()).is_some_and(|(ip, _)| ip.is_ipv6())
            || vpc_ipv6_subnet(source, field.value, &vpc)
    });
    Some(Subnet { vpc, ipv4, ipv6 })
}

fn vpc_ipv6_subnet(source: &Source<'_>, value: Node<'_>, vpc: &str) -> bool {
    if !source.reference_text(value).is_some_and(|spelling| {
        spelling
            .strip_prefix("cidrsubnet")
            .is_some_and(|tail| tail.trim_start().starts_with('('))
    }) {
        return false;
    }
    let Some(args) = source.call_arguments(value) else {
        return false;
    };
    let [parent, bits, number] = args.as_slice() else {
        return false;
    };
    reference_label(source, *parent, "aws_vpc", "ipv6_cidr_block").as_deref() == Some(vpc)
        && source.unsigned_integer(*bits).is_some()
        && source.unsigned_integer(*number).is_some()
}

fn standalone_entry(
    path: &str,
    source: &Source<'_>,
    body: Node<'_>,
    checks: BTreeSet<Check>,
) -> Option<Entry> {
    let egress = if source.has_field(body, "egress") {
        source.coerced_boolean(source.field(body, "egress")?.value)?
    } else {
        false
    };
    parse_entry(path, source, body, egress, true, checks)
}

fn parse_entry(
    path: &str,
    source: &Source<'_>,
    body: Node<'_>,
    egress: bool,
    standalone: bool,
    checks: BTreeSet<Check>,
) -> Option<Entry> {
    let (priority, action) = if standalone {
        ("rule_number", "rule_action")
    } else {
        ("rule_no", "action")
    };
    let priority =
        u16::try_from(source.unsigned_integer(source.field(body, priority)?.value)?).ok()?;
    if !(1..=32766).contains(&priority) {
        return None;
    }
    let action = source.string(source.field(body, action)?.value)?;
    let allow = match action.as_str() {
        "allow" => true,
        "deny" => false,
        _ => return None,
    };
    let v4 = source.has_field(body, "cidr_block");
    let v6 = source.has_field(body, "ipv6_cidr_block");
    let cidr_key = match (v4, v6) {
        (true, false) => "cidr_block",
        (false, true) => "ipv6_cidr_block",
        _ => return None,
    };
    let cidr = source.field(body, cidr_key)?;
    let (ip, prefix) = parse_cidr(source.string(cidr.value).as_deref())?;
    if ip.is_ipv6() != v6 {
        return None;
    }
    let field = source.field(body, "protocol")?;
    let protocol = source.string(field.value).or_else(|| {
        source
            .is_numeric_literal(field.value)
            .then_some(field.value)
            .and_then(|node| node.utf8_text(source.text.as_bytes()).ok())
            .map(str::to_owned)
    })?;
    let protocol = match protocol.as_str() {
        "-1" => Protocol::All,
        "tcp" | "6" => {
            let port = |name| {
                u16::try_from(source.unsigned_integer(source.field(body, name)?.value)?).ok()
            };
            let (from, to) = (port("from_port")?, port("to_port")?);
            if from > to {
                return None;
            }
            Protocol::Tcp { from, to }
        }
        "udp" | "icmp" | "ipv6-icmp" | "icmpv6" => Protocol::Other,
        numeric if numeric.parse::<u8>().is_ok() => Protocol::Other,
        _ => return None,
    };
    Some(Entry {
        priority,
        egress,
        allow,
        protocol,
        ipv6: v6,
        world: prefix == 0,
        span: location(path, cidr.site, "Network ACL address range"),
        checks,
    })
}

fn parse_cidr(value: Option<&str>) -> Option<(IpAddr, u8)> {
    let (address, prefix) = value?.split_once('/')?;
    let address: IpAddr = address.parse().ok()?;
    let prefix = prefix.parse().ok()?;
    (prefix <= if address.is_ipv4() { 32 } else { 128 }).then_some((address, prefix))
}

fn acl_reference(source: &Source<'_>, body: Node<'_>) -> Option<Address> {
    let field = source.field(body, "network_acl_id")?;
    let reference = source.reference_text(field.value)?;
    let (kind @ ("aws_network_acl" | "aws_default_network_acl"), label, "id") =
        direct_reference(&reference)?
    else {
        return None;
    };
    Some((kind.to_owned(), label.to_owned()))
}

fn field_reference(
    source: &Source<'_>,
    body: Node<'_>,
    field: &str,
    kind: &str,
    attr: &str,
) -> Option<String> {
    reference_label(source, source.field(body, field)?.value, kind, attr)
}

fn reference_label(source: &Source<'_>, value: Node<'_>, kind: &str, attr: &str) -> Option<String> {
    let expression = source.reference_text(value)?;
    let (actual_kind, label, actual_attr) = direct_reference(&expression)?;
    (kind == actual_kind && attr == actual_attr).then(|| label.to_owned())
}
