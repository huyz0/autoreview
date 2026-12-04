"""Declarative AWS network ACL controls. They are only used by static replay."""

from dataclasses import dataclass
import json

ALL_PROTOCOLS = "terraform-aws-network-acl-effective-all-protocols"
WORLD_INGRESS = "terraform-aws-network-acl-effective-world-sensitive-ingress"
BASELINE_POLICY = "terraform-aws-network-requirements"
BASELINE_SG = "terraform-aws-security-group-world-sensitive-ingress"

VPC_SUBNET = '''resource "aws_vpc" "fixture" {
  cidr_block = "10.32.0.0/16"
}

resource "aws_subnet" "fixture" {
  vpc_id     = aws_vpc.fixture.id
  cidr_block = "10.32.10.0/24"
}
'''

VPC_SUBNET_IPV6 = VPC_SUBNET.replace('  cidr_block = "10.32.0.0/16"',
    '  cidr_block                       = "10.32.0.0/16"\n'
    '  assign_generated_ipv6_cidr_block = true').replace('  cidr_block = "10.32.10.0/24"',
    '  cidr_block                      = "10.32.10.0/24"\n'
    '  ipv6_cidr_block                 = cidrsubnet(aws_vpc.fixture.ipv6_cidr_block, 8, 10)\n'
    '  assign_ipv6_address_on_creation = true')


@dataclass(frozen=True)
class Entry:
    priority: int
    direction: str = "ingress"
    action: str = "allow"
    protocol: str = "tcp"
    cidr: str = "0.0.0.0/0"
    low: int = 22
    high: int = 22
    expected: tuple[str, ...] = ()

    def render(self, *, standalone=False, omit_ingress_direction=False, owner="aws_network_acl.fixture.id"):
        key = "ipv6_cidr_block" if ":" in self.cidr else "cidr_block"
        attrs = [("rule_no", self.priority), ("action", self.action)]
        if standalone:
            attrs = [("network_acl_id", owner), ("rule_number", self.priority), ("rule_action", self.action)]
            if not omit_ingress_direction:
                attrs.append(("egress", self.direction == "egress"))
        attrs += [("protocol", self.protocol), (key, self.cidr),
                  ("from_port", self.low), ("to_port", self.high)]
        rendered = []
        for field, value in attrs:
            expression = value if field == "network_acl_id" else json.dumps(value)
            comment = " # expect " + ",".join(self.expected) if field == key and self.expected else ""
            rendered.append(f"  {field} = {expression}{comment}")
        return "\n".join(rendered)


def inline(*entries, bound=True, default=False, extra=""):
    kind = "aws_default_network_acl" if default else "aws_network_acl"
    vpc = "default_network_acl_id = aws_vpc.fixture.default_network_acl_id" if default else "vpc_id = aws_vpc.fixture.id"
    attrs = [f"  {vpc}"]
    if bound:
        attrs.append("  subnet_ids = [aws_subnet.fixture.id]")
    for entry in entries:
        attrs.append(f"  {entry.direction} {{")
        attrs.extend(f"  {line}" for line in entry.render().splitlines())
        attrs.append("  }")
    if extra:
        attrs.append(extra)
    return f'resource "{kind}" "fixture" {{\n' + "\n".join(attrs) + "\n}\n"


def standalone(name, entry, **kwargs):
    return f'resource "aws_network_acl_rule" "{name}" {{\n{entry.render(standalone=True, **kwargs)}\n}}\n'


ASSOCIATION = '''resource "aws_network_acl_association" "fixture" {
  network_acl_id = aws_network_acl.fixture.id
  subnet_id      = aws_subnet.fixture.id
}
'''

DIRECT = (WORLD_INGRESS,)
BROAD = (ALL_PROTOCOLS,)
DUAL = (ALL_PROTOCOLS, WORLD_INGRESS)
DEFAULT_SG = '''resource "aws_security_group" "fixture" {
  vpc_id      = aws_vpc.fixture.id
  description = "Synthetic positive SG boundary control"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"] # baseline sg
    description = "Intentional fixture ingress"
  }
}
'''

# Required phase A is a bounded local policy. Phase B scenarios test extensions
# that need more contextual proof. All unsupported phase B cases should be quiet.
CONTROLS = {
    "inline-world-v4": {"main.tf": VPC_SUBNET + inline(Entry(100, expected=DIRECT))},
    "inline-world-v6": {"main.tf": VPC_SUBNET_IPV6 + inline(Entry(100, protocol="6", cidr="::/0", expected=DIRECT))},
    "all-protocol-inbound": {"main.tf": VPC_SUBNET + inline(Entry(100, protocol="-1", low=0, high=0, expected=DUAL))},
    "all-protocol-egress": {"main.tf": VPC_SUBNET + inline(Entry(100, direction="egress", protocol="-1", low=0, high=0, expected=BROAD))},
    "prior-covering-deny-out-of-order": {"main.tf": VPC_SUBNET + inline(
        Entry(200), Entry(50, action="deny", protocol="-1", low=0, high=0),
    )},
    "later-deny": {"main.tf": VPC_SUBNET + inline(
        Entry(180, action="deny", protocol="-1", low=0, high=0), Entry(20, expected=DIRECT),
    )},
    "prior-exact-protocol-deny": {"main.tf": VPC_SUBNET + inline(
        Entry(100), Entry(10, action="deny", protocol="6"),
    )},
    "prior-nonoverlapping-denies": {"main.tf": VPC_SUBNET + inline(
        Entry(5, action="deny", direction="egress", protocol="-1", low=0, high=0),
        Entry(10, action="deny", cidr="::/0", protocol="-1", low=0, high=0),
        Entry(15, action="deny", protocol="udp"),
        Entry(20, action="deny", low=443, high=443),
        Entry(100, expected=DIRECT),
    )},
    "earlier-identical-allow": {"main.tf": VPC_SUBNET + inline(
        Entry(100), Entry(25, expected=DIRECT),
    )},
    "private-range": {"main.tf": VPC_SUBNET + inline(Entry(100, protocol="-1", cidr="10.32.0.0/16", low=0, high=0))},
    "explicit-non-world-range": {"main.tf": VPC_SUBNET + inline(Entry(100, cidr="192.0.2.0/24"))},
    "https-and-icmp": {"main.tf": VPC_SUBNET + inline(
        Entry(100, low=443, high=443), Entry(110, protocol="icmp", low=8, high=0),
    )},
    "unbound-acl": {"main.tf": VPC_SUBNET + inline(Entry(100, protocol="-1", low=0, high=0), bound=False)},
    "disabled-count": {"main.tf": VPC_SUBNET + inline(Entry(100), extra="  count = 0")},
    "default-acl-explicit-subnet": {"main.tf": VPC_SUBNET + inline(Entry(100, expected=DIRECT), default=True)},
    "standalone-associated-cross-file": {
        "network.tf": VPC_SUBNET + inline(bound=False) + ASSOCIATION,
        "rules.tf": standalone("selected", Entry(100, expected=DIRECT), omit_ingress_direction=True),
    },
    "standalone-association-and-priority": {
        "network.tf": VPC_SUBNET + inline(bound=False) + ASSOCIATION,
        "rules.tf": standalone("later_allow", Entry(100)) + standalone("earlier_deny", Entry(20, action="deny")),
    },
    "same-label-different-module-a": {"main.tf": VPC_SUBNET + inline(bound=False) + standalone("unbound", Entry(100))},
    "same-label-different-module-b": {"main.tf": VPC_SUBNET + inline(bound=False) + ASSOCIATION},
    "unknown-priority": {"main.tf": VPC_SUBNET + inline(Entry(100), Entry(10, action="deny")).replace(
        "rule_no = 10\n", "rule_no = var.deny_priority\n", 1) + 'variable "deny_priority" { type = number }\n'},
    "same-priority-conflict": {"main.tf": VPC_SUBNET + inline(Entry(100), Entry(100, action="deny"))},
    "conditional-association": {
        "network.tf": VPC_SUBNET + inline(bound=False) + ASSOCIATION.replace(
            "  network_acl_id", "  count = var.associate ? 1 : 0\n  network_acl_id",
        ) + 'variable "associate" { type = bool }\n',
        "rules.tf": standalone("conditional", Entry(100)),
    },
    "conflicting-subnet-owners": {
        "network.tf": VPC_SUBNET + inline(Entry(100)) + inline().replace(
            '"fixture" {', '"second" {', 1,
        ),
    },
    "mixed-inline-and-standalone": {"main.tf": VPC_SUBNET + inline(Entry(100)) + standalone("conflicting", Entry(50, action="deny"))},
    "override-inline-removes-allow": {
        "network.tf": VPC_SUBNET + inline(Entry(100)),
        "20_policy_override.tf": 'resource "aws_network_acl" "fixture" {\n  ingress {\n' +
                                 Entry(100, action="deny").render() + "\n  }\n}\n",
    },
    "override-standalone-denies": {
        "network.tf": VPC_SUBNET + inline(bound=False) + ASSOCIATION + standalone("selected", Entry(100)),
        "override.tf.json": json.dumps({"resource": {"aws_network_acl_rule": {"selected": {
            "rule_action": "deny",
        }}}}) + "\n",
    },
    "ordinary-file-is-not-override": {
        "main.tf": VPC_SUBNET + inline(Entry(100, expected=DIRECT)),
        "override_labels.tf": 'locals { override_review_name = "documentation label" }\n',
    },
    "shipped-policy-and-sg-controls": {
        "main.tf": VPC_SUBNET.replace('  cidr_block = "10.32.10.0/24"',
                           '  cidr_block = "10.32.10.0/24"\n  map_public_ip_on_launch = true # baseline policy') + DEFAULT_SG,
    },
}

# For an initial declaration checker, partial coverage and ambiguous duplicates
# should cause deferral. These examples preserve expected future effective hits
# or quiet results without enforcing an implementation strategy in phase A.
DEFERRED = {
    "union-deny-v4": {"main.tf": VPC_SUBNET + inline(
        Entry(20, action="deny", cidr="0.0.0.0/1"), Entry(30, action="deny", cidr="128.0.0.0/1"), Entry(100),
    )},
    "partial-covering-deny-v4": {"main.tf": VPC_SUBNET + inline(
        Entry(20, action="deny", cidr="0.0.0.0/1"), Entry(100, expected=DIRECT),
    )},
    "override-order-restores-allow": {
        "network.tf": VPC_SUBNET + inline(bound=False) + ASSOCIATION + standalone("selected", Entry(100)),
        "10_deny_override.tf": 'resource "aws_network_acl_rule" "selected" { rule_action = "deny" }\n',
        "20_allow_override.tf": 'resource "aws_network_acl_rule" "selected" {\n  rule_action = "allow" # expect ' +
                                WORLD_INGRESS + "\n}\n",
    },
}
