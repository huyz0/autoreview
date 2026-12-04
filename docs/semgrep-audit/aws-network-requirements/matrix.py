"""Pinned AWS network requirements and provider-shaped static controls."""

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
POLICY = "awsNetworkRequirements"
NATIVE = "terraform-aws-network-requirements"
BASELINE_ID = "terraform-aws-security-group-world-sensitive-ingress"
UNMARKED_CLEAN_RESOURCES = {
    "missing-aws-cross-zone-lb": (3, 12, 63, 70),
    "aws-ec2-has-public-ip": (5, 10, 19, 24),
    "aws-transfer-server-is-public": (9,),
}
SUBNETS = ("aws_subnet", "aws_default_subnet")
COMPUTE = ("aws_instance", "aws_launch_template")
GROUPS = ("aws_security_group", "aws_security_group_rule",
          "aws_vpc_security_group_ingress_rule", "aws_vpc_security_group_egress_rule")
LOAD_BALANCERS = ("aws_lb", "aws_alb")
ACLS = ("aws_network_acl", "aws_default_network_acl", "aws_network_acl_rule")
TRANSFER = ("aws_transfer_server",)

# Root-relative pinned path, one or more Terraform resource kinds, scoped check,
# expected candidate hits. NACL raw fixtures are replayed on the current detector
# and inventory every upstream annotation. The proposed priority-aware policy
# has separate, bound controls because raw ACL context is often insufficient.
RAW = (
    ("best-practice/missing-aws-cross-zone-lb", LOAD_BALANCERS, "crossZoneLoadBalancing",
     (25, 32, 47, 54)),
    ("security/aws-ec2-has-public-ip", COMPUTE, "ec2NoPublicIp", (41, 51)),
    ("security/aws-ec2-security-group-rule-missing-description", GROUPS,
     "securityGroupDescription", (6, 19, 28, 43, 57, 67, 79, 96, 110, 120, 169, 184)),
    ("security/aws-subnet-has-public-ip-address", SUBNETS, "subnetNoImplicitPublicIp",
     (4, 8, 15)),
    ("security/aws-transfer-server-is-public", TRANSFER, "transferPrivateEndpoint",
     (4, 16)),
    ("security/aws-network-acl-allows-all-ports", ACLS, "networkAclRestrictedProtocol", None),
    ("security/aws-network-acl-allows-public-ingress", ACLS, "networkAclNoWorldSensitiveIngress", None),
)

PROVIDER_EVIDENCE = {
    "ec2_launch_template": (
        "https://registry.terraform.io/providers/hashicorp/aws/6.38.0/docs/resources/launch_template",
        "Report explicit public IPv4 association in a launch-template interface or instance. "
        "Omission may inherit the subnet setting and an attached interface can have an "
        "independently assigned address. Treat computed values as unresolved.",
    ),
    "subnets": (
        "https://registry.terraform.io/providers/hashicorp/aws/6.38.0/docs/resources/default_subnet",
        "Ordinary subnets default to no automatic public IPv4 assignment. The provider "
        "documents true for its default subnet resource. A selected default subnet should "
        "explicitly opt out; current cloud state, route tables and EIP associations remain external.",
    ),
    "transfer_endpoint": (
        "https://docs.aws.amazon.com/transfer/latest/userguide/create-server-in-vpc.html",
        "The provider defaults endpoint_type to PUBLIC. VPC can be internet-facing if "
        "address_allocation_ids attaches Elastic IPs. The retired VPC_ENDPOINT can still "
        "represent an internal endpoint for existing users. Endpoint type alone does not "
        "establish reachability or firewall access.",
    ),
    "load_balancer": (
        "https://registry.terraform.io/providers/hashicorp/aws/6.38.0/docs/resources/lb",
        "Network and Gateway load balancers default to false. Application load balancers "
        "always enable cross-zone balancing at the load balancer level. Target-group "
        "overrides are distinct and require a separate rule.",
    ),
    "security_group_description": (
        "https://registry.terraform.io/providers/hashicorp/aws/6.38.0/docs/resources/security_group",
        "Treat absent, null, blank and the literal provider-default placeholder as missing "
        "meaningful description. Check inline rules and current standalone ingress/egress "
        "types independently. Group-level description and rule-level descriptions serve "
        "different purposes; the pin requests both. No source text needs to be echoed.",
    ),
    "network_acl_priority": (
        "https://docs.aws.amazon.com/vpc/latest/userguide/vpc-network-acls.html",
        "Apply first-match priority by direction, protocol, IP family and CIDR. Keep "
        "fully shadowed rules quiet; unrelated earlier denies cannot shadow the candidate. "
        "Skip unresolved rule lists, ordering or ACL associations. Check public sensitive "
        "ingress and world-facing all-protocol declarations independently. The raw public "
        "CIDR regex also covers many non-world prefixes. Its full lexical behavior is "
        "outside these controls.",
    ),
}


def resource(kind, name, attrs, marker=""):
    return f'resource "{kind}" "{name}" {{{marker}\n{attrs}\n}}\n'


VPC_INPUT = 'variable "vpc_id" { type = string }'
SUBNET_INPUT = 'variable "subnet_id" { type = string }'
SUBNET_LIST_INPUT = 'variable "subnet_ids" { type = list(string) }'
AMI_INPUT = 'variable "ami_id" { type = string }'
RULE_INPUT = 'variable "rule_description" { type = string }'
SUBNET_BODY = '  vpc_id = var.vpc_id\n  cidr_block = "10.23.8.0/24"'
INSTANCE_BODY = ('  ami = var.ami_id\n  instance_type = "t3.micro"\n'
                 '  subnet_id = var.subnet_id')
TRANSFER_INTERNAL = '''  endpoint_type = "VPC"
  protocols = ["SFTP"]
  endpoint_details {
    vpc_id = var.vpc_id
    subnet_ids = var.subnet_ids
    security_group_ids = var.security_group_ids
  }'''


def acl_entry(direction, priority, action, cidr, protocol, port=0, marker=""):
    family = "ipv6_cidr_block" if ":" in cidr else "cidr_block"
    return f'''  {direction} {{
    rule_no     = {priority}
    action      = "{action}"
    protocol    = "{protocol}"
    {family}  = "{cidr}"{marker}
    from_port   = {port}
    to_port     = {port}
  }}'''


def bound_acl(name):
    return f'  vpc_id = var.vpc_id\n  subnet_ids = [var.acl_subnet_ids["{name}"]]\n'


ACL_SUBNET_INPUT = 'variable "acl_subnet_ids" { type = map(string) }'


CONTROLS = {
    "ec2-addressing.tf": (COMPUTE, ("ec2NoPublicIp",), "\n\n".join((
        AMI_INPUT, SUBNET_INPUT, 'variable "ipv4_assignment" { type = bool }',
        resource("aws_instance", "explicit_public_ipv4",
                 INSTANCE_BODY + "\n  associate_public_ip_address = true # hit"),
        resource("aws_instance", "explicit_private_ipv4",
                 INSTANCE_BODY + "\n  associate_public_ip_address = false"),
        resource("aws_instance", "inherit_subnet", INSTANCE_BODY),
        resource("aws_instance", "computed",
                 INSTANCE_BODY + "\n  associate_public_ip_address = var.ipv4_assignment"),
        resource("aws_launch_template", "explicit_network_address", '''  image_id = var.ami_id
  instance_type = "t3.micro"
  network_interfaces {
    device_index = 0
    associate_public_ip_address = "true" # hit
  }'''),
    ))),
    "subnet-addressing.tf": (SUBNETS, ("subnetNoImplicitPublicIp",), "\n\n".join((
        VPC_INPUT,
        resource("aws_subnet", "private_default", SUBNET_BODY),
        resource("aws_subnet", "public", SUBNET_BODY + "\n  map_public_ip_on_launch = true # hit"),
        resource("aws_default_subnet", "implicit_public",
                 '  availability_zone = "us-west-2a"', " # hit"),
        resource("aws_default_subnet", "explicit_private",
                 '  availability_zone = "us-west-2b"\n  map_public_ip_on_launch = false'),
        '''data "aws_subnet" "external" {
  id = "subnet-0123456789abcdef0"
}''',
    ))),
    "transfer-endpoint.tf": (TRANSFER, ("transferPrivateEndpoint",), "\n\n".join((
        VPC_INPUT, SUBNET_LIST_INPUT,
        'variable "security_group_ids" { type = list(string) }',
        'variable "allocation_ids" { type = list(string) }',
        'variable "endpoint_type" { type = string }',
        resource("aws_transfer_server", "provider_default", '  protocols = ["SFTP"]', " # hit"),
        resource("aws_transfer_server", "public",
                 '  endpoint_type = "PUBLIC" # hit\n  protocols = ["SFTP"]'),
        resource("aws_transfer_server", "vpc_internal", TRANSFER_INTERNAL),
        resource("aws_transfer_server", "vpc_internet",
                 TRANSFER_INTERNAL.replace('security_group_ids = var.security_group_ids',
                     'security_group_ids = var.security_group_ids\n'
                     '    address_allocation_ids = ["eipalloc-0123456789abcdef0"] # hit')),
        resource("aws_transfer_server", "vpc_unknown",
                 TRANSFER_INTERNAL.replace('security_group_ids = var.security_group_ids',
                     'security_group_ids = var.security_group_ids\n'
                     '    address_allocation_ids = var.allocation_ids')),
        resource("aws_transfer_server", "computed_endpoint",
                 '  endpoint_type = var.endpoint_type\n  protocols = ["SFTP"]'),
    ))),
    "cross-zone-lb.tf": (LOAD_BALANCERS, ("crossZoneLoadBalancing",), "\n\n".join((
        SUBNET_LIST_INPUT,
        'variable "cross_zone" { type = bool }',
        resource("aws_lb", "network_default",
                 '  load_balancer_type = "network"\n  subnets = var.subnet_ids', " # hit"),
        resource("aws_lb", "network_disabled",
                 '  load_balancer_type = "network"\n  subnets = var.subnet_ids\n'
                 '  enable_cross_zone_load_balancing = false # hit'),
        resource("aws_lb", "gateway_enabled",
                 '  load_balancer_type = "gateway"\n'
                 '  subnet_mapping { subnet_id = var.subnet_ids[0] }\n'
                 '  enable_cross_zone_load_balancing = true'),
        resource("aws_lb", "network_computed",
                 '  load_balancer_type = "network"\n  subnets = var.subnet_ids\n'
                 '  enable_cross_zone_load_balancing = var.cross_zone'),
        resource("aws_lb", "application_managed",
                 '  load_balancer_type = "application"\n  subnets = var.subnet_ids'),
    ))),
    "security-group-descriptions.tf": (GROUPS, ("securityGroupDescription",), "\n\n".join((
        VPC_INPUT, RULE_INPUT, 'variable "group_id" { type = string }',
        resource("aws_security_group", "no_descriptions", '''  vpc_id = var.vpc_id
  ingress { # hit
    protocol    = "tcp"
    from_port   = 443
    to_port     = 443
    cidr_blocks = ["10.23.8.0/24"]
  }''', " # hit"),
        resource("aws_vpc_security_group_egress_rule", "modern_blank", '''  security_group_id = var.group_id
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
  cidr_ipv4         = "10.23.8.0/24"
  description       = "" # hit'''),
        resource("aws_vpc_security_group_ingress_rule", "modern_described", '''  security_group_id = var.group_id
  ip_protocol       = "tcp"
  from_port         = 22
  to_port           = 22
  cidr_ipv4         = "0.0.0.0/0"
  description       = "Synthetic current-detector baseline control"'''),
        resource("aws_vpc_security_group_ingress_rule", "modern_computed", '''  security_group_id = var.group_id
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
  cidr_ipv4         = "10.23.8.0/24"
  description       = var.rule_description'''),
    ))),
    "acl-priority.tf": (ACLS, ("networkAclRestrictedProtocol", "networkAclNoWorldSensitiveIngress"),
                        "\n\n".join((
        VPC_INPUT, ACL_SUBNET_INPUT,
        resource("aws_network_acl", "world_sensitive", bound_acl("world_sensitive") +
                 acl_entry("ingress", 100, "allow", "0.0.0.0/0", "tcp", 22, " # hit")),
        resource("aws_network_acl", "world_ipv6_sensitive", bound_acl("world_ipv6_sensitive") +
                 acl_entry("ingress", 100, "allow", "::/0", "tcp", 22, " # hit")),
        resource("aws_network_acl", "earlier_deny", bound_acl("earlier_deny") +
                 acl_entry("ingress", 10, "deny", "0.0.0.0/0", "-1") + "\n" +
                 acl_entry("ingress", 100, "allow", "0.0.0.0/0", "-1")),
        resource("aws_network_acl", "later_deny", bound_acl("later_deny") +
                 acl_entry("ingress", 10, "allow", "0.0.0.0/0", "-1", marker=" # hit x2") + "\n" +
                 acl_entry("ingress", 100, "deny", "0.0.0.0/0", "-1")),
        resource("aws_network_acl", "egress_world", bound_acl("egress_world") +
                 acl_entry("egress", 100, "allow", "0.0.0.0/0", "-1", marker=" # hit")),
        resource("aws_network_acl", "private_peer", bound_acl("private_peer") +
                 acl_entry("ingress", 100, "allow", "10.23.8.0/24", "tcp", 22)),
        resource("aws_network_acl", "narrow_source", bound_acl("narrow_source") +
                 acl_entry("ingress", 100, "allow", "192.0.2.0/24", "tcp", 22)),
        resource("aws_network_acl", "unbound", "  vpc_id = var.vpc_id\n" +
                 acl_entry("ingress", 100, "allow", "0.0.0.0/0", "-1")),
        resource("aws_network_acl", "different_protocol", bound_acl("different_protocol") +
                 acl_entry("ingress", 10, "deny", "0.0.0.0/0", "udp", 22) + "\n" +
                 acl_entry("ingress", 100, "allow", "0.0.0.0/0", "tcp", 22, " # hit")),
        resource("aws_network_acl", "different_family", bound_acl("different_family") +
                 acl_entry("ingress", 10, "deny", "::/0", "-1") + "\n" +
                 acl_entry("ingress", 100, "allow", "0.0.0.0/0", "tcp", 22, " # hit")),
        resource("aws_network_acl", "standalone", "  vpc_id = var.vpc_id"),
        resource("aws_network_acl_association", "standalone", '''  network_acl_id = aws_network_acl.standalone.id
  subnet_id      = var.acl_subnet_ids["standalone"]'''),
        resource("aws_network_acl_rule", "standalone", '''  network_acl_id = aws_network_acl.standalone.id
  rule_number    = 100
  rule_action    = "allow"
  egress         = false
  protocol       = "tcp"
  cidr_block     = "0.0.0.0/0" # hit
  from_port      = 22
  to_port        = 22'''),
    ))),
}
