use autoreview_schema::{artifact_config::AwsNetworkCheck as Check, AgentFinding};
use tree_sitter::Node;

use super::resource_policy::{nested_body, omitted_or_false, AWS_RDS_MULTI_AZ};
use super::syntax::{Resource, Source};
use super::{resource_finding, Rule};

pub(in crate::analyzers) const RULE: Rule = Rule {
    id: "terraform-aws-network-requirements",
    subcategory: "configuration.cloud-policy",
    title: "AWS resource violates a repository network requirement",
    reference: "https://registry.terraform.io/providers/hashicorp/aws/latest/docs",
    enabled_by: "artifactChecks.terraformPolicies.awsNetworkRequirements",
    ..AWS_RDS_MULTI_AZ
};

const PUBLIC_IP: &str = "associate_public_ip_address";
const MAP_PUBLIC_IP: &str = "map_public_ip_on_launch";
const CROSS_ZONE: &str = "enable_cross_zone_load_balancing";
const SECURITY_GROUP: &str = "aws_security_group";
const TRANSFER_SERVER: &str = "aws_transfer_server";

fn standalone_security_group_rule(kind: &str) -> bool {
    matches!(
        kind,
        "aws_security_group_rule"
            | "aws_vpc_security_group_ingress_rule"
            | "aws_vpc_security_group_egress_rule"
    )
}

pub(super) fn supports(kind: &str) -> bool {
    standalone_security_group_rule(kind)
        || matches!(
            kind,
            SECURITY_GROUP
                | TRANSFER_SERVER
                | "aws_lb"
                | "aws_alb"
                | "aws_instance"
                | "aws_launch_template"
                | "aws_subnet"
                | "aws_default_subnet"
        )
}

pub(super) fn inspect(
    path: &str,
    source: &Source<'_>,
    kind: &str,
    resource: &Resource<'_>,
    check: Check,
) -> Vec<AgentFinding> {
    let body = resource.body;
    let mut findings = Vec::new();
    let mut push = |site, setting, message| {
        findings.push(resource_finding(
            &RULE, path, resource, site, setting, message,
        ));
    };
    match (kind, check) {
        ("aws_lb" | "aws_alb", Check::CrossZoneLoadBalancing) => {
            if let Some(site) = disabled_cross_zone(source, resource) {
                push(
                    site,
                    CROSS_ZONE,
                    "Enable cross-zone load balancing for this Network or Gateway Load Balancer.",
                );
            }
        }
        ("aws_instance" | "aws_launch_template", Check::Ec2NoPublicIp) => {
            let interfaces = if kind == "aws_instance" {
                vec![body]
            } else {
                source
                    .complete_blocks(body, "network_interfaces")
                    .unwrap_or_default()
            };
            for interface in interfaces {
                if let Some(field) = source.field(interface, PUBLIC_IP).filter(|field| {
                    let enabled = if kind == "aws_instance" {
                        source.boolean(field.value)
                    } else {
                        source.coerced_boolean(field.value)
                    };
                    enabled == Some(true)
                }) {
                    push(
                        field.site,
                        PUBLIC_IP,
                        "Disable explicit public IPv4 association for this EC2 network configuration.",
                    );
                }
            }
        }
        ("aws_subnet" | "aws_default_subnet", Check::SubnetNoImplicitPublicIp) => {
            if let Some(site) = automatic_public_ip(source, kind, resource) {
                push(
                    site,
                    MAP_PUBLIC_IP,
                    "Set map_public_ip_on_launch to false to prevent automatic public IPv4 assignment.",
                );
            }
        }
        (TRANSFER_SERVER, Check::TransferPrivateEndpoint) => {
            if let Some((site, setting)) = public_transfer_endpoint(source, resource) {
                push(
                    site,
                    setting,
                    "Configure an internal VPC endpoint without public Elastic IP allocations.",
                );
            }
        }
        (_, Check::SecurityGroupDescription)
            if kind == SECURITY_GROUP || standalone_security_group_rule(kind) =>
        {
            if let Some(site) = missing_description(source, body, resource.name) {
                push(
                    site,
                    "description",
                    "Describe the purpose of this security group or rule.",
                );
            }
            if kind == SECURITY_GROUP {
                for direction in ["ingress", "egress"] {
                    for rule in source.complete_blocks(body, direction).unwrap_or_default() {
                        let anchor = rule
                            .parent()
                            .filter(|parent| parent.kind() == "block")
                            .unwrap_or(rule);
                        if let Some(site) = missing_description(source, rule, anchor) {
                            push(
                                site,
                                direction,
                                "Describe the purpose of this security group rule.",
                            );
                        }
                    }
                }
            }
        }
        _ => {}
    }
    findings
}

fn disabled_cross_zone<'tree>(
    source: &Source<'_>,
    resource: &Resource<'tree>,
) -> Option<Node<'tree>> {
    let kind = source.field(resource.body, "load_balancer_type")?;
    if !matches!(
        source.string(kind.value).as_deref(),
        Some("network" | "gateway")
    ) {
        return None;
    }
    omitted_or_false(source, resource.body, CROSS_ZONE, resource.name)
}

fn automatic_public_ip<'tree>(
    source: &Source<'_>,
    kind: &str,
    resource: &Resource<'tree>,
) -> Option<Node<'tree>> {
    let default_public = kind == "aws_default_subnet";
    match source.field(resource.body, MAP_PUBLIC_IP) {
        Some(field) if default_public && source.is_null(field.value) => Some(field.site),
        Some(field) if source.boolean(field.value) == Some(true) => Some(field.site),
        None if default_public && !source.has_field(resource.body, MAP_PUBLIC_IP) => {
            Some(resource.name)
        }
        _ => None,
    }
}

fn public_transfer_endpoint<'tree>(
    source: &Source<'_>,
    resource: &Resource<'tree>,
) -> Option<(Node<'tree>, &'static str)> {
    let body = resource.body;
    let setting = "endpoint_type";
    let Some(field) = source.field(body, setting) else {
        return (!source.has_field(body, setting)).then_some((resource.name, setting));
    };
    if source.is_null(field.value) {
        return Some((field.site, setting));
    }
    match source.string(field.value)?.as_str() {
        "PUBLIC" => Some((field.site, setting)),
        "VPC" => {
            let details = nested_body(source, body, &["endpoint_details"])??;
            let allocations = "address_allocation_ids";
            let field = source.field(details, allocations)?;
            source
                .literal_sequence(field.value)?
                .into_iter()
                .any(|value| source.nonempty_literal_string(value))
                .then_some((field.site, allocations))
        }
        _ => None,
    }
}

fn missing_description<'tree>(
    source: &Source<'_>,
    body: Node<'tree>,
    omitted_site: Node<'tree>,
) -> Option<Node<'tree>> {
    match source.field(body, "description") {
        Some(field) => (source.is_null(field.value)
            || source
                .string(field.value)
                .is_some_and(|value| matches!(value.trim(), "" | "Managed by Terraform")))
        .then_some(field.site),
        None => (!source.has_field(body, "description")).then_some(omitted_site),
    }
}
