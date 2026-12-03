use std::net::IpAddr;

use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::syntax::{Field, Resource, Source};
use super::{location, resource_finding, world_source, Rule, SENSITIVE_TCP_PORTS, TOOL};

pub(in crate::analyzers) const AWS_SECURITY_GROUP_WORLD_INGRESS: Rule = Rule {
    id: "terraform-aws-security-group-world-sensitive-ingress",
    category: "security",
    subcategory: "access-control.network",
    tool: TOOL,
    title: "AWS security group permits world ingress to sensitive TCP ports",
    reference: "https://docs.aws.amazon.com/vpc/latest/userguide/security-group-rules.html",
    enabled_by: "Terraform AWS security groups and ingress rules",
};

pub(super) fn inspect(
    path: &str,
    source: &Source<'_>,
    kind: &str,
    resource: &Resource<'_>,
    findings: &mut Vec<AgentFinding>,
) {
    let body = resource.body;
    if source
        .field(body, "count")
        .and_then(|field| source.unsigned_integer(field.value))
        == Some(0)
    {
        return;
    }
    let modern = kind == "aws_vpc_security_group_ingress_rule";
    let blocks = if kind == "aws_security_group" {
        let Some(blocks) = source.complete_blocks(body, "ingress") else {
            return;
        };
        blocks
    } else {
        if source
            .field(body, "security_group_id")
            .is_none_or(|group| source.is_null(group.value))
        {
            return;
        }
        if !modern
            && source
                .field(body, "type")
                .and_then(|field| source.string(field.value))
                .as_deref()
                != Some("ingress")
        {
            return;
        }
        vec![body]
    };

    for block in blocks {
        let Some(protocol) = source.field(block, if modern { "ip_protocol" } else { "protocol" })
        else {
            continue;
        };
        let Some(ports) = exposed_ports(source, block, protocol, modern) else {
            continue;
        };
        for cidr in world_cidrs(source, block, modern) {
            let ports = ports
                .iter()
                .map(u16::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            let mut finding = resource_finding(
                &AWS_SECURITY_GROUP_WORLD_INGRESS,
                path,
                resource,
                cidr,
                "World-accessible source CIDR",
                &format!("The ingress declaration allows any source in its IP family to reach TCP port(s) {ports}. Restrict the source to the networks that need these ports."),
            );
            finding
                .related_locations
                .get_or_insert_default()
                .push(location(path, block, "Ingress protocol, ports, and source"));
            findings.push(finding);
        }
    }
}

fn exposed_ports(
    source: &Source<'_>,
    block: Node<'_>,
    protocol: Field<'_>,
    modern: bool,
) -> Option<Vec<u16>> {
    let from = source.field(block, "from_port");
    let to = source.field(block, "to_port");
    let port = |value: Field<'_>| u16::try_from(source.unsigned_integer(value.value)?).ok();
    let protocol = source.string(protocol.value)?;
    if protocol == "-1" {
        let all = if modern {
            from.is_none()
                && !source.has_field(block, "from_port")
                && to.is_none()
                && !source.has_field(block, "to_port")
        } else {
            port(from?) == Some(0) && port(to?) == Some(0)
        };
        return all.then(|| SENSITIVE_TCP_PORTS.to_vec());
    }
    if !protocol.eq_ignore_ascii_case("tcp") && protocol != "6" {
        return None;
    }
    let range = port(from?)?..=port(to?)?;
    let ports: Vec<_> = SENSITIVE_TCP_PORTS
        .into_iter()
        .filter(|port| range.contains(port))
        .collect();
    (!ports.is_empty()).then_some(ports)
}

fn world_cidrs<'t>(source: &Source<'_>, block: Node<'t>, modern: bool) -> Vec<Node<'t>> {
    if modern {
        let sources = [
            "cidr_ipv4",
            "cidr_ipv6",
            "prefix_list_id",
            "referenced_security_group_id",
        ];
        if sources
            .iter()
            .filter(|key| source.has_field(block, key))
            .count()
            != 1
        {
            return Vec::new();
        }
    }
    let fields = if modern {
        [("cidr_ipv4", true), ("cidr_ipv6", false)]
    } else {
        [("cidr_blocks", true), ("ipv6_cidr_blocks", false)]
    };
    fields
        .into_iter()
        .filter_map(|(key, ipv4)| {
            let value = source.field(block, key)?.value;
            let cidrs = if modern {
                vec![value]
            } else {
                source.literal_sequence(value)?
            };
            cidrs.into_iter().find(|node| {
                world_source(source, *node).is_some_and(|ip: IpAddr| ip.is_ipv4() == ipv4)
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinguishes_sensitive_ingress_sources_across_aws_rule_shapes() {
        let source = r#"resource "aws_security_group" "inline" {
  ingress {
    protocol = "tcp"
    from_port = 20
    to_port = 25
    cidr_blocks = ["127.0.0.0/0"] # finding
  }
  ingress {
    protocol = "tcp"
    from_port = 443
    to_port = 443
    cidr_blocks = ["0.0.0.0/0"]
  }
}
resource "aws_security_group_rule" "legacy" {
  security_group_id = aws_security_group.inline.id
  type = "ingress"
  protocol = "-1"
  from_port = 0
  to_port = 0
  cidr_blocks = ["0.0.0.0/0"] # finding
}
resource "aws_security_group_rule" "egress" {
  security_group_id = aws_security_group.inline.id
  type = "egress"
  protocol = "-1"
  from_port = 0
  to_port = 0
  cidr_blocks = ["0.0.0.0/0"]
}
resource "aws_vpc_security_group_ingress_rule" "ipv6" {
  security_group_id = aws_security_group.inline.id
  ip_protocol = "6"
  from_port = 3389
  to_port = 3389
  cidr_ipv6 = "::/0" # finding
}
resource "aws_vpc_security_group_ingress_rule" "prefix" {
  security_group_id = aws_security_group.inline.id
  ip_protocol = "tcp"
  from_port = 22
  to_port = 22
  cidr_ipv4 = "0.0.0.0/1"
}
resource "aws_vpc_security_group_ingress_rule" "wrong_family" {
  security_group_id = aws_security_group.inline.id
  ip_protocol = "-1"
  cidr_ipv4 = "::/0"
}
"#;
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("rules.tf"), source).unwrap();
        let review = super::super::run(dir.path(), &["rules.tf".into()], |_| true).unwrap();
        assert!(review.coverage.is_empty());
        let expected: Vec<_> = source
            .lines()
            .enumerate()
            .filter_map(|(line, text)| text.ends_with("# finding").then_some(line as u32 + 1))
            .collect();
        let actual: Vec<_> = review
            .findings
            .iter()
            .filter(|finding| {
                finding.source.rule_id.as_deref() == Some(AWS_SECURITY_GROUP_WORLD_INGRESS.id)
            })
            .map(|finding| finding.location.range.start_line)
            .collect();
        assert_eq!(actual, expected);
    }
}
