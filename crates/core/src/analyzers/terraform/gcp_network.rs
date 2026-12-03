use autoreview_schema::{AgentFinding, Severity};
use tree_sitter::Node;

use super::syntax::{Field, Format, Resource, Source};
use super::{location, resource_finding, world_source, Rule, SENSITIVE_TCP_PORTS, TOOL};

pub(in crate::analyzers) const GCP_FIREWALL_WORLD_SENSITIVE_PORTS: Rule = Rule {
    id: "terraform-gcp-firewall-world-sensitive-ingress",
    category: "security",
    subcategory: "access-control.network",
    tool: TOOL,
    title: "Google Cloud firewall allows public ingress to sensitive ports",
    reference: "https://docs.cloud.google.com/firewall/docs/firewalls",
    enabled_by: "Terraform Google Cloud VPC firewall resources",
};

pub(in crate::analyzers) const GCP_GKE_UNRESTRICTED_IP_CONTROL_PLANE: Rule = Rule {
    id: "terraform-gcp-gke-unrestricted-ip-control-plane",
    title: "GKE control plane IP configuration allows unrestricted access",
    reference:
        "https://docs.cloud.google.com/kubernetes-engine/docs/how-to/latest/network-isolation",
    enabled_by: "Terraform Google Kubernetes Engine clusters",
    ..GCP_FIREWALL_WORLD_SENSITIVE_PORTS
};

pub(in crate::analyzers) const GCP_PROJECT_DEFAULT_NETWORK: Rule = Rule {
    id: "terraform-gcp-project-retains-default-network-setting",
    title: "Google Cloud project configuration retains default network behavior",
    reference: "https://registry.terraform.io/providers/hashicorp/google/7.24.0/docs/resources/google_project",
    enabled_by: "Terraform Google Cloud projects",
    ..GCP_FIREWALL_WORLD_SENSITIVE_PORTS
};

pub(super) fn project_default_network(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
) -> Option<AgentFinding> {
    let body = resource.body;
    let disabled = source
        .field(body, "count")
        .and_then(|field| source.unsigned_integer(field.value))
        == Some(0);
    if disabled
        || ["name", "project_id"].into_iter().any(|key| {
            source
                .field(body, key)
                .is_none_or(|field| source.is_null(field.value))
        })
    {
        return None;
    }
    let key = "auto_create_network";
    let site = match source.field(body, key) {
        Some(field)
            if source.coerced_boolean(field.value) == Some(true) || source.is_null(field.value) =>
        {
            field.site
        }
        None if !source.has_field(body, key) => resource.site,
        _ => return None,
    };
    let mut finding = resource_finding(
        &GCP_PROJECT_DEFAULT_NETWORK,
        path,
        resource,
        site,
        key,
        "Set auto_create_network to false if the project should discard the default network. Use the organization policy constraint compute.skipDefaultNetworkCreation when the network must be skipped during project creation.",
    );
    finding.severity = Severity::Info;
    Some(finding)
}

pub(super) fn firewall(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
    findings: &mut Vec<AgentFinding>,
) {
    let direction = source.field(resource.body, "direction");
    let ingress = match direction {
        Some(field) => {
            source.is_null(field.value) || source.string(field.value).as_deref() == Some("INGRESS")
        }
        None => !source.has_field(resource.body, "direction"),
    };
    let disabled = source.field(resource.body, "disabled");
    let active = match disabled {
        Some(field) => {
            source.is_null(field.value) || source.coerced_boolean(field.value) == Some(false)
        }
        None => !source.has_field(resource.body, "disabled"),
    };
    if !ingress || !active {
        return;
    }
    let Some(world) = source
        .field(resource.body, "source_ranges")
        .and_then(|field| source.literal_sequence(field.value))
        .and_then(|ranges| {
            ranges
                .into_iter()
                .find(|range| world_source(source, *range).is_some())
        })
    else {
        return;
    };
    for (block, iteration) in literal_blocks(source, resource.body, "allow") {
        let Some(protocol) = source.field(block, "protocol") else {
            continue;
        };
        let Some((site, ports)) = sensitive_ingress(source, block, protocol) else {
            continue;
        };
        let port_list = ports
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        let mut finding = resource_finding(
            &GCP_FIREWALL_WORLD_SENSITIVE_PORTS,
            path,
            resource,
            site,
            "Public ingress to sensitive ports",
            &format!("This ingress rule allows any source in its IP family to reach TCP port(s) {port_list}. Restrict the source range to the networks that need access."),
        );
        let related = finding.related_locations.get_or_insert_default();
        related.push(location(path, world, "Unrestricted source CIDR"));
        for (key, field) in [
            ("direction", direction),
            ("disabled", disabled),
            ("protocol", Some(protocol)),
            ("allow for_each", iteration),
        ] {
            if let Some(field) = field.filter(|field| field.site != site) {
                related.push(location(path, field.site, key));
            }
        }
        findings.push(finding);
    }
}

fn sensitive_ingress<'tree>(
    source: &Source<'_>,
    block: Node<'tree>,
    protocol: Field<'tree>,
) -> Option<(Node<'tree>, Vec<u16>)> {
    match source.string(protocol.value)?.to_ascii_lowercase().as_str() {
        "all" => Some((protocol.site, SENSITIVE_TCP_PORTS.to_vec())),
        "tcp" | "6" => match source.field(block, "ports") {
            Some(field) if !source.is_null(field.value) => {
                let values = source.literal_sequence(field.value)?;
                let ports = if values.is_empty() {
                    SENSITIVE_TCP_PORTS.to_vec()
                } else {
                    SENSITIVE_TCP_PORTS
                        .into_iter()
                        .filter(|port| {
                            values
                                .iter()
                                .any(|value| contains_port(source, *value, *port))
                        })
                        .collect()
                };
                (!ports.is_empty()).then_some((field.site, ports))
            }
            Some(field) => Some((field.site, SENSITIVE_TCP_PORTS.to_vec())),
            None if !source.has_field(block, "ports") => {
                Some((protocol.site, SENSITIVE_TCP_PORTS.to_vec()))
            }
            None => None,
        },
        _ => None,
    }
}

fn contains_port(source: &Source<'_>, value: Node<'_>, port: u16) -> bool {
    if let Some(text) = source.string(value) {
        text.split_once('-').map_or_else(
            || text.parse::<u16>() == Ok(port),
            |(start, end)| {
                matches!((start.parse::<u16>(), end.parse::<u16>()),
                    (Ok(start), Ok(end)) if (start..=end).contains(&port))
            },
        )
    } else {
        source.unsigned_integer(value) == Some(u64::from(port))
    }
}

pub(super) fn gke_control_plane(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
) -> Option<AgentFinding> {
    let modern = optional_block(source, resource.body, "control_plane_endpoints_config")?;
    let legacy = optional_block(source, resource.body, "private_cluster_config")?;
    let ip = match modern {
        Some(block) => optional_block(source, block, "ip_endpoints_config")?,
        None => None,
    };
    let modern_ip = declared_bool(source, ip, "enabled")?;
    let private_only = declared_bool(source, legacy, "enable_private_endpoint")?;
    if matches!(modern_ip, Some((_, false))) || matches!(private_only, Some((_, true))) {
        return None;
    }
    let networks = "master_authorized_networks_config";
    let list = optional_block(source, resource.body, networks)?;
    let (site, message, iteration) = match list {
        Some(block) => {
            let (world, iteration) = literal_blocks(source, block, "cidr_blocks")
                .into_iter()
                .filter_map(|(cidr, iteration)| {
                    Some((source.field(cidr, "cidr_block")?, iteration))
                })
                .find(|(field, _)| world_source(source, field.value).is_some())?;
            (world.site, "The configured authorized network includes every address in its IP family. Use a narrower CIDR if the control plane's public IP endpoint is used.", iteration)
        }
        None if !source.has_block(resource.body, networks) => {
            let public = match (modern_ip, private_only) {
                (Some((field, true)), _) | (_, Some((field, false))) => field,
                _ => return None,
            };
            (public.site, "The declared endpoint settings permit public IP access without an authorized-network allowlist. Restrict public IP access to authorized networks or disable the public endpoint.", None)
        }
        None => return None,
    };
    let mut finding = resource_finding(
        &GCP_GKE_UNRESTRICTED_IP_CONTROL_PLANE,
        path,
        resource,
        site,
        "Unrestricted control plane IP configuration",
        message,
    );
    let related = finding.related_locations.get_or_insert_default();
    for (key, item) in [
        ("ip_endpoints_config.enabled", modern_ip),
        ("enable_private_endpoint", private_only),
    ] {
        if let Some((field, _)) = item.filter(|(field, _)| field.site != site) {
            related.push(location(path, field.site, key));
        }
    }
    if let Some(field) = iteration {
        related.push(location(path, field.site, "cidr_blocks for_each"));
    }
    Some(finding)
}

fn literal_blocks<'tree>(
    source: &Source<'_>,
    body: Node<'tree>,
    key: &str,
) -> Vec<(Node<'tree>, Option<Field<'tree>>)> {
    let mut blocks: Vec<_> = source
        .blocks(body, key)
        .into_iter()
        .map(|block| (block, None))
        .collect();
    blocks.extend(
        source
            .dynamic_blocks(body, key)
            .into_iter()
            .filter_map(|block| {
                let iteration = source.field(block, "for_each")?;
                if source.literal_collection_nonempty(iteration.value) == Some(true) {
                    Some((source.block(block, "content")?, Some(iteration)))
                } else {
                    None
                }
            }),
    );
    blocks
}

fn optional_block<'tree>(
    source: &Source<'_>,
    body: Node<'tree>,
    key: &str,
) -> Option<Option<Node<'tree>>> {
    if !source.dynamic_blocks(body, key).is_empty() {
        return None;
    }
    match source.blocks(body, key).as_slice() {
        [block] => Some(Some(*block)),
        [] if !source.has_block(body, key) || matches!(source.format, Format::Hcl) => Some(None),
        _ => None,
    }
}

fn declared_bool<'tree>(
    source: &Source<'_>,
    body: Option<Node<'tree>>,
    key: &str,
) -> Option<Option<(Field<'tree>, bool)>> {
    let Some(body) = body else {
        return Some(None);
    };
    match source.field(body, key) {
        Some(field) if source.is_null(field.value) => Some(None),
        Some(field) => Some(Some((field, source.coerced_boolean(field.value)?))),
        None if !source.has_field(body, key) => Some(None),
        None => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzers::terraform::run;

    #[test]
    fn evaluates_source_family_protocol_and_sensitive_port_ranges_together() {
        let directory = tempfile::tempdir().unwrap();
        let hcl = r#"resource "google_compute_firewall" "range" {
  source_ranges = ["::/0", "2001:db8::/32"]
  allow {
    protocol = "tcp"
    ports = ["20-23"]
  }
}
resource "google_compute_firewall" "all_ports" {
  source_ranges = ["0.0.0.0/0"]
  allow { protocol = "6" }
}
resource "google_compute_firewall" "http_only" {
  source_ranges = ["0.0.0.0/0"]
  allow {
    protocol = "tcp"
    ports = ["80", 443]
  }
}
resource "google_compute_firewall" "world_egress" {
  direction = "EGRESS"
  source_ranges = ["0.0.0.0/0"]
  allow { protocol = "tcp" }
}
resource "google_compute_firewall" "disabled" {
  disabled = true
  source_ranges = ["0.0.0.0/0"]
  allow { protocol = "tcp" }
}
resource "google_compute_firewall" "dynamic" {
  source_ranges = ["0.0.0.0/0"]
  dynamic "allow" {
    for_each = toset(["rule"])
    content {
      protocol = "tcp"
      ports = ["3389"]
    }
  }
}
resource "google_compute_firewall" "empty" {
  source_ranges = ["0.0.0.0/0"]
  dynamic "allow" {
    for_each = []
    content { protocol = "all" }
  }
}
resource "google_compute_firewall" "tag_sources" {
  source_tags = ["authorized"]
  allow { protocol = "all" }
}
resource "google_compute_firewall" "unresolved" {
  source_ranges = var.ranges
  allow { protocol = "all" }
}
"#;
        std::fs::write(directory.path().join("firewall.tf"), hcl).unwrap();
        let report = run(directory.path(), &["firewall.tf".into()], |_| true).unwrap();
        assert!(report.coverage.is_empty());
        assert!(report.findings.iter().all(|item| {
            item.source.rule_id.as_deref() == Some(GCP_FIREWALL_WORLD_SENSITIVE_PORTS.id)
        }));
        let sites: Vec<_> = report
            .findings
            .iter()
            .map(|item| item.location.range.start_line)
            .collect();
        assert_eq!(sites, [5, 10, 35]);
        assert!(report.findings[0].message.contains("20, 21, 22"));
        assert!(report.findings[2]
            .related_locations
            .as_ref()
            .unwrap()
            .iter()
            .any(|loc| { loc.range.start_line == 32 && loc.snippet == "allow for_each" }));
    }

    #[test]
    fn distinguishes_ip_access_from_dns_and_private_cluster_state() {
        let directory = tempfile::tempdir().unwrap();
        let json = r#"{"resource": {"google_container_cluster": {
  "platform_default": {"name": "default"},
  "public": {"control_plane_endpoints_config": {"ip_endpoints_config": {"enabled": true}}},
  "legacy_world": {"master_authorized_networks_config": {"cidr_blocks": [{"cidr_block":"0.0.0.0/0"}]}},
  "limited": {"control_plane_endpoints_config": {"ip_endpoints_config": {"enabled": true}},
    "master_authorized_networks_config": {"cidr_blocks": [{"cidr_block":"198.51.100.20/32"}]}},
  "no_external": {"control_plane_endpoints_config": {"ip_endpoints_config": {"enabled": true}},
    "master_authorized_networks_config": {}},
  "private": {"master_authorized_networks_config": {"cidr_blocks": [{"cidr_block":"0.0.0.0/0"}]},
    "private_cluster_config": {"enable_private_endpoint": true}},
  "dns_only": {"control_plane_endpoints_config": {"ip_endpoints_config": {"enabled": false}},
    "master_authorized_networks_config": {"cidr_blocks": [{"cidr_block":"0.0.0.0/0"}]}},
  "unknown": {"control_plane_endpoints_config": {"ip_endpoints_config": {"enabled": "${var.ip_enabled}"}}}
}}}"#;
        std::fs::write(directory.path().join("cluster.tf.json"), json).unwrap();
        let report = run(directory.path(), &["cluster.tf.json".into()], |_| true).unwrap();
        assert!(report.coverage.is_empty());
        assert!(report.findings.iter().all(|item| {
            item.source.rule_id.as_deref() == Some(GCP_GKE_UNRESTRICTED_IP_CONTROL_PLANE.id)
        }));
        let sites: Vec<_> = report
            .findings
            .iter()
            .map(|item| item.location.range.start_line)
            .collect();
        assert_eq!(sites, [3, 4]);
    }
    #[test]
    fn checks_project_configured_default_network_without_inheriting_org_policy() {
        let source = r#"{
  "resource": {
    "google_project": {
      "omitted": {"name":"Sample", "project_id":"sample-one"},
      "explicit": {"name":"Sample", "project_id":"sample-two", "auto_create_network":true},
      "unset": {"name":"Sample", "project_id":"sample-three", "auto_create_network":null},
      "disabled": {"name":"Sample", "project_id":"sample-four", "auto_create_network":false},
      "dynamic": {"name":"Sample", "project_id":"sample-five", "auto_create_network":"${var.create}"},
      "empty_count": {"count":0, "name":"Sample", "project_id":"sample-six"}
    }
  }
}"#;
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("projects.tf.json"), source).unwrap();
        let report = run(dir.path(), &["projects.tf.json".into()], |_| true).unwrap();
        assert!(report.coverage.is_empty());
        let lines: Vec<_> = report
            .findings
            .iter()
            .filter(|finding| {
                finding.source.rule_id.as_deref() == Some(GCP_PROJECT_DEFAULT_NETWORK.id)
                    && finding.severity == Severity::Info
            })
            .map(|finding| finding.location.range.start_line)
            .collect();
        assert_eq!(lines, [4, 5, 6]);
    }
}
