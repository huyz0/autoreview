use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::syntax::{Field, Resource, Source};
use super::{location, resource_finding, Rule, TOOL};

const GKE_HARDENING: &str =
    "https://docs.cloud.google.com/kubernetes-engine/docs/how-to/hardening-your-cluster";
const GKE_SHIELDED: &str =
    "https://docs.cloud.google.com/kubernetes-engine/docs/how-to/shielded-gke-nodes";

pub(in crate::analyzers) const GCP_GKE_LEGACY_ABAC: Rule = Rule {
    id: "terraform-gcp-gke-legacy-abac-enabled",
    category: "security",
    subcategory: "access-control.authorization",
    tool: TOOL,
    title: "GKE cluster enables legacy ABAC",
    reference: GKE_HARDENING,
    enabled_by: "Terraform GKE clusters",
};

pub(in crate::analyzers) const GCP_GKE_LEGACY_CLIENT_CERTIFICATES: Rule = Rule {
    id: "terraform-gcp-gke-legacy-client-certificates",
    subcategory: "access-control.authentication",
    title: "GKE cluster requests a legacy client certificate",
    ..GCP_GKE_LEGACY_ABAC
};

pub(in crate::analyzers) const GCP_GKE_SHIELDED_NODES_DISABLED: Rule = Rule {
    id: "terraform-gcp-gke-shielded-nodes-disabled",
    subcategory: "access-control.authentication",
    title: "GKE cluster disables Shielded Nodes",
    reference: GKE_SHIELDED,
    ..GCP_GKE_LEGACY_ABAC
};

pub(in crate::analyzers) const GCP_SHIELDED_INTEGRITY_MONITORING_DISABLED: Rule = Rule {
    id: "terraform-gcp-shielded-integrity-monitoring-disabled",
    subcategory: "access-control.authentication",
    title: "Google Cloud configuration disables Shielded VM integrity monitoring",
    reference: "https://docs.cloud.google.com/compute/docs/instances/modifying-shielded-vm",
    enabled_by:
        "Terraform Google Compute Engine instances and templates and GKE node configurations",
    ..GCP_GKE_LEGACY_ABAC
};

pub(in crate::analyzers) const GCP_GKE_VM_METADATA_TO_PODS: Rule = Rule {
    id: "terraform-gcp-gke-exposes-compute-metadata-to-pods",
    subcategory: "access-control.authorization",
    title: "GKE node configuration exposes Compute Engine metadata to pods",
    reference: "https://docs.cloud.google.com/kubernetes-engine/docs/how-to/workload-identity",
    enabled_by: "Terraform GKE cluster and node pool configurations",
    ..GCP_GKE_LEGACY_ABAC
};

pub(in crate::analyzers) const GCP_GKE_NETWORK_POLICY_DISABLED: Rule = Rule {
    id: "terraform-gcp-gke-network-policy-disabled",
    subcategory: "access-control.network",
    title: "GKE cluster disables legacy network policy enforcement",
    reference: "https://docs.cloud.google.com/kubernetes-engine/docs/concepts/dataplane-v2",
    ..GCP_GKE_LEGACY_ABAC
};

pub(in crate::analyzers) const GCP_INSTANCE_OS_LOGIN_DISABLED: Rule = Rule {
    id: "terraform-gcp-instance-disables-os-login",
    subcategory: "access-control.authentication",
    title: "Compute Engine instance declares OS Login disabled",
    reference: "https://docs.cloud.google.com/compute/docs/oslogin/set-up-oslogin#disable_os_login_for_a_single_vm",
    enabled_by: "Terraform Compute Engine instances",
    ..GCP_GKE_LEGACY_ABAC
};

pub(in crate::analyzers) const GCP_INSTANCE_SERIAL_CONSOLE_ENABLED: Rule = Rule {
    id: "terraform-gcp-instance-enables-serial-console",
    subcategory: "access-control.remote-management",
    title: "Compute Engine instance requests interactive serial console access",
    reference: "https://docs.cloud.google.com/compute/docs/troubleshooting/troubleshooting-using-the-serial-console",
    ..GCP_INSTANCE_OS_LOGIN_DISABLED
};

pub(in crate::analyzers) const GCP_REDIS_AUTH_DISABLED: Rule = Rule {
    id: "terraform-gcp-redis-auth-disabled",
    subcategory: "access-control.authentication",
    title: "Memorystore instance configuration leaves Redis AUTH disabled",
    reference: "https://docs.cloud.google.com/memorystore/docs/redis/reference/rest/v1/projects.locations.instances",
    enabled_by: "Terraform Memorystore for Redis instances",
    ..GCP_GKE_LEGACY_ABAC
};

pub(in crate::analyzers) const GCP_REDIS_CLIENT_TLS_DISABLED: Rule = Rule {
    id: "terraform-gcp-redis-client-tls-disabled",
    subcategory: "transport.tls",
    title: "Memorystore instance configuration leaves Redis client TLS disabled",
    reference: "https://docs.cloud.google.com/memorystore/docs/redis/manage-in-transit-encryption",
    ..GCP_REDIS_AUTH_DISABLED
};

pub(in crate::analyzers) const GCP_PUBLIC_DNS_ZONE_DISABLES_DNSSEC: Rule = Rule {
    id: "terraform-gcp-public-dns-zone-disables-dnssec",
    category: "security",
    subcategory: "crypto.mode",
    tool: TOOL,
    title: "Public Cloud DNS zone explicitly disables DNSSEC",
    reference: "https://docs.cloud.google.com/dns/docs/dnssec-config",
    enabled_by: "Terraform public Cloud DNS managed zones",
};

pub(in crate::analyzers) const GCP_DNSSEC_CONFIGURES_RSASHA1: Rule = Rule {
    id: "terraform-gcp-dnssec-configures-rsasha1",
    subcategory: "crypto.algorithm",
    title: "Cloud DNS configures RSA/SHA-1 for DNSSEC signing",
    reference: "https://www.rfc-editor.org/rfc/rfc9905.html",
    ..GCP_PUBLIC_DNS_ZONE_DISABLES_DNSSEC
};

pub(super) fn inspect_dns_zone(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
    findings: &mut Vec<AgentFinding>,
) {
    let default_public = !source.has_block(resource.body, "private_visibility_config")
        && source
            .dynamic_blocks(resource.body, "private_visibility_config")
            .is_empty();
    let public = match source.field(resource.body, "visibility") {
        Some(field) if source.is_null(field.value) => default_public,
        Some(field) => source.string(field.value).as_deref() == Some("public"),
        None => !source.has_field(resource.body, "visibility") && default_public,
    };
    if !public
        || !source
            .dynamic_blocks(resource.body, "dnssec_config")
            .is_empty()
    {
        return;
    }
    let Some(config) = source.block(resource.body, "dnssec_config") else {
        return;
    };
    if let Some(state) = source
        .field(config, "state")
        .filter(|field| source.string(field.value).as_deref() == Some("off"))
    {
        findings.push(resource_finding(
            &GCP_PUBLIC_DNS_ZONE_DISABLES_DNSSEC,
            path, resource, state.site, "dnssec_config.state",
            "Plan to enable DNSSEC for this public zone and publish the required DS records at its parent.",
        ));
    }
    if !source
        .dynamic_blocks(config, "default_key_specs")
        .is_empty()
    {
        return;
    }
    let specs = source.blocks(config, "default_key_specs");
    let role = |spec| source.string(source.field(spec, "key_type")?.value);
    let roles = specs.iter().copied().map(role).collect::<Option<Vec<_>>>();
    let Some(roles) = roles else {
        return;
    };
    for kind in ["keySigning", "zoneSigning"] {
        let mut matching = specs
            .iter()
            .zip(&roles)
            .filter(|(_, role)| role.as_str() == kind);
        let Some((spec, _)) = matching.next() else {
            continue;
        };
        if matching.next().is_some() {
            continue;
        }
        if let Some(algorithm) = source
            .field(*spec, "algorithm")
            .filter(|field| source.string(field.value).as_deref() == Some("rsasha1"))
        {
            findings.push(resource_finding(
                &GCP_DNSSEC_CONFIGURES_RSASHA1,
                path, resource, algorithm.site, "default_key_specs.algorithm",
                "Choose a supported signing algorithm such as RSA/SHA-256 or ECDSA P-256 with SHA-256. Follow the Cloud DNS migration procedure for an existing signed zone.",
            ));
        }
    }
}

pub(super) fn inspect_redis_instance(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
    findings: &mut Vec<AgentFinding>,
) {
    let auth = "auth_enabled";
    if let Some(site) = disabled_redis_setting(source, resource, auth, |value| {
        source.coerced_boolean(value) == Some(false)
    }) {
        findings.push(resource_finding(
            &GCP_REDIS_AUTH_DISABLED, path, resource, site, auth,
            "Redis AUTH defaults to off. Enable auth_enabled and configure clients to authenticate.",
        ));
    }
    let tls = "transit_encryption_mode";
    if let Some(site) = disabled_redis_setting(source, resource, tls, |value| {
        source.string(value).as_deref() == Some("DISABLED")
    }) {
        findings.push(resource_finding(
            &GCP_REDIS_CLIENT_TLS_DISABLED, path, resource, site, tls,
            "Client TLS defaults to disabled. Use SERVER_AUTHENTICATION for new instances and plan a migration before replacing an existing instance.",
        ));
    }
}

fn disabled_redis_setting<'tree>(
    source: &Source<'_>,
    resource: &Resource<'tree>,
    key: &str,
    is_disabled: impl Fn(Node<'tree>) -> bool,
) -> Option<Node<'tree>> {
    match source.field(resource.body, key) {
        Some(field) if source.is_null(field.value) || is_disabled(field.value) => Some(field.site),
        None if !source.has_field(resource.body, key) => Some(resource.site),
        _ => None,
    }
}

pub(super) fn inspect_instance_metadata(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
    findings: &mut Vec<AgentFinding>,
) {
    let Some(metadata) = source.field(resource.body, "metadata") else {
        return;
    };
    let fields: Vec<_> = source
        .map_fields(metadata.value)
        .into_iter()
        .map(|field| source.key_name(field.key).map(|key| (key, field)))
        .collect::<Option<_>>()
        .unwrap_or_default();
    for (key, value, rule, message) in [
        ("enable-oslogin", false, &GCP_INSTANCE_OS_LOGIN_DISABLED,
         "This instance setting overrides project metadata. Enable OS Login on the instance or inherit a verified enabled project setting."),
        ("serial-port-enable", true, &GCP_INSTANCE_SERIAL_CONSOLE_ENABLED,
         "Disable interactive serial console access for this instance unless it is required for recovery."),
    ] {
        let mut entries = fields.iter().filter(|(name, _)| name == key);
        if let Some((_, field)) = entries.next() {
            if entries.next().is_none() && metadata_boolean(source, field.value) == Some(value) {
                findings.push(resource_finding(rule, path, resource, field.site, key, message));
            }
        }
    }
}

pub(super) fn metadata_boolean(source: &Source<'_>, node: Node<'_>) -> Option<bool> {
    source
        .boolean(node)
        .or_else(|| {
            let text = source.string(node)?;
            match text.to_ascii_lowercase().as_str() {
                "true" | "y" | "yes" | "1" => Some(true),
                "false" | "n" | "no" | "0" => Some(false),
                _ => None,
            }
        })
        .or_else(|| match source.unsigned_integer(node)? {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        })
}

pub(super) fn cluster(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
    findings: &mut Vec<AgentFinding>,
) {
    let autopilot = "enable_autopilot";
    if !matches!(
        declared_bool(source, resource.body, autopilot),
        Some(None | Some(false))
    ) {
        return;
    }
    let first = findings.len();
    for (key, state, rule, message) in [
        ("enable_legacy_abac", true, &GCP_GKE_LEGACY_ABAC,
            "Disable legacy attribute-based access control and use Kubernetes RBAC for cluster authorization."),
        ("enable_shielded_nodes", false, &GCP_GKE_SHIELDED_NODES_DISABLED,
            "Enable Shielded Nodes to give GKE a verifiable node identity."),
    ] {
        if let Some(field) = flag(source, resource.body, key, state) {
            findings.push(resource_finding(rule, path, resource, field.site, key, message));
        }
    }
    if let Some(field) = source
        .block(resource.body, "master_auth")
        .and_then(|auth| source.block(auth, "client_certificate_config"))
        .and_then(|cert| flag(source, cert, "issue_client_certificate", true))
    {
        findings.push(resource_finding(
            &GCP_GKE_LEGACY_CLIENT_CERTIFICATES, path, resource, field.site,
            "issue_client_certificate = true",
            "Disable legacy client certificate issuance and authenticate to the API server through an approved identity provider.",
        ));
    }
    if let Some(finding) = network_policy(path, source, resource) {
        findings.push(finding);
    }

    let remove = "remove_default_node_pool";
    if declared_bool(source, resource.body, remove) != Some(Some(true)) {
        let first_default = findings.len();
        node_pool(path, source, resource, resource.body, findings);
        cite_setting(
            path,
            source,
            resource.body,
            remove,
            &mut findings[first_default..],
        );
    }
    for pool in source.blocks(resource.body, "node_pool") {
        node_pool(path, source, resource, pool, findings);
    }
    cite_setting(
        path,
        source,
        resource.body,
        autopilot,
        &mut findings[first..],
    );
}

pub(super) fn inspect_node_pool(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
    findings: &mut Vec<AgentFinding>,
) {
    node_pool(path, source, resource, resource.body, findings);
}

fn node_pool(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
    pool: Node<'_>,
    findings: &mut Vec<AgentFinding>,
) {
    let Some(node) = source.block(pool, "node_config") else {
        return;
    };
    findings.extend(integrity_monitoring(path, source, resource, node));
    if let Some(config) = source.block(node, "workload_metadata_config") {
        if let Some((key, field)) = exposed_vm_metadata(source, config) {
            findings.push(resource_finding(
                &GCP_GKE_VM_METADATA_TO_PODS, path, resource, field.site, key,
                "This node configuration exposes Compute Engine VM metadata to pods. Configure Workload Identity Federation and use the GKE metadata server for the node pool.",
            ));
        }
    }
}

pub(super) fn exposed_vm_metadata<'tree>(
    source: &Source<'_>,
    config: Node<'tree>,
) -> Option<(&'static str, Field<'tree>)> {
    let (key, exposed) = if source.has_field(config, "mode") {
        ("mode", "GCE_METADATA")
    } else {
        ("node_metadata", "EXPOSE")
    };
    let field = source.field(config, key)?;
    (source.string(field.value).as_deref() == Some(exposed)).then_some((key, field))
}

pub(super) fn integrity_monitoring(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
    body: Node<'_>,
) -> Option<AgentFinding> {
    let shielded = source.block(body, "shielded_instance_config")?;
    let field = flag(source, shielded, "enable_integrity_monitoring", false)?;
    Some(resource_finding(
        &GCP_SHIELDED_INTEGRITY_MONITORING_DISABLED, path, resource, field.site,
        "enable_integrity_monitoring = false",
        "Enable Shielded VM integrity monitoring to detect unexpected changes to boot measurements.",
    ))
}

fn network_policy(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
) -> Option<AgentFinding> {
    let key = "datapath_provider";
    let configured = source.field(resource.body, key);
    match configured {
        Some(field)
            if source.is_null(field.value)
                || matches!(
                    source.string(field.value).as_deref(),
                    Some("LEGACY_DATAPATH" | "DATAPATH_PROVIDER_UNSPECIFIED")
                ) => {}
        None if !source.has_field(resource.body, key) => (),
        _ => return None,
    }
    let policy = source.block(resource.body, "network_policy")?;
    let field = flag(source, policy, "enabled", false)?;
    let mut finding = resource_finding(
        &GCP_GKE_NETWORK_POLICY_DISABLED, path, resource, field.site,
        "network_policy.enabled = false",
        "Enable network policy enforcement on the legacy datapath or use GKE Dataplane V2, which enforces Kubernetes network policies.",
    );
    cite_setting(
        path,
        source,
        resource.body,
        key,
        std::slice::from_mut(&mut finding),
    );
    Some(finding)
}

fn flag<'tree>(
    source: &Source<'_>,
    body: Node<'tree>,
    key: &str,
    state: bool,
) -> Option<Field<'tree>> {
    source
        .field(body, key)
        .filter(|field| source.coerced_boolean(field.value) == Some(state))
}

fn declared_bool(source: &Source<'_>, body: Node<'_>, key: &str) -> Option<Option<bool>> {
    match source.field(body, key) {
        Some(field) if source.is_null(field.value) => Some(None),
        Some(field) => source.coerced_boolean(field.value).map(Some),
        None if !source.has_field(body, key) => Some(None),
        None => None,
    }
}

fn cite_setting(
    path: &str,
    source: &Source<'_>,
    body: Node<'_>,
    key: &str,
    findings: &mut [AgentFinding],
) {
    if let Some(field) = source.field(body, key) {
        for finding in findings {
            finding
                .related_locations
                .get_or_insert_default()
                .push(location(path, field.site, key));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzers::terraform::run;

    #[test]
    fn flags_declared_gke_opt_outs_and_preserves_managed_enforcement() {
        let dir = tempfile::tempdir().unwrap();
        let code = r#"resource "google_container_cluster" "legacy" {
  enable_legacy_abac = true
  enable_shielded_nodes = false
  datapath_provider = "LEGACY_DATAPATH"
  network_policy { enabled = false }
  master_auth {
    client_certificate_config { issue_client_certificate = "true" }
  }
  node_config {
    workload_metadata_config { mode = "GCE_METADATA" }
    shielded_instance_config { enable_integrity_monitoring = false }
  }
}
resource "google_container_cluster" "v2" {
  datapath_provider = "ADVANCED_DATAPATH"
  network_policy { enabled = false }
  node_config {
    workload_metadata_config { mode = "GKE_METADATA" }
  }
}
resource "google_container_cluster" "managed" {
  enable_autopilot = true
  enable_shielded_nodes = false
  network_policy { enabled = false }
}
resource "google_container_cluster" "unresolved" {
  datapath_provider = var.datapath
  enable_legacy_abac = var.abac
  network_policy { enabled = false }
}
resource "google_container_cluster" "removed" {
  remove_default_node_pool = true
  node_config {
    workload_metadata_config { mode = "GCE_METADATA" }
  }
  node_pool {
    node_config {
      workload_metadata_config { node_metadata = "EXPOSE" }
    }
  }
}
"#;
        std::fs::write(dir.path().join("hardening.tf"), code).unwrap();
        let review = run(dir.path(), &["hardening.tf".into()], |_| true).unwrap();
        assert!(review.coverage.is_empty());
        let findings: Vec<_> = review
            .findings
            .iter()
            .map(|finding| {
                (
                    finding.source.rule_id.as_deref().unwrap(),
                    finding.location.range.start_line,
                )
            })
            .collect();
        assert_eq!(
            findings,
            [
                (GCP_GKE_LEGACY_ABAC.id, 2),
                (GCP_GKE_SHIELDED_NODES_DISABLED.id, 3),
                (GCP_GKE_LEGACY_CLIENT_CERTIFICATES.id, 7),
                (GCP_GKE_NETWORK_POLICY_DISABLED.id, 5),
                (GCP_SHIELDED_INTEGRITY_MONITORING_DISABLED.id, 11),
                (GCP_GKE_VM_METADATA_TO_PODS.id, 10),
                (GCP_GKE_VM_METADATA_TO_PODS.id, 38),
            ]
        );
        assert!(review.findings[3]
            .related_locations
            .as_ref()
            .unwrap()
            .iter()
            .any(|loc| { loc.range.start_line == 4 && loc.snippet == "datapath_provider" }));
    }

    #[test]
    fn checks_separate_node_pools_and_compute_instance_templates() {
        let dir = tempfile::tempdir().unwrap();
        let code = r#"{"resource": {
  "google_container_node_pool": {
    "exposed": {"node_config": {"workload_metadata_config": {"node_metadata":"EXPOSE"},
      "shielded_instance_config": {"enable_integrity_monitoring":false}}},
    "inherited": {"node_config": {}},
    "computed": {"node_config": {"workload_metadata_config": {"mode":"${var.metadata}", "node_metadata":"EXPOSE"}}}
  },
  "google_compute_region_instance_template": {
    "disabled": {"shielded_instance_config": [{"enable_integrity_monitoring":"false"}]},
    "default": {"shielded_instance_config": [{"enable_secure_boot":true}]}
  }
}}"#;
        std::fs::write(dir.path().join("hardening.tf.json"), code).unwrap();
        let review = run(dir.path(), &["hardening.tf.json".into()], |_| true).unwrap();
        assert!(review.coverage.is_empty());
        let ids: Vec<_> = review
            .findings
            .iter()
            .map(|finding| finding.source.rule_id.as_deref().unwrap())
            .collect();
        assert_eq!(
            ids,
            [
                GCP_SHIELDED_INTEGRITY_MONITORING_DISABLED.id,
                GCP_GKE_VM_METADATA_TO_PODS.id,
                GCP_SHIELDED_INTEGRITY_MONITORING_DISABLED.id,
            ]
        );
    }
}
