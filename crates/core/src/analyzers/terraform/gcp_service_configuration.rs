use autoreview_schema::{artifact_config::GcpServiceConfigurationCheck as Check, AgentFinding};
use tree_sitter::Node;

use super::resource_policy::{nested_body, omitted_or_false, AWS_RDS_MULTI_AZ};
use super::syntax::{Resource, Source};
use super::{resource_finding, Rule};

pub(in crate::analyzers) const RULE: Rule = Rule {
    id: "terraform-gcp-service-configuration-policy",
    subcategory: "configuration.cloud-policy",
    title: "Google Cloud resource violates a repository configuration policy",
    reference: "https://registry.terraform.io/providers/hashicorp/google/latest/docs",
    enabled_by: "artifactChecks.terraformPolicies.gcpServiceConfiguration",
    ..AWS_RDS_MULTI_AZ
};

const CLOUD_BUILD: &str = "google_cloudbuild_worker_pool";
const DATAFLOW: &str = "google_dataflow_job";
const DATA_FUSION: &str = "google_data_fusion_instance";
const DATAPROC: &str = "google_dataproc_cluster";
const SUBNET: &str = "google_compute_subnetwork";
const CLOUD_SQL: &str = "google_sql_database_instance";

pub(super) fn supports(kind: &str) -> bool {
    matches!(
        kind,
        CLOUD_BUILD | DATAFLOW | DATA_FUSION | DATAPROC | SUBNET | CLOUD_SQL
    )
}

pub(super) fn inspect<'tree>(
    path: &str,
    source: &Source<'_>,
    kind: &str,
    resource: &Resource<'tree>,
    check: Check,
) -> Option<AgentFinding> {
    let (site, setting, message) = match kind {
        SUBNET => subnet_violation(source, resource, check)?,
        _ => service_violation(source, kind, resource, check)?,
    };
    Some(resource_finding(
        &RULE, path, resource, site, setting, message,
    ))
}

type Violation<'tree> = (Node<'tree>, &'static str, &'static str);

fn service_violation<'tree>(
    source: &Source<'_>,
    kind: &str,
    resource: &Resource<'tree>,
    check: Check,
) -> Option<Violation<'tree>> {
    let body = resource.body;
    let name = resource.name;
    Some(match (kind, check) {
        (CLOUD_BUILD, Check::PrivateCloudBuildWorkers) => (
            omitted_or_false(
                source,
                nested_body(source, body, &["worker_config"])??,
                "no_external_ip",
                name,
            )?,
            "worker_config.no_external_ip",
            "Set no_external_ip to true for this Cloud Build worker pool.",
        ),
        (DATAFLOW, Check::PrivateDataflowWorkers) => (
            omitted_or_mode(source, body, "ip_configuration", "WORKER_IP_PUBLIC", name)?,
            "ip_configuration",
            "Select private worker IPs for this Dataflow job.",
        ),
        (DATA_FUSION, Check::PrivateDataFusion) => (
            omitted_or_false(source, body, "private_instance", name)?,
            "private_instance",
            "Configure this Data Fusion instance to use private networking.",
        ),
        (DATA_FUSION, Check::DataFusionMonitoring) => (
            omitted_or_false(source, body, "enable_stackdriver_monitoring", name)?,
            "enable_stackdriver_monitoring",
            "Enable Google Cloud Monitoring for this Data Fusion instance.",
        ),
        (DATAPROC, Check::PrivateDataprocNodes) => (
            omitted_or_false(
                source,
                nested_body(source, body, &["cluster_config", "gce_cluster_config"])??,
                "internal_ip_only",
                name,
            )?,
            "gce_cluster_config.internal_ip_only",
            "Declare internal-only IPs for the nodes in this Dataproc cluster.",
        ),
        (CLOUD_SQL, Check::CloudSqlNoPublicIpv4) => {
            let ip = nested_body(source, body, &["settings", "ip_configuration"])??;
            let field = source.field(ip, "ipv4_enabled")?;
            return (source.boolean(field.value) == Some(true)).then_some((
                field.site,
                "settings.ip_configuration.ipv4_enabled",
                "Disable the explicitly enabled public IPv4 endpoint for this Cloud SQL instance.",
            ));
        }
        _ => return None,
    })
}

fn subnet_violation<'tree>(
    source: &Source<'_>,
    resource: &Resource<'tree>,
    check: Check,
) -> Option<Violation<'tree>> {
    let body = resource.body;
    let purpose = optional_string(source, body, "purpose")?;
    if !matches!(purpose.as_deref(), None | Some("PRIVATE")) {
        return None;
    }
    let stack = optional_string(source, body, "stack_type")?;
    let (site, setting, message) = match (check, stack.as_deref()) {
        (Check::PrivateIpv4GoogleAccess, None | Some("IPV4_ONLY" | "IPV4_IPV6")) => (
            omitted_or_false(source, body, "private_ip_google_access", resource.name)?,
            "private_ip_google_access",
            "Enable Private Google Access for IPv4 on this workload subnet.",
        ),
        (Check::PrivateIpv6GoogleAccess, Some("IPV4_IPV6" | "IPV6_ONLY")) => (
            omitted_or_mode(
                source,
                body,
                "private_ipv6_google_access",
                "DISABLE_GOOGLE_ACCESS",
                resource.name,
            )?,
            "private_ipv6_google_access",
            "Enable the required Private Google Access mode for IPv6 on this workload subnet.",
        ),
        _ => return None,
    };
    Some((site, setting, message))
}

fn optional_string(source: &Source<'_>, body: Node<'_>, name: &str) -> Option<Option<String>> {
    match source.field(body, name) {
        Some(field) => source.string(field.value).map(Some),
        None if !source.has_field(body, name) => Some(None),
        None => None,
    }
}

fn omitted_or_mode<'tree>(
    source: &Source<'_>,
    body: Node<'tree>,
    name: &str,
    disabled: &str,
    omission: Node<'tree>,
) -> Option<Node<'tree>> {
    match source.field(body, name) {
        Some(field) if source.string(field.value).as_deref() == Some(disabled) => Some(field.site),
        None if !source.has_field(body, name) => Some(omission),
        _ => None,
    }
}
