"""Replay eight pinned Google Cloud declarations and provider-shaped controls."""

import argparse
from hashlib import file_digest
import json
import runpy
from pathlib import Path
import tempfile

RULE = "terraform-gcp-service-configuration-policy"
PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
CLOUD_BUILD = "google_cloudbuild_worker_pool"
DATAFLOW = "google_dataflow_job"
FUSION = "google_data_fusion_instance"
DATAPROC = "google_dataproc_cluster"
SUBNET = "google_compute_subnetwork"
SQL = "google_sql_database_instance"
PROVIDER = "https://registry.terraform.io/providers/hashicorp/google/7.24.0/docs/resources/"
DATAPROC_PROVIDER_SOURCE = (
    "https://github.com/hashicorp/terraform-provider-google/blob/v7.24.0/"
    "google/services/dataproc/resource_dataproc_cluster.go#L2341-L2344"
)
DATAPROC_MANAGED_DEFAULTS = (
    "https://docs.cloud.google.com/managed-spark/docs/concepts/configuring-clusters/network"
)
LEGACY_NOTEBOOK_RETIREMENT = (
    "https://docs.cloud.google.com/vertex-ai/docs/workbench/user-managed/migrate-to-instances"
)

# category, upstream ID, resource, scoped check, raw positives, raw clean,
# proposed exact native lines.
RAW = (
    ("security", "gcp-build-workers-private", CLOUD_BUILD,
     "privateCloudBuildWorkers", (3, 15), (25,), (9, 15)),
    ("security", "gcp-dataflow-private-job", DATAFLOW,
     "privateDataflowWorkers", (16, 29), (2,), (16, 37)),
    ("security", "gcp-datafusion-private-instance", FUSION,
     "privateDataFusion", (3,), (23,), (3,)),
    ("security", "gcp-datafusion-stack-driver-monitoring", FUSION,
     "dataFusionMonitoring", (24, 44), (2,), (24, 52)),
    ("security", "gcp-dataproc-cluster-public-ip", DATAPROC,
     "privateDataprocNodes", (24, 46), (2,), (24, 55)),
    ("security", "gcp-sub-network-private-google-enabled", SUBNET,
     "privateIpv4GoogleAccess", (17, 25), (2,), (17, 29)),
    ("best-practice", "gcp-ipv6-private-google-enabled", SUBNET,
     "privateIpv6GoogleAccess", (3, 20), (35, 51), (20,)),
    ("security", "gcp-sqlserver-no-public-ip", SQL,
     "cloudSqlNoPublicIpv4", (3, 58), (113, 168, 204, 215), (36, 92)),
)

CURRENT_NATIVE = {
    "gcp-build-workers-private": "No native Google worker-pool external-IP check.",
    "gcp-dataflow-private-job": "The explicit-encryption policy can inspect this resource's KMS key, independently of worker IP mode.",
    "gcp-datafusion-private-instance": "The scoped GCP logging policy checks enable_stackdriver_logging. It leaves Data Fusion network mode to a separate check.",
    "gcp-datafusion-stack-driver-monitoring": "The scoped GCP logging policy reads enable_stackdriver_logging only. Logging and monitoring are independent settings.",
    "gcp-dataproc-cluster-public-ip": "The explicit-encryption policy reads cluster_config.encryption_config.kms_key_name. Dataproc IAM rules inspect public identities on IAM resources.",
    "gcp-sub-network-private-google-enabled": "The scoped GCP logging policy checks log_config with proxy-subnet applicability. It leaves Private Google Access to a separate setting.",
    "gcp-ipv6-private-google-enabled": "The scoped GCP logging policy models subnet flow logs, independently of Private Google Access and stack type.",
    "gcp-sqlserver-no-public-ip": "terraform-gcp-cloud-sql-unrestricted-ipv4 requires a world IPv4 authorized network as well as an available public endpoint. The two raw positives enable a public IP without world CIDRs, so that native detector stays quiet.",
}

FIXTURE_SEMANTICS = (
    "Cloud Build policy requires a declared no_external_ip=true under worker_config. "
    "The provider models omission as computed, and proxy or NAT egress remains external.",
    "Dataflow classic templates use ip_configuration. Public worker addresses are "
    "the documented service default. Worker IP configuration leaves effective routes, "
    "firewall rules and flex-template options to separate analysis.",
    "Data Fusion private_instance and enable_stackdriver_monitoring are independent "
    "declarations. A network_config block alone does not make a Data Fusion instance private.",
    "The Dataproc Google provider schema defaults the nested internal_ip_only field "
    "to false and sends it when gce_cluster_config is present. The server defaults "
    "to internal-only on newer images when that field is omitted from the API request. "
    "Leave the missing whole GCE configuration unresolved in this check.",
    "Apply subnet checks to eligible workload subnets. The IPv6 raw positive at "
    "resource line 3 supplies a boolean to a string enum. Treat that invalid field "
    "as unresolved and verify DISABLE_GOOGLE_ACCESS with the supplemental control. "
    "Retain both permitted directions and skip IPv4-only subnets for the IPv6 check.",
    "The Cloud SQL upstream YAML does not constrain database_version. Match a literal "
    "ipv4_enabled=true on supported instances, including another engine. Leave "
    "implicit endpoint state to a separate default-aware check, preserving the raw "
    "omission controls. A configured private network can coexist with a public IPv4.",
    "The adjacent Vertex rule gcp-vertexai-private-instance pins google_notebooks_instance, "
    "whose new creation and support ended in April 2025. An external legacy constraint "
    "remains for the pinned resource. Current google_workbench_instance networking is "
    "a distinct migration-aware rule candidate.",
)


def fixture(kind, cases, variables=""):
    """Render compact, line-stable HCL cases for the existing replay harness."""
    rendered = [variables.strip()] if variables else []
    for name, fields in cases:
        label = name.removesuffix(" # hit").replace("_", "-")
        header = f'resource "{kind}" "{name.removesuffix(" # hit")}" {{'
        if name.endswith(" # hit"):
            header += " # hit"
        rendered.append(f'{header}\n  name = "{label}"\n{fields.strip(chr(10))}\n}}')
    return "\n\n".join(rendered) + "\n"


WORKER = '''  location = "us-central1"
  worker_config {{
    machine_type = "e2-standard-4"
    no_external_ip = {}
  }}'''
FLOW = '''  template_gcs_path = "gs://example-templates/classic/template"
  temp_gcs_location = "gs://example-work/temp"
  region = "us-central1"
  ip_configuration = {}'''
FUSION_BASE = '''  region = "us-central1"
  type = "BASIC"'''
FUSION_PRIVATE_CONFIG = '''  network_config {
    network       = "projects/example-project/global/networks/analytics"
    ip_allocation = "10.80.0.0/22"
  }'''
DATAPROC_BASE = '''  region = "us-central1"
  cluster_config {{
    gce_cluster_config {{
      subnetwork = "projects/example-project/regions/us-central1/subnetworks/analytics"
{}
    }}
    software_config {{
      image_version = "2.2-debian12"
    }}
  }}'''
SUBNET_BASE = '''  network = "projects/example-project/global/networks/analytics"
  region = "us-central1"'''
SUBNET_IPV4 = SUBNET_BASE + '\n  ip_cidr_range = "10.20.0.0/24"'
SUBNET_DUAL = SUBNET_IPV4 + '\n  stack_type = "IPV4_IPV6"\n  ipv6_access_type = "EXTERNAL"'
SQL_BASE = '''  region = "us-central1"
  database_version = "{}"
  settings {{
    tier = "db-custom-2-7680"
    ip_configuration {{
      private_network = "projects/example-project/global/networks/analytics"
      ipv4_enabled = {}
    }}
  }}'''

CONTROLS = {
    "cloud-build-workers.tf": (CLOUD_BUILD, ("privateCloudBuildWorkers",), fixture(
        CLOUD_BUILD,
        [
            ("declared_public", WORKER.format("false # hit")),
            ("private", WORKER.format("true")),
            ("computed", WORKER.format("var.private_workers")),
        ],
        'variable "private_workers" { type = bool }',
    )),
    "classic-dataflow-workers.tf": (DATAFLOW, ("privateDataflowWorkers",), fixture(
        DATAFLOW,
        [
            ("declared_public", FLOW.format('"WORKER_IP_PUBLIC" # hit')),
            ("private", FLOW.format('"WORKER_IP_PRIVATE"')),
            ("computed", FLOW.format("var.worker_ip_mode")),
        ],
        'variable "worker_ip_mode" { type = string }',
    )),
    "data-fusion-private.tf": (FUSION, ("privateDataFusion",), fixture(
        FUSION,
        [
            ("public", FUSION_BASE + "\n  private_instance = false # hit"),
            ("private", FUSION_BASE + "\n  private_instance = true\n" + FUSION_PRIVATE_CONFIG),
            ("computed", FUSION_BASE + "\n  private_instance = var.is_private"),
        ],
        'variable "is_private" { type = bool }',
    )),
    "data-fusion-monitoring.tf": (FUSION, ("dataFusionMonitoring",), fixture(
        FUSION,
        [
            ("logging_only", FUSION_BASE + "\n  enable_stackdriver_logging = true"
             + "\n  enable_stackdriver_monitoring = false # hit"),
            ("monitoring_only", FUSION_BASE + "\n  enable_stackdriver_logging = false"
             + "\n  enable_stackdriver_monitoring = true"),
            ("computed", FUSION_BASE + "\n  enable_stackdriver_monitoring = var.monitoring"),
        ],
        'variable "monitoring" { type = bool }',
    )),
    "dataproc-worker-network.tf": (DATAPROC, ("privateDataprocNodes",), fixture(
        DATAPROC,
        [
            ("public", DATAPROC_BASE.format("      internal_ip_only = false # hit")),
            ("provider_nested_default # hit", DATAPROC_BASE.format("")),
            ("private", DATAPROC_BASE.format("      internal_ip_only = true")),
            ("computed", DATAPROC_BASE.format("      internal_ip_only = var.internal_only")),
            ("unresolved_server_defaults", '  region = "us-central1"'),
        ],
        'variable "internal_only" { type = bool }',
    )),
    "subnet-ipv4-access.tf": (SUBNET, ("privateIpv4GoogleAccess",), fixture(
        SUBNET,
        [
            ("disabled", SUBNET_IPV4 + "\n  private_ip_google_access = false # hit"),
            ("enabled", SUBNET_DUAL + "\n  private_ip_google_access = true"),
            ("computed", SUBNET_IPV4 + "\n  private_ip_google_access = var.private_access"),
            ("proxy", SUBNET_IPV4 + '\n  purpose = "REGIONAL_MANAGED_PROXY"\n  role = "ACTIVE"'),
            ("ipv6_only", SUBNET_BASE + '\n  stack_type = "IPV6_ONLY"\n  ipv6_access_type = "EXTERNAL"'),
        ],
        'variable "private_access" { type = bool }',
    )),
    "subnet-ipv6-access.tf": (SUBNET, ("privateIpv6GoogleAccess",), fixture(
        SUBNET,
        [
            ("disabled", SUBNET_DUAL + '\n  private_ipv6_google_access = "DISABLE_GOOGLE_ACCESS" # hit'),
            ("outbound", SUBNET_DUAL + '\n  private_ipv6_google_access = "ENABLE_OUTBOUND_VM_ACCESS_TO_GOOGLE"'),
            ("bidirectional", SUBNET_DUAL + '\n  private_ipv6_google_access = "ENABLE_BIDIRECTIONAL_ACCESS_TO_GOOGLE"'),
            ("ipv4_only", SUBNET_IPV4),
            ("computed", SUBNET_DUAL + '\n  private_ipv6_google_access = var.ipv6_access'),
        ],
        'variable "ipv6_access" { type = string }',
    )),
    "cloud-sql-ipv4.tf": (SQL, ("cloudSqlNoPublicIpv4",), fixture(
        SQL,
        [
            ("sqlserver_public", SQL_BASE.format("SQLSERVER_2022_STANDARD", "true # hit")),
            ("postgres_public", SQL_BASE.format("POSTGRES_16", "true # hit")),
            ("private", SQL_BASE.format("SQLSERVER_2022_STANDARD", "false")),
            ("computed", SQL_BASE.format("SQLSERVER_2022_STANDARD", "var.public_ipv4")),
        ],
        'variable "public_ipv4" { type = bool }',
    )),
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("upstream", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("detector_commit")
    args = parser.parse_args()
    shared = runpy.run_path(Path(__file__).with_name("replay-gke-operations-policy.py"))
    assert shared["PIN"] == PIN
    with tempfile.TemporaryDirectory(prefix="autoreview-gcp-service-configuration-") as directory:
        output = Path(directory)
        repo = output / "repo"
        repo.mkdir()
        shared["git"](repo, "init", "-q")
        base = shared["commit"](repo, "Empty base")
        fixtures, scopes, expected, controls = shared["write_fixtures"](repo, args.upstream, RAW, CONTROLS)
        cases = []
        for label, active, hits in shared["scoped_cases"](scopes, expected):
            case = shared["replay"](
                args.cli, repo, output, base, label, active,
                policy="gcpServiceConfiguration", rule=RULE,
            )
            assert case["exact_native_hits"] == hits, (case, hits)
            cases.append(case)
    with args.cli.open("rb") as executable:
        cli_sha256 = file_digest(executable, "sha256").hexdigest()
    print(json.dumps({
        "semgrep_pin": PIN,
        "detector_commit": args.detector_commit,
        "cli_sha256": cli_sha256,
        "native_rule_id": RULE,
        "pinned_fixtures": fixtures,
        "supplementary_controls": controls,
        "baseline_native_semantics": CURRENT_NATIVE,
        "fixture_semantics": FIXTURE_SEMANTICS,
        "provider_reference": PROVIDER,
        "dataproc_default_references": [DATAPROC_PROVIDER_SOURCE, DATAPROC_MANAGED_DEFAULTS],
        "legacy_notebook_reference": LEGACY_NOTEBOOK_RETIREMENT,
        "cases": cases,
    }, indent=2))


if __name__ == "__main__":
    main()
