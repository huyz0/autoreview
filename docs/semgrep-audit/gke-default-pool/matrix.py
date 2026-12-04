"""GKE provider-shaped declaration controls. These fixtures are only replayed statically."""

CLUSTER = "google_container_cluster"
POOL = "google_container_node_pool"
METADATA = "terraform-gcp-gke-exposes-compute-metadata-to-pods"
OPERATIONS = "terraform-gcp-gke-operations-policy"
ABAC = "terraform-gcp-gke-legacy-abac-enabled"
IDENTITY_IDS = (METADATA, OPERATIONS, ABAC)
PROJECT = "audit-gke-workloads"
LOCATION = "us-central1-a"
NO_DEFAULT_VERSION = "1.36.4-gke.1469000"

RAW = (
    ("security/gcp-gke-legacy-instance-metadata-disabled", (3, 22), (47, 72), {}, {OPERATIONS: [3]}),
    ("best-practice/gcp-gke-metadata-server-enabled", (3,), (21, 45, 69), {}, {OPERATIONS: [3]}),
    ("best-practice/gcp-gke-nodepool-metadata-server-enabled", (3,), (27, 54), {}, {}),
    ("security/gcp-gke-legacy-auth-enabled", (3,), (11,), {ABAC: [7]}, {}),
)

INPUTS = '''variable "mode" { type = string }
variable "node_account" { type = string }
variable "initial_node_count" { type = number }
variable "workload_pool" { type = string }
'''

NODE_ACCOUNT = f'''resource "google_service_account" "nodes" {{
  project    = "{PROJECT}"
  account_id = "dedicated-gke-nodes"
}}
resource "google_project_iam_member" "node_runtime" {{
  project = "{PROJECT}"
  role    = "roles/container.defaultNodeServiceAccount"
  member  = "serviceAccount:${{google_service_account.nodes.email}}"
}}
'''

CUSTOM_EMAIL = "google_service_account.nodes.email"


def node(*, mode=None, legacy=None, account=None, metadata=None, scope=False):
    result = ['  node_config {', '    machine_type = "e2-standard-4"']
    if account is not None:
        result.append(f"    service_account = {account}")
    if scope:
        result.append('    oauth_scopes = ["https://www.googleapis.com/auth/cloud-platform"]')
    if metadata is not None:
        result.extend(['    metadata = {', f'      disable-legacy-endpoints = "{metadata}"', '    }'])
    if mode is not None or legacy is not None:
        result.append('    workload_metadata_config {')
        result.append(f"      mode = {mode}" if mode is not None else f"      node_metadata = {legacy}")
        result.append('    }')
    result.append('  }')
    return result


def cluster(label, *, count="1", version=None, channel=None, wif=None, autopilot=False,
            remove=False, config=None, marker="", project=PROJECT, dedicated=False):
    result = [f'resource "{CLUSTER}" "primary" {{{marker}',
              f'  name     = "{label}"', f'  project  = "{project}"', f'  location = "{LOCATION}"']
    if count is not None:
        result.append(f"  initial_node_count = {count}")
    if version is not None:
        result.append(f'  min_master_version = "{version}"')
    if channel is not None:
        result.extend(['  release_channel {', f'    channel = "{channel}"', '  }'])
    if remove:
        result.append('  remove_default_node_pool = true')
    if autopilot:
        result.append('  enable_autopilot = true')
    if wif is not None:
        result.extend(['  workload_identity_config {', f'    workload_pool = {wif}', '  }'])
    result.append('  ip_allocation_policy {}')
    if config is not None:
        result.extend(config)
    if dedicated:
        result.append('  depends_on = [google_project_iam_member.node_runtime]')
    return "\n".join([*result, '}', ''])


def pool(label, *, config, project=PROJECT, owner="google_container_cluster.primary.id", dedicated=False):
    result = [f'resource "{POOL}" "workers" {{', f'  name       = "{label}"',
              f'  project    = "{project}"', f'  location   = "{LOCATION}"',
              f"  cluster    = {owner}", "  node_count = 1", *config]
    if dedicated:
        result.append('  depends_on = [google_project_iam_member.node_runtime]')
    return "\n".join([*result, '}', ''])


WIF = f'"{PROJECT}.svc.id.goog"'
GKE = '"GKE_METADATA"'
GCE = '"GCE_METADATA" # both'


def separate(label, *, wif=None, config=None, dedicated=False, **pool_fields):
    module = {
        "cluster.tf": cluster(label, wif=wif, remove=True),
        "pool.tf": pool(label, config=config if config is not None else node(),
                        dedicated=dedicated, **pool_fields),
    }
    if dedicated:
        module["account.tf"] = NODE_ACCOUNT
    return module


MODERN = {
    "retained-standard-no-wif": {
        "cluster.tf": cluster("retained-no-wif", marker=" # scoped"),
    },
    "retained-standard-wif-inherited": {
        "cluster.tf": cluster("retained-wif", wif=WIF, channel="REGULAR"),
    },
    "retained-standard-explicit-gce": {
        "cluster.tf": cluster("retained-gce", wif=WIF, config=node(mode=GCE)),
    },
    "retained-standard-explicit-gke": {
        "cluster.tf": cluster("retained-gke", wif=WIF, config=node(mode=GKE)),
    },
    "retained-standard-computed-mode": {
        "cluster.tf": cluster("retained-computed", wif=WIF, config=node(mode="var.mode")),
    },
    "retained-standard-computed-workload-pool": {
        "cluster.tf": cluster("retained-computed-wif", wif="var.workload_pool"),
    },
    "retained-standard-computed-pool": {
        "cluster.tf": cluster("retained-computed-identity", wif="var.workload_pool"),
    },
    "autopilot-always-wif": {
        "cluster.tf": cluster("autopilot", count=None, autopilot=True, channel="REGULAR"),
    },
    "modern-standard-zero-default-count": {
        "cluster.tf": cluster("zero-default", count="0", version=NO_DEFAULT_VERSION,
                              channel="RAPID", marker=" # no-default-current"),
    },
    "modern-standard-omitted-default-count": {
        "cluster.tf": cluster("omitted-default", count=None, version=NO_DEFAULT_VERSION,
                              channel="RAPID", marker=" # no-default-current"),
    },
    "retained-standard-computed-initial-count": {
        "cluster.tf": cluster("computed-default-count", count="var.initial_node_count",
                              version=NO_DEFAULT_VERSION, channel="RAPID", marker=" # no-default-current"),
    },
    "modern-standard-positive-default-count": {
        "cluster.tf": cluster("retained-default", count="1", version=NO_DEFAULT_VERSION,
                              channel="RAPID", marker=" # scoped"),
    },
    "modern-standard-later-release": {
        "cluster.tf": cluster("later-release-no-default", count=None,
                              version="1.37.1-gke.100", channel="RAPID", marker=" # no-default-current"),
    },
    "modern-standard-without-default-wif": {
        "cluster.tf": cluster("zero-default-wif", count="0", version=NO_DEFAULT_VERSION,
                              channel="RAPID", wif=WIF),
        "pool.tf": pool("zero-default-wif-workers", config=node(mode=GKE)),
    },
    "removed-default-control": {
        "cluster.tf": cluster("transient-default", remove=True),
    },
    "pool-omission-bound-no-wif": separate("omission-no-wif"),
    "pool-omission-bound-inherits-wif": separate("omission-inherits-wif", wif=WIF),
    "pool-explicit-gce": separate("explicit-gce", wif=WIF, config=node(mode=GCE)),
    "pool-explicit-gke": separate("explicit-gke", wif=WIF, config=node(mode=GKE)),
    "pool-computed-mode": separate("computed-mode", wif=WIF, config=node(mode="var.mode")),
    "pool-provider-unspecified-mode": separate("unspecified-mode", wif=WIF,
                                                config=node(mode='"MODE_UNSPECIFIED"')),
    "pool-dedicated-account-cloud-scope": separate("dedicated-account", wif=WIF,
        config=node(mode=GKE, account=CUSTOM_EMAIL, scope=True), dedicated=True),
    "pool-default-account-omitted": separate("default-account", wif=WIF,
                                               config=node(mode=GKE, scope=True)),
    "pool-explicit-default-account": separate("explicit-default-account", wif=WIF,
        config=node(mode=GKE, account='"123456789012-compute@developer.gserviceaccount.com"', scope=True)),
    "pool-external-account": separate("external-account", wif=WIF,
                                       config=node(mode=GKE, account="var.node_account", scope=True)),
    "pool-unresolved-cluster-identity": {"pool.tf": pool("external-owner", config=node(),
        owner='"projects/other-audit-project/locations/us-central1-a/clusters/data-plane"')},
}

HISTORICAL = {
    "vm-legacy-endpoint-opt-in-debris": {"cluster.tf": cluster("historical-key", wif=WIF,
        config=node(mode=GKE, metadata="false"))},
    "removed-node-metadata-expose": separate("old-node-metadata", wif=WIF,
                                               config=node(legacy='"EXPOSE" # both')),
    "removed-node-metadata-server": separate("old-gke-metadata", wif=WIF,
                                               config=node(legacy='"GKE_METADATA_SERVER"')),
}
