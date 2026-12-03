"""Replay thirteen pinned GKE definitions and independent scoped configuration controls."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
RULE = "terraform-gcp-gke-operations-policy"
CLUSTER = "google_container_cluster"
POOL = "google_container_node_pool"
# Upstream resource markers and exact native finding positions serve different purposes.
RAW = (
    ("best-practice", "gcp-gke-nodepool-auto-repair-enabled", POOL, "nodeAutoRepair", (3,), (14,), (8,)),
    ("best-practice", "gcp-gke-nodepool-auto-upgrade-enabled", POOL, "nodeAutoUpgrade", (3,), (14,), (9,)),
    ("best-practice", "gcp-gke-use-cos-image", POOL, "cosNodes", (3,), (62,), (24,)),
    ("best-practice", "gcp-gke-has-labels", CLUSTER, "resourceLabels", (3, 13), (23,), (3, 19)),
    ("best-practice", "gcp-gke-nodepool-secure-boot-for-shielded-nodes", POOL, "secureBoot", (3, 28), (59,), (3, 46)),
    ("security", "gcp-gke-secure-boot-for-shielded-nodes", CLUSTER, "secureBoot", (3, 79), (159,), ()),
    ("security", "gcp-gke-cluster-logging", CLUSTER, "clusterLogging", (3,), (19,), (8,)),
    ("security", "gcp-gke-monitoring-enabled", CLUSTER, "clusterMonitoring", (3,), (10,), (6,)),
    ("best-practice", "gcp-gke-alias-ip-enabled", CLUSTER,
     "vpcNativeNetworking", (3,), (8,), ()),
    ("best-practice", "gcp-gke-binary-authorization", CLUSTER,
     "binaryAuthorization", (3, 80), (157,), (20, 80)),
    ("best-practice", "gcp-gke-metadata-server-enabled", CLUSTER,
     "metadataServer", (3,), (21, 45, 69), (3,)),
    ("best-practice", "gcp-gke-nodepool-metadata-server-enabled", POOL,
     "metadataServer", (3,), (27, 54), ()),
    ("security", "gcp-gke-kubernetes-rbac-google-groups", CLUSTER,
     "googleGroupsRbac", (3,), (21,), (3,)),
)
CONTROLS = {
    "current-pool-images.tf": (POOL, ("cosNodes",), '''resource "google_container_node_pool" "ubuntu" {
  name = "ubuntu-pool"
  cluster = "main"
  location = "us-central1"
  node_config {
    image_type = "UBUNTU_CONTAINERD" # hit
  }
}
resource "google_container_node_pool" "cos" {
  name = "cos-pool"
  cluster = "main"
  location = "us-central1"
  node_config {
    image_type = "COS_CONTAINERD"
  }
}
resource "google_container_node_pool" "inherited" {
  name = "inherited-pool"
  cluster = "main"
  location = "us-central1"
  node_config {
    machine_type = "e2-standard-4"
  }
}
'''),
    "managed-defaults.tf": (POOL, ("nodeAutoRepair", "nodeAutoUpgrade"), '''variable "auto_repair" { type = bool }
resource "google_container_node_pool" "defaults" {
  name = "default-pool"
  cluster = "main"
  location = "us-central1"
}
resource "google_container_node_pool" "partial" {
  name = "partial-pool"
  cluster = "main"
  location = "us-central1"
  management {
    auto_repair = var.auto_repair
  }
}
resource "google_container_node_pool" "dynamic" {
  name = "dynamic-pool"
  cluster = "main"
  location = "us-central1"
  dynamic "management" {
    for_each = var.auto_repair ? [true] : []
    content {
      auto_repair = management.value
    }
  }
}
'''),
    "configured-labels.tf": (CLUSTER, ("resourceLabels",), '''variable "cluster_labels" { type = map(string) }
resource "google_container_cluster" "missing" { # hit
  name = "missing"
  location = "us-central1"
  initial_node_count = 1
}
resource "google_container_cluster" "empty" {
  name = "empty"
  location = "us-central1"
  initial_node_count = 1
  resource_labels = {} # hit
}
resource "google_container_cluster" "declared" {
  name = "declared"
  location = "us-central1"
  initial_node_count = 1
  resource_labels = { owner = "platform" }
}
resource "google_container_cluster" "unknown" {
  name = "unknown"
  location = "us-central1"
  initial_node_count = 1
  resource_labels = var.cluster_labels
}
'''),
    "retained-shielded-default-pool.tf": (CLUSTER, ("secureBoot",), '''variable "remove_default" { type = bool }
resource "google_container_cluster" "missing" { # hit
  name = "missing"
  location = "us-central1"
  initial_node_count = 1
  enable_shielded_nodes = true
  remove_default_node_pool = false
  node_config {
    machine_type = "e2-standard-4"
  }
}
resource "google_container_cluster" "disabled" {
  name = "disabled"
  location = "us-central1"
  initial_node_count = 1
  enable_shielded_nodes = true
  remove_default_node_pool = false
  node_config {
    shielded_instance_config {
      enable_secure_boot = false # hit
    }
  }
}
resource "google_container_cluster" "enabled" {
  name = "enabled"
  location = "us-central1"
  initial_node_count = 1
  enable_shielded_nodes = true
  node_config {
    shielded_instance_config {
      enable_secure_boot = true
    }
  }
}
resource "google_container_cluster" "removed" {
  name = "removed"
  location = "us-central1"
  initial_node_count = 1
  remove_default_node_pool = true
  node_config {
    shielded_instance_config {
      enable_secure_boot = false
    }
  }
}
resource "google_container_cluster" "unresolved" {
  name = "unresolved"
  location = "us-central1"
  initial_node_count = 1
  remove_default_node_pool = var.remove_default
  node_config {
    shielded_instance_config {
      enable_secure_boot = false
    }
  }
}
resource "google_container_cluster" "managed" {
  name = "managed"
  location = "us-central1"
  enable_autopilot = true
}
'''),
    "component-logging.tf": (CLUSTER, ("clusterLogging",), '''variable "logging_components" { type = list(string) }
resource "google_container_cluster" "logs_off" {
  name = "logs-off"
  location = "us-central1"
  initial_node_count = 1
  logging_config {
    enable_components = [] # hit
  }
}
resource "google_container_cluster" "logs_on" {
  name = "logs-on"
  location = "us-central1"
  initial_node_count = 1
  logging_config {
    enable_components = ["SYSTEM_COMPONENTS", "WORKLOADS"]
  }
}
resource "google_container_cluster" "logs_dynamic" {
  name = "logs-dynamic"
  location = "us-central1"
  initial_node_count = 1
  logging_config {
    enable_components = var.logging_components
  }
}
resource "google_container_cluster" "competing" {
  name = "competing"
  location = "us-central1"
  initial_node_count = 1
  logging_service = "none"
  logging_config {
    enable_components = ["SYSTEM_COMPONENTS"]
  }
}
'''),
    "component-monitoring.tf.json": (CLUSTER, ("clusterMonitoring",), '''{
  "variable": {
    "monitoring_components": { "type": "list(string)" }
  },
  "resource": {
    "google_container_cluster": {
      "off": {
        "name": "metrics-off",
        "location": "us-central1",
        "initial_node_count": 1,
        "monitoring_config": [{ "enable_components": [] }]
      },
      "on": {
        "name": "metrics-on",
        "location": "us-central1",
        "initial_node_count": 1,
        "monitoring_config": [{ "enable_components": ["SYSTEM_COMPONENTS"] }]
      },
      "dynamic": {
        "name": "metrics-dynamic",
        "location": "us-central1",
        "initial_node_count": 1,
        "monitoring_config": [{ "enable_components": "${var.monitoring_components}" }]
      },
      "competing": {
        "name": "metrics-competing",
        "location": "us-central1",
        "initial_node_count": 1,
        "monitoring_service": "none",
        "monitoring_config": [{ "enable_components": ["SYSTEM_COMPONENTS"] }]
      }
    }
  }
}
'''),
    "networking.tf": (CLUSTER, ("vpcNativeNetworking",), '''variable "networking_mode" {
  type = string
}

resource "google_container_cluster" "routes" {
  name               = "routes"
  location           = "us-central1-a"
  initial_node_count = 1
  networking_mode    = "ROUTES" # hit
}

resource "google_container_cluster" "explicit_native" {
  name               = "explicit-native"
  location           = "us-central1-a"
  initial_node_count = 1
  networking_mode    = "VPC_NATIVE"
  ip_allocation_policy {}
}

resource "google_container_cluster" "provider_default" {
  name               = "provider-default"
  location           = "us-central1-a"
  initial_node_count = 1
}

resource "google_container_cluster" "computed" {
  name               = "computed"
  location           = "us-central1-a"
  initial_node_count = 1
  networking_mode    = var.networking_mode
}

resource "google_compute_network" "unrelated" {
  name                    = "unrelated"
  auto_create_subnetworks = false
}
'''),
    "binary-authorization.tf": (CLUSTER, ("binaryAuthorization",), '''variable "evaluation_mode" {
  type = string
}

resource "google_container_cluster" "declared_disabled" {
  name               = "declared-disabled"
  location           = "us-central1-a"
  initial_node_count = 1
  binary_authorization {
    evaluation_mode = "DISABLED" # hit
  }
}

resource "google_container_cluster" "declaration_absent" { # hit
  name               = "declaration-absent"
  location           = "us-central1-a"
  initial_node_count = 1
}

resource "google_container_cluster" "project_enforcement" {
  name               = "project-enforcement"
  location           = "us-central1-a"
  initial_node_count = 1
  binary_authorization {
    evaluation_mode = "PROJECT_SINGLETON_POLICY_ENFORCE"
  }
}

resource "google_container_cluster" "computed" {
  name               = "computed"
  location           = "us-central1-a"
  initial_node_count = 1
  binary_authorization {
    evaluation_mode = var.evaluation_mode
  }
}
'''),
    "cluster-metadata.tf": (CLUSTER, ("metadataServer",), '''variable "remove_default" {
  type = bool
}

resource "google_container_cluster" "unconfigured" { # hit
  name                     = "unconfigured"
  location                 = "us-central1-a"
  initial_node_count       = 1
  remove_default_node_pool = false
}

resource "google_container_cluster" "exposes_compute_metadata" {
  name               = "exposes-compute-metadata"
  location           = "us-central1-a"
  initial_node_count = 1
  workload_identity_config {
    workload_pool = "example-project.svc.id.goog"
  }
  node_config {
    workload_metadata_config {
      mode = "GCE_METADATA" # hit
    }
  }
}

resource "google_container_cluster" "metadata_server" {
  name               = "metadata-server"
  location           = "us-central1-a"
  initial_node_count = 1
  workload_identity_config {
    workload_pool = "example-project.svc.id.goog"
  }
  node_config {
    workload_metadata_config {
      mode = "GKE_METADATA"
    }
  }
}

resource "google_container_cluster" "inherited" {
  name               = "inherited"
  location           = "us-central1-a"
  initial_node_count = 1
  workload_identity_config {
    workload_pool = "example-project.svc.id.goog"
  }
}

resource "google_container_cluster" "removed" {
  name                     = "removed"
  location                 = "us-central1-a"
  initial_node_count       = 1
  remove_default_node_pool = true
}

resource "google_container_cluster" "autopilot" {
  name             = "autopilot"
  location         = "us-central1"
  enable_autopilot = true
}

resource "google_container_cluster" "computed" {
  name                     = "computed"
  location                 = "us-central1-a"
  initial_node_count       = 1
  remove_default_node_pool = var.remove_default
}
'''),
    "pool-metadata.tf": (POOL, ("metadataServer",), '''variable "pool_mode" {
  type = string
}

resource "google_container_cluster" "identity" {
  name               = "identity"
  location           = "us-central1-a"
  initial_node_count = 1
  workload_identity_config {
    workload_pool = "example-project.svc.id.goog"
  }
}

resource "google_container_node_pool" "exposes_compute_metadata" {
  name       = "exposes-compute-metadata"
  location   = "us-central1-a"
  cluster    = google_container_cluster.identity.name
  node_count = 1
  node_config {
    workload_metadata_config {
      mode = "GCE_METADATA" # hit
    }
  }
}

resource "google_container_node_pool" "metadata_server" {
  name       = "metadata-server"
  location   = "us-central1-a"
  cluster    = google_container_cluster.identity.name
  node_count = 1
  node_config {
    workload_metadata_config {
      mode = "GKE_METADATA"
    }
  }
}

resource "google_container_node_pool" "inherited" {
  name       = "inherited"
  location   = "us-central1-a"
  cluster    = google_container_cluster.identity.name
  node_count = 1
}

resource "google_container_node_pool" "computed" {
  name       = "computed"
  location   = "us-central1-a"
  cluster    = google_container_cluster.identity.name
  node_count = 1
  node_config {
    workload_metadata_config {
      mode = var.pool_mode
    }
  }
}

resource "google_container_node_pool" "external_cluster" {
  name       = "external-cluster"
  location   = "us-central1-a"
  cluster    = "externally-managed-cluster"
  node_count = 1
}
'''),
    "google-groups-rbac.tf": (CLUSTER, ("googleGroupsRbac",), '''variable "security_group" {
  type = string
}

resource "google_container_cluster" "unconfigured" { # hit
  name               = "unconfigured"
  location           = "us-central1-a"
  initial_node_count = 1
}

resource "google_container_cluster" "workspace_groups" {
  name               = "workspace-groups"
  location           = "us-central1-a"
  initial_node_count = 1
  authenticator_groups_config {
    security_group = "gke-security-groups@example.com"
  }
}

resource "google_container_cluster" "computed_group" {
  name               = "computed-group"
  location           = "us-central1-a"
  initial_node_count = 1
  authenticator_groups_config {
    security_group = var.security_group
  }
}
'''),
}


def git(repo, *args):
    return subprocess.check_output(
        ["git", "-C", repo, "-c", "user.name=Fixture replay", "-c",
         "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
        stderr=subprocess.PIPE,
    )


def write(repo, relative, payload):
    target = repo / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(payload)


def commit(repo, message):
    git(repo, "add", "--all")
    git(repo, "commit", "--allow-empty", "-qm", message)
    return git(repo, "rev-parse", "HEAD").decode().strip()


def write_fixtures(repo, upstream, raw=RAW, controls=CONTROLS):
    fixtures, scopes, expected = [], [], {}
    for category, upstream_id, resource, check, positive, clean, hits in raw:
        basename = f"{upstream_id}.tf"
        upstream_path = f"terraform/gcp/{category}/{basename}"
        source = git(upstream, "show", f"{PIN}:{upstream_path}")
        upstream_definition = upstream_path.removesuffix(".tf") + ".yaml"
        definition = git(upstream, "show", f"{PIN}:{upstream_definition}")
        assert f"id: {upstream_id}".encode() in definition, upstream_definition
        for marker, lines in (("ruleid", positive), ("ok", clean)):
            observed = tuple(
                line + 1 for line, text in enumerate(source.decode().splitlines(), 1)
                if f"{marker}: {upstream_id}" in text
            )
            assert observed == lines, (upstream_path, marker, observed, lines)
        path = f"prod/{basename}"
        write(repo, path, source)
        write(repo, f"dev/{basename}", source)
        fixtures.append({
            "upstream_id": upstream_id,
            "upstream_path": upstream_path,
            "upstream_definition": upstream_definition,
            "definition_sha256": hashlib.sha256(definition).hexdigest(),
            "fixture_sha256": hashlib.sha256(source).hexdigest(),
            "pinned_positive_resources": positive,
            "pinned_clean_resources": clean,
            "snapshot_path": path,
        })
        scopes.append({"paths": [path], "resourceTypes": [resource], "checks": [check]})
        if hits:
            expected[path] = list(hits)
    control_locations = {}
    for name, (resource, checks, source) in controls.items():
        path = f"prod/controls/{name}"
        write(repo, path, source.encode())
        scopes.append({"paths": [path], "resourceTypes": [resource], "checks": list(checks)})
        if name.endswith(".json"):
            hits = [line for line, value in enumerate(source.splitlines(), 1)
                    if '"enable_components": []' in value]
        else:
            hits = [line for line, value in enumerate(source.splitlines(), 1)
                    if value.endswith("# hit")]
        if hits:
            expected[path] = hits
        control_locations[path] = hits
    return fixtures, scopes, expected, control_locations


def replay(cli, repo, output, base, label, scopes, *, policy="gcpGkeOperations", rule=RULE):
    config = {"artifactChecks": {"terraformPolicies": {policy: scopes}}}
    write(repo, ".autoreview/config.yaml", json.dumps(config).encode())
    head = commit(repo, label)
    report_path = output / "report.json"
    report_path.unlink(missing_ok=True)
    run = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--static-only", "--report-json", report_path],
        cwd=repo,
        env=dict(os.environ, AUTOREVIEW_FIXTURE_RULE_IDS=rule,
                 XDG_CACHE_HOME=str(output / "cache")),
        capture_output=True,
    )
    assert report_path.is_file(), run.stderr.decode()
    report = json.loads(report_path.read_bytes())
    assert report["target"]["commits"]["head"] == head
    assert run.returncode == 0 and not report.get("analysisCoverage"), (
        run.returncode, report.get("analysisCoverage"), run.stderr.decode(),
    )
    hits = {}
    for finding in report["findings"]:
        if finding["source"].get("ruleId") != rule:
            continue
        location = finding["location"]
        hits.setdefault(location["path"], []).append(location["range"]["startLine"])
    return {"case": label, "fixture_commit": head,
            "exact_native_hits": {path: sorted(lines) for path, lines in hits.items()}}


def scoped_cases(scopes, expected):
    yield "policy off", [], {}
    yield "matching path and resource", scopes, expected
    yield "nonmatching paths", [{**scope, "paths": ["staging/**"]} for scope in scopes], {}
    yield "nonmatching resource", [
        {**scope, "resourceTypes": ["google_project"]} for scope in scopes
    ], {}
    yield "inferred resource type", [
        {"paths": scope["paths"], "checks": scope["checks"]} for scope in scopes
    ], expected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda arg: Path(arg).resolve(strict=True))
    parser.add_argument("upstream", type=lambda arg: Path(arg).resolve(strict=True))
    parser.add_argument("detector_commit")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="autoreview-gke-operations-") as directory:
        output = Path(directory)
        repo = output / "repo"
        repo.mkdir()
        git(repo, "init", "-q")
        base = commit(repo, "Empty base")
        fixtures, scopes, expected, controls = write_fixtures(repo, args.upstream)
        cases = []
        for label, active, hits in scoped_cases(scopes, expected):
            case = replay(args.cli, repo, output, base, label, active)
            assert case["exact_native_hits"] == hits, (case, hits)
            cases.append(case)
    print(json.dumps({
        "semgrep_pin": PIN,
        "detector_commit": args.detector_commit,
        "cli_sha256": hashlib.sha256(args.cli.read_bytes()).hexdigest(),
        "native_rule_id": RULE,
        "pinned_fixtures": fixtures,
        "supplementary_controls": controls,
        "fixture_semantics": [
            ("VPC-native networking is the current default for new clusters. The pinned "
             "positive omits all configuration and its clean block uses obsolete "
             "use_ip_aliases=false. An explicit supported ROUTES cluster supplies the "
             "positive that isolates the policy."),
            ("The binary authorization pins use the legacy top-level boolean or omit "
             "configuration. Modern controls distinguish DISABLED from "
             "PROJECT_SINGLETON_POLICY_ENFORCE. Validate legacy flag handling separately "
             "from the current provider schema."),
            ("The retained Standard cluster default pool inherits GKE metadata if "
             "Workload Identity Federation is enabled at the cluster. Missing both the "
             "cluster Workload Identity configuration and node metadata declaration in "
             "the pinned positive supplies evidence of a missing requirement. The pinned "
             "clean resources cover legacy GKE_METADATA_SERVER, current GKE_METADATA, "
             "and the old empty-list block representation. Their declarations alone "
             "do not establish that Workload Identity prerequisite configuration works."),
            ("The unbound standalone pool pin omits metadata mode. Its referenced cluster "
             "is outside the fixture, so the effective default stays unresolved. "
             "Provider-shaped positives and controls explicitly select non-GKE and GKE "
             "metadata, and a bound enabled cluster exercises inherited configuration."),
            ("The RBAC policy checks the cluster authenticator group's configuring "
             "declaration. Workspace membership, DNS ownership, and effective RBAC "
             "bindings remain external."),
            ("The two raw cluster Secure Boot positives use an unresolved default pool "
             "removal setting. They stay quiet. Legal Standard clusters isolate missing "
             "and disabled Secure Boot with a retained default pool."),
            ("The raw COS positive uses an invented image type and its clean example "
             "uses legacy COS. The supplemental fixture verifies UBUNTU_CONTAINERD "
             "against current COS_CONTAINERD and leaves an inherited image unresolved."),
            ("Resource label policy concerns direct declarations and does not infer the "
             "effective labels added by providers or other systems."),
            ("The typed configuration controls distinguish an explicitly empty component "
             "list from inherited defaults, unresolved values, and competing settings."),
        ],
        "cases": cases,
    }, indent=2))


if __name__ == "__main__":
    main()
