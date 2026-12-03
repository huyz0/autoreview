"""Replay scoped GCP Compute requirements against pinned and independent Terraform fixtures."""

import argparse
import hashlib
import json
from pathlib import Path
import runpy
import tempfile


COMMON = runpy.run_path(str(Path(__file__).with_name("replay-cloud-policy-parity.py")))
PIN = COMMON["PIN"]
git = COMMON["git"]
replay = COMMON["replay"]
RULE = "terraform-gcp-compute-requirements"
SETTING = "gcpComputeRequirements"

INSTANCE = "google_compute_instance"
GLOBAL = "google_compute_instance_template"
REGIONAL = "google_compute_region_instance_template"
FROM_TEMPLATE = "google_compute_instance_from_template"
PROJECT_METADATA = "google_compute_project_metadata"
METADATA_ITEM = "google_compute_project_metadata_item"
CHECKS = ["disableIpForwarding", "noExternalIp", "projectOsLogin"]
KINDS = [INSTANCE, GLOBAL, REGIONAL, FROM_TEMPLATE, PROJECT_METADATA, METADATA_ITEM]
FIXTURES = {
    "gcp-compute-ip-forward": (INSTANCE, "disableIpForwarding", [7]),
    "gcp-compute-template-ip-forward": (GLOBAL, "disableIpForwarding", [6]),
    "gcp-compute-public-ip": (INSTANCE, "noExternalIp", [13]),
    "gcp-compute-template-public-ip": (GLOBAL, "noExternalIp", [10]),
    "gcp-compute-project-os-login": (PROJECT_METADATA, "projectOsLogin", [4]),
}

NETWORK = """resource "google_compute_network" "workload" {
  name                    = "example-compute"
  auto_create_subnetworks = false
  enable_ula_internal_ipv6 = true
}

resource "google_compute_subnetwork" "dual_stack" {
  name             = "example-dual-stack"
  region           = "us-central1"
  network          = google_compute_network.workload.id
  ip_cidr_range    = "10.42.0.0/24"
  stack_type       = "IPV4_IPV6"
  ipv6_access_type = "EXTERNAL"
}

resource "google_compute_subnetwork" "internal_dual_stack" {
  name             = "example-internal-dual-stack"
  region           = "us-central1"
  network          = google_compute_network.workload.id
  ip_cidr_range    = "10.42.1.0/24"
  stack_type       = "IPV4_IPV6"
  ipv6_access_type = "INTERNAL"
}
"""

CLEAN = """variable "metadata" { type = map(string) }
variable "inherited_template" { type = string }
variable "request_external_ipv4" { type = bool }
variable "forwarding" { type = bool }

resource "google_compute_instance" "private_default_network" {
  name           = "example-private-default"
  machine_type   = "e2-medium"
  zone           = "us-central1-a"
  can_ip_forward = false

  boot_disk {
    initialize_params { image = "debian-cloud/debian-12" }
  }

  network_interface { network = "default" }
}

resource "google_compute_instance" "unknown_plan_values" {
  name           = "example-computed"
  machine_type   = "e2-medium"
  zone           = "us-central1-a"
  can_ip_forward = var.forwarding

  boot_disk {
    initialize_params { image = "debian-cloud/debian-12" }
  }

  network_interface {
    subnetwork = google_compute_subnetwork.dual_stack.id

    dynamic "access_config" {
      for_each = var.request_external_ipv4 ? [1] : []
      content {}
    }
  }
}

resource "google_compute_region_instance_template" "internal_ipv6" {
  name         = "example-internal-ipv6"
  region       = "us-central1"
  machine_type = "e2-medium"

  disk {
    boot         = true
    source_image = "debian-cloud/debian-12"
  }

  network_interface {
    subnetwork = google_compute_subnetwork.internal_dual_stack.id
    stack_type = "IPV4_IPV6"
  }
}

resource "google_compute_instance_from_template" "inherits" {
  name                     = "example-inherited"
  zone                     = "us-central1-a"
  source_instance_template = var.inherited_template
}

resource "google_compute_project_metadata" "os_login" {
  project = "example-managed-project"
  metadata = {
    enable-oslogin = "TRUE"
  }
}

resource "google_compute_project_metadata" "computed" {
  project  = "example-computed-project"
  metadata = merge({ description = "example" }, var.metadata)
}

resource "google_compute_project_metadata_item" "os_login" {
  project = "example-single-setting-project"
  key     = "enable-oslogin"
  value   = "TRUE"
}

resource "google_compute_project_metadata_item" "unrelated" {
  project = "example-unmanaged-project"
  key     = "other-setting"
  value   = "FALSE"
}
"""

DECLARED_VIOLATIONS = """resource "google_compute_instance" "custom_vpc" {
  name         = "example-external-ipv4"
  machine_type = "e2-medium"
  zone         = "us-central1-a"

  boot_disk {
    initialize_params { image = "debian-cloud/debian-12" }
  }

  network_interface {
    subnetwork = google_compute_subnetwork.dual_stack.id
    access_config {}
  }
}

resource "google_compute_region_instance_template" "external_ipv6" {
  name           = "example-external-ipv6"
  region         = "us-central1"
  machine_type   = "e2-medium"
  can_ip_forward = true

  disk {
    boot         = true
    source_image = "debian-cloud/debian-12"
  }

  network_interface {
    subnetwork = google_compute_subnetwork.dual_stack.id
    stack_type = "IPV4_IPV6"

    ipv6_access_config {
      network_tier = "PREMIUM"
    }
  }
}

resource "google_compute_instance_from_template" "explicit_override" {
  name                     = "example-explicit-forwarding"
  zone                     = "us-central1-a"
  source_instance_template = google_compute_region_instance_template.external_ipv6.self_link
  can_ip_forward           = true
}

resource "google_compute_project_metadata" "os_login_disabled" {
  project = "example-disabled-project"
  metadata = {
    enable-oslogin = "FALSE"
  }
}

resource "google_compute_project_metadata_item" "os_login_disabled" {
  project = "example-disabled-single-setting"
  key     = "enable-oslogin"
  value   = "FALSE"
}
"""

JSON_CONTROL = """{
  "resource": {
    "google_compute_instance": {
      "external_ipv4": {
        "name": "example-json-vm",
        "machine_type": "e2-medium",
        "zone": "us-central1-a",
        "boot_disk": {
          "initialize_params": {"image": "debian-cloud/debian-12"}
        },
        "network_interface": [{
          "subnetwork": "${google_compute_subnetwork.dual_stack.id}",
          "access_config": [{}]
        }]
      }
    }
  }
}
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda arg: Path(arg).resolve(strict=True))
    parser.add_argument("upstream", type=lambda arg: Path(arg).resolve(strict=True))
    parser.add_argument("detector")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="autoreview-gcp-compute-") as directory:
        output = Path(directory)
        repo = output / "repo"
        for folder in (".autoreview", "prod", "dev"):
            (repo / folder).mkdir(parents=True)
        git(repo, "init", "-q")
        git(repo, "commit", "--allow-empty", "-qm", "Empty fixture base")
        base = git(repo, "rev-parse", "HEAD").decode().strip()
        scopes, upstream_paths, expected = [], {}, {}
        for name, (kind, check, lines) in FIXTURES.items():
            upstream_path = f"terraform/gcp/security/{name}.tf"
            content = git(args.upstream, "show", f"{PIN}:{upstream_path}")
            selected = f"prod/{name}.tf"
            (repo / selected).write_bytes(content)
            (repo / "dev" / f"{name}.tf").write_bytes(content)
            scopes.append({"paths": [selected], "resourceTypes": [kind], "checks": [check]})
            upstream_paths[selected] = upstream_path
            expected[selected] = lines

        shared = "prod/gcp-network.tf"
        clean = "prod/compute-clean.tf"
        bad = "prod/compute-explicit.tf"
        json_control = "prod/compute-external.tf.json"
        (repo / shared).write_text(NETWORK)
        (repo / clean).write_text(CLEAN)
        (repo / bad).write_text(DECLARED_VIOLATIONS)
        (repo / json_control).write_text(JSON_CONTROL)
        scopes.append({"paths": [clean, bad, json_control], "resourceTypes": KINDS, "checks": CHECKS})
        expected[bad] = [12, 20, 31, 41, 47, 54]
        expected[json_control] = [13]
        cases = [
            ("policy off", [], {}),
            ("matching compute policy", scopes, expected),
            ("nonmatching path", [{**scope, "paths": ["vendor/**/*"]} for scope in scopes], {}),
            ("nonmatching resource", [{**scope, "resourceTypes": ["google_compute_network"]} for scope in scopes], {}),
            ("resource type omitted", [{key: scope[key] for key in ("paths", "checks")} for scope in scopes], expected),
        ]
        receipts = []
        for label, entries, expected_hits in cases:
            receipt = replay(args, repo, output / "cache", base, label, SETTING, RULE, entries)
            assert receipt["exact_native_hits"] == expected_hits, (receipt, expected_hits)
            receipts.append(receipt)
        print(json.dumps({
            "semgrep_pin": PIN,
            "detector_commit": args.detector,
            "cli_sha256": hashlib.file_digest(args.cli.open("rb"), "sha256").hexdigest(),
            "rule_id": RULE,
            "upstream_paths": upstream_paths,
            "cases": receipts,
        }, indent=2))


if __name__ == "__main__":
    main()
