"""Replay the existing GKE IP endpoint detector on pinned and current Terraform shapes."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
RULE = "terraform-gcp-gke-unrestricted-ip-control-plane"
PROVIDER = (
    "https://registry.terraform.io/providers/hashicorp/google/7.24.0/docs/resources/container_cluster"
)
PINNED_CASES = {
    "gcp-gke-master-authz-networks-enabled": ([], "Upstream matches a missing authorized-networks block even if IP endpoint behavior is unspecified."),
    "gcp-gke-public-control-plane": ([16], "The upstream clean resource has a 0.0.0.0/0 entry. The native detector reports it and leaves the resource with unspecified endpoint behavior quiet."),
    "gcp-gke-private-cluster-config": ([15], "The upstream clean resource explicitly disables private-only access. The native detector reports that setting with no allowlist, and does not infer endpoint exposure solely from missing private-cluster settings."),
}
CONTROL_HCL = '''variable "ip_enabled" {
  type = bool
}

resource "google_container_cluster" "ip_without_allowlist" {
  name               = "ip-without-allowlist"
  location           = "us-central1-a"
  initial_node_count = 1

  control_plane_endpoints_config {
    ip_endpoints_config {
      enabled = true # hit
    }
  }
}

resource "google_container_cluster" "legacy_public" {
  name               = "legacy-public"
  location           = "us-central1-a"
  initial_node_count = 1
  networking_mode    = "VPC_NATIVE"

  ip_allocation_policy {}
  private_cluster_config {
    enable_private_nodes    = true
    enable_private_endpoint = false # hit
    master_ipv4_cidr_block  = "172.16.0.0/28"
  }
}

resource "google_container_cluster" "narrow_allowlist" {
  name               = "narrow-allowlist"
  location           = "us-central1-a"
  initial_node_count = 1

  control_plane_endpoints_config {
    ip_endpoints_config {
      enabled = true
    }
  }
  master_authorized_networks_config {
    cidr_blocks {
      cidr_block   = "198.51.100.20/32"
      display_name = "admin-gateway"
    }
  }
}

resource "google_container_cluster" "node_access_only" {
  name               = "node-access-only"
  location           = "us-central1-a"
  initial_node_count = 1

  control_plane_endpoints_config {
    ip_endpoints_config {
      enabled = true
    }
  }
  master_authorized_networks_config {}
}

resource "google_container_cluster" "private_only" {
  name               = "private-only"
  location           = "us-central1-a"
  initial_node_count = 1
  networking_mode    = "VPC_NATIVE"

  ip_allocation_policy {}
  private_cluster_config {
    enable_private_nodes    = true
    enable_private_endpoint = true
    master_ipv4_cidr_block  = "172.16.0.16/28"
  }
}

resource "google_container_cluster" "dns_only" {
  name               = "dns-only"
  location           = "us-central1-a"
  initial_node_count = 1

  control_plane_endpoints_config {
    dns_endpoint_config {
      allow_external_traffic = true
    }
    ip_endpoints_config {
      enabled = false
    }
  }
}

resource "google_container_cluster" "unresolved_ip_endpoint" {
  name               = "unresolved-ip-endpoint"
  location           = "us-central1-a"
  initial_node_count = 1

  control_plane_endpoints_config {
    ip_endpoints_config {
      enabled = var.ip_enabled
    }
  }
}

resource "google_compute_network" "unrelated" {
  name                    = "unrelated"
  auto_create_subnetworks = false
}
'''


def git(repo, *args):
    return subprocess.check_output(
        ["git", "-C", repo, "-c", "user.name=Fixture replay", "-c",
         "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
        stderr=subprocess.PIPE,
    )


def commit(repo, message):
    git(repo, "add", "--all")
    git(repo, "commit", "--allow-empty", "-qm", message)
    return git(repo, "rev-parse", "HEAD").decode().strip()


def write_fixtures(repo, upstream):
    fixtures = []
    expected = {}
    for rule, (hits, difference) in PINNED_CASES.items():
        definition = f"terraform/gcp/security/{rule}.yaml"
        path = definition.removesuffix(".yaml") + ".tf"
        payload = git(upstream, "show", f"{PIN}:{path}")
        target = repo / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(payload)
        fixtures.append({
            "upstream_id": rule,
            "upstream_definition": definition,
            "upstream_fixture": path,
            "fixture_sha256": hashlib.sha256(payload).hexdigest(),
            "pinned_positive_resources": [3],
            "pinned_clean_resources": [10],
            "semantic_difference": difference,
        })
        if hits:
            expected[path] = hits
    path = "controls/gke-ip-endpoints.tf"
    target = repo / path
    target.parent.mkdir()
    target.write_text(CONTROL_HCL)
    expected[path] = [
        line for line, text in enumerate(CONTROL_HCL.splitlines(), 1)
        if text.endswith("# hit")
    ]
    return fixtures, expected


def replay(cli, repo, base, head, output):
    report_path = output / "report.json"
    run = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--static-only", "--report-json", report_path],
        cwd=repo,
        env=dict(os.environ, AUTOREVIEW_FIXTURE_RULE_IDS=RULE,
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
        if finding["source"].get("ruleId") != RULE:
            continue
        location = finding["location"]
        hits.setdefault(location["path"], []).append(location["range"]["startLine"])
    return {path: sorted(lines) for path, lines in hits.items()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda arg: Path(arg).resolve(strict=True))
    parser.add_argument("upstream", type=lambda arg: Path(arg).resolve(strict=True))
    parser.add_argument("detector_commit")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="autoreview-gke-control-plane-") as directory:
        output = Path(directory)
        repo = output / "repo"
        repo.mkdir()
        git(repo, "init", "-q")
        base = commit(repo, "Empty base")
        fixtures, expected = write_fixtures(repo, args.upstream)
        head = commit(repo, "Pinned GKE definitions and provider-shaped controls")
        hits = replay(args.cli, repo, base, head, output)
        assert hits == expected, (hits, expected)
    print(json.dumps({
        "semgrep_pin": PIN,
        "detector_commit": args.detector_commit,
        "cli_sha256": hashlib.sha256(args.cli.read_bytes()).hexdigest(),
        "fixture_commit": head,
        "native_rule_id": RULE,
        "pinned_fixtures": fixtures,
        "control_fixture_sha256": hashlib.sha256(CONTROL_HCL.encode()).hexdigest(),
        "provider_reference": PROVIDER,
        "exact_native_hits": hits,
    }, indent=2))


if __name__ == "__main__":
    main()
