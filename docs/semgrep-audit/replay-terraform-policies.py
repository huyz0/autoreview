"""Run pinned Terraform policy cases through the static AutoReview CLI."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
POLICIES = {
    "awsRdsMultiAz": "terraform-aws-rds-multi-az-required",
    "awsLoadBalancerDeletionProtection": "terraform-aws-load-balancer-deletion-protection-required",
    "gcpStorageVersioning": "terraform-gcp-storage-bucket-versioning-required",
}
RDS, LOAD_BALANCER, GCS = POLICIES.values()

cli, upstream = (Path(arg).resolve(strict=True) for arg in sys.argv[1:3])
detector = sys.argv[3]


def git(root, *args):
    return subprocess.check_output(
        ["git", "-C", root, "-c", "user.name=Fixture replay",
         "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
        stderr=subprocess.PIPE,
    )


upstream_paths = {
    "rds.tf": "terraform/aws/best-practice/aws-rds-multiaz-not-enabled.tf",
    "load-balancer.tf": "terraform/aws/best-practice/missing-aws-lb-deletion-protection.tf",
    "gcs.tf": "terraform/gcp/best-practice/gcp-storage-versioning-enabled.tf",
}
pinned = {
    local: git(upstream, "show", f"{PIN}:{remote}").decode()
    for local, remote in upstream_paths.items()
}
# The Google provider models versioning as an HCL block. Keep the
# byte-identical upstream fixture as a separate case before the adaptation.
with_provider_syntax = dict(pinned, **{
    "gcs.tf": pinned["gcs.tf"].replace("versioning = {", "versioning {"),
})
positive = {
    RDS: {"prod/rds.tf": [9, 14]},
    LOAD_BALANCER: {"prod/load-balancer.tf": [23, 30, 43, 52]},
    GCS: {"prod/gcs.tf": [8, 14]},
}
cases = [
    ("pinned-policy-off", pinned, {}, {}),
    ("pinned-policy-on", pinned, POLICIES, {**positive, GCS: {"prod/gcs.tf": [14]}}),
    ("provider-block-adaptation", with_provider_syntax, POLICIES, positive),
    ("compliant", {
        "rds.tf": 'resource "aws_db_instance" "example" { multi_az = true }\n',
        "load-balancer.tf": 'resource "aws_lb" "example" { enable_deletion_protection = true }\n',
        "gcs.tf": 'resource "google_storage_bucket" "example" {\n'
                  '  versioning { enabled = true }\n}\n',
    }, POLICIES, {}),
    ("unrelated-and-unresolved", {
        "rds.tf": 'resource "aws_rds_cluster" "example" {}\n'
                  'resource "aws_db_instance" "opaque" { multi_az = var.multi_az }\n',
        "load-balancer.tf": 'resource "aws_lb" "example" { load_balancer_type = "gateway" }\n',
        "gcs.tf": 'resource "google_storage_bucket" "example" {\n'
                  '  versioning { enabled = var.versioning }\n}\n',
    }, POLICIES, {}),
]

with tempfile.TemporaryDirectory(prefix="autoreview-terraform-policies-") as tmp:
    output = Path(tmp)
    repo = output / "repo"
    repo.mkdir()
    git(repo, "init", "-q")
    git(repo, "commit", "--allow-empty", "-qm", "Empty fixture base")
    base = git(repo, "rev-parse", "HEAD").decode().strip()
    cases_receipt = []
    for name, files, enabled, expected in cases:
        for label in ("prod", "dev"):
            (repo / label).mkdir(exist_ok=True)
            for filename, content in files.items():
                (repo / label / filename).write_bytes(content.encode())
        config = repo / ".autoreview" / "config.yaml"
        config.parent.mkdir(exist_ok=True)
        config.write_text(json.dumps({
            "artifactChecks": {"terraformPolicies": {key: ["prod/**/*.tf"] for key in enabled}}
        }))
        git(repo, "add", "--all")
        git(repo, "commit", "--allow-empty", "-qm", name)
        head = git(repo, "rev-parse", "HEAD").decode().strip()
        report = output / f"{name}.json"
        subprocess.run(
            [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
             "--static-only", "--report-json", report],
            cwd=repo, capture_output=True, check=True,
            env=dict(os.environ, AUTOREVIEW_FIXTURE_RULE_IDS=",".join(POLICIES.values()),
                     XDG_CACHE_HOME=str(output / "cache")),
        )
        data = json.loads(report.read_bytes())
        assert data["target"]["commits"]["head"] == head
        assert not data.get("analysisCoverage"), name
        hits = {}
        for finding in data["findings"]:
            rule = finding["source"].get("ruleId")
            if rule in POLICIES.values():
                site = finding["location"]
                hits.setdefault(rule, {}).setdefault(site["path"], []).append(
                    site["range"]["startLine"]
                )
        for paths in hits.values():
            for lines in paths.values():
                lines.sort()
        assert hits == expected, (name, hits, expected)
        cases_receipt.append({"case": name, "fixture_commit": head, "exact_native_hits": hits})
    for key, rule in POLICIES.items():
        description = json.loads(subprocess.check_output(
            [cli, "rules", "describe", rule, "--json"], cwd=repo
        ))
        assert description["enabledBy"] == f"artifactChecks.terraformPolicies.{key}"
    print(json.dumps({
        "semgrep_pin": PIN,
        "detector_commit": detector,
        "cli_sha256": hashlib.file_digest(cli.open("rb"), "sha256").hexdigest(),
        "upstream_paths": upstream_paths,
        "cases": cases_receipt,
    }, indent=2))
