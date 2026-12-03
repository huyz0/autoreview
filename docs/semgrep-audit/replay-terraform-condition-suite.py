"""Verify saved Git snapshots through autoreview rules replay."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
PG_FIXTURE = "terraform/gcp/best-practice/gcp-postgresql-log-min-message.tf"
cli, upstream = (Path(arg).resolve(strict=True) for arg in sys.argv[1:3])
detector = sys.argv[3]


def git(root, *args):
    return subprocess.check_output(
        ["git", "-C", root, "-c", "user.name=Fixture replay",
         "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
        stderr=subprocess.PIPE,
    )


with tempfile.TemporaryDirectory(prefix="autoreview-terraform-replay-suite-") as directory:
    parent = Path(directory)
    repo = parent / "repo"
    repo.mkdir()
    git(repo, "init", "-q")
    configuration = repo / ".autoreview/config.yaml"
    configuration.parent.mkdir()
    path = repo / "prod/main.tf"
    path.parent.mkdir()
    pg_source = git(upstream, "show", f"{PIN}:{PG_FIXTURE}")
    scenarios = [
        ("Policy declined for RDS", "terraform-aws-rds-multi-az-required", "awsRdsMultiAz",
         b'resource "aws_db_instance" "db" {}\n', [1]),
        ("Policy declined for load balancer", "terraform-aws-load-balancer-deletion-protection-required",
         "awsLoadBalancerDeletionProtection", b'resource "aws_lb" "lb" {}\n', [1]),
        ("Policy declined for Cloud Storage", "terraform-gcp-storage-bucket-versioning-required",
         "gcpStorageVersioning", b'resource "google_storage_bucket" "bucket" {}\n', [1]),
        ("Cloud SQL PostgreSQL rejects an invalid explicit log level",
         "terraform-gcp-cloud-sql-postgres-log-min-messages-invalid", None, pg_source, [25]),
    ]
    cases = []
    for name, rule, setting, source, expected in scenarios:
        option = {setting: ["prod/**/*.tf"]} if setting else {}
        path.write_bytes(source)
        configuration.write_text(json.dumps({"artifactChecks": {"terraformPolicies": option}}))
        git(repo, "add", "--all")
        git(repo, "commit", "-qm", f"{name}: before")
        before = git(repo, "rev-parse", "HEAD").decode().strip()
        if setting:
            configuration.write_text("{}")
        else:
            fixed = source.replace(b'"debug6"', b'"warning"')
            assert fixed != source
            path.write_bytes(fixed)
        git(repo, "add", "--all")
        git(repo, "commit", "-qm", f"{name}: after")
        after = git(repo, "rev-parse", "HEAD").decode().strip()
        cases.append({
            "name": name,
            "rule": {"tool": "autoreview-terraform", "id": rule},
            "before": {"commit": before, "path": "prod/main.tf", "lines": expected},
            "after": {"commit": after, "path": "prod/main.tf", "lines": []},
        })
    suite = parent / "suite.yml"
    suite.write_text(json.dumps({"cases": cases}))
    result = subprocess.run(
        [cli, "rules", "replay", "--suite", suite],
        cwd=repo, capture_output=True, text=True,
        env=dict(os.environ, XDG_CACHE_HOME=str(parent / "cache")),
        check=True,
    )
    data = json.loads(result.stdout)
    assert not data["failures"], data["failures"]
    by_name = {case["name"]: case for case in data["cases"]}
    assert len(data["cases"]) == len(by_name) == len(cases)
    for expected in cases:
        actual = by_name[expected["name"]]
        assert actual["rule"] == expected["rule"]
        for side in ("before", "after"):
            report = actual[side]
            assert report["commit"] == expected[side]["commit"]
            assert report["path"] == expected[side]["path"]
            assert report["matchedLines"] == expected[side]["lines"]
            assert not report["missedLines"] and not report["unexpectedLines"]
    print(json.dumps({
        "semgrep_pin": PIN,
        "detector_commit": detector,
        "cli_sha256": hashlib.file_digest(cli.open("rb"), "sha256").hexdigest(),
        "cases": cases,
        "report": data,
    }, indent=2))
