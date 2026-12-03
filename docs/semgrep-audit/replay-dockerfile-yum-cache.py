"""Replay the pinned YUM cache fixture and an independent cleanup control."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
RULE = "dockerfile-yum-cache-retained"
FIXTURE = "generic/dockerfile/best-practice/missing-yum-clean-all.dockerfile"
cli, upstream = (Path(arg).resolve(strict=True) for arg in sys.argv[1:3])


def git(root, *args):
    return subprocess.check_output(
        ["git", "-C", root, "-c", "user.name=Fixture replay",
         "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
        stderr=subprocess.PIPE,
    )


with tempfile.TemporaryDirectory(prefix="autoreview-yum-cache-") as directory:
    output = Path(directory)
    repo = output / "repo"
    repo.mkdir()
    git(repo, "init", "-q")
    git(repo, "commit", "--allow-empty", "-qm", "Empty fixture base")
    base = git(repo, "rev-parse", "HEAD").decode().strip()
    (repo / "Dockerfile").write_bytes(git(upstream, "show", f"{PIN}:{FIXTURE}"))
    (repo / "Dockerfile.clean").write_text(
        "FROM centos:7\nRUN yum install -y example && yum clean all\n"
        "RUN --mount=type=cache,target=/var/cache/yum yum install -y example\n"
        "RUN echo 'yum install example'\n"
    )
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "Pinned YUM fixture and supplemental controls")
    head = git(repo, "rev-parse", "HEAD").decode().strip()
    report = output / "report.json"
    run = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--static-only", "--changed-lines", "--report-json", report],
        cwd=repo, capture_output=True,
        env=dict(os.environ, AUTOREVIEW_FIXTURE_RULE_IDS=RULE, XDG_CACHE_HOME=str(output / "cache")),
    )
    assert run.returncode == 0 and report.is_file(), run.stderr.decode()
    data = json.loads(report.read_bytes())
    assert data["target"]["commits"]["head"] == head
    assert not data.get("analysisCoverage"), data.get("analysisCoverage")
    hits = [
        (loc["path"], loc["range"]["startLine"])
        for finding in data["findings"] if finding["source"].get("ruleId") == RULE
        for loc in (finding["location"],)
    ]
    assert hits == [("Dockerfile", 14)], hits
    print(json.dumps({
        "semgrep_pin": PIN,
        "upstream_path": FIXTURE,
        "detector_commit": sys.argv[3],
        "cli_sha256": hashlib.file_digest(cli.open("rb"), "sha256").hexdigest(),
        "rule_id": RULE,
        "fixture_commit": head,
        "exact_native_hits": hits,
    }, indent=2))
