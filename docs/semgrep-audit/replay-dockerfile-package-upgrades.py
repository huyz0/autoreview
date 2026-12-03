"""Replay pinned Dockerfile upgrade policies with scoped and disabled activation."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
RULE = "dockerfile-package-upgrade-policy"
PREFIX = "dockerfile/best-practice"
PINNED_LINES = {
    "avoid-apk-upgrade": [4, 10, 13],
    "avoid-apt-get-upgrade": [7, 10, 13, 16],
    "avoid-dnf-update": [6],
    "avoid-yum-update": [6],
    "avoid-zypper-update": [6, 9],
}
cli, upstream = (Path(arg).resolve(strict=True) for arg in sys.argv[1:3])


def git(root, *args):
    return subprocess.check_output(
        ["git", "-C", root, "-c", "user.name=Fixture replay",
         "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
        stderr=subprocess.PIPE,
    )


def commit(repo, title):
    git(repo, "add", "--all")
    git(repo, "commit", "--allow-empty", "-qm", title)
    return git(repo, "rev-parse", "HEAD").decode().strip()


with tempfile.TemporaryDirectory(prefix="autoreview-upgrade-replay-") as directory:
    output = Path(directory)
    repo = output / "repo"
    repo.mkdir()
    git(repo, "init", "-q")
    base = commit(repo, "Empty base")
    (repo / "prod").mkdir()
    (repo / "dev").mkdir()
    (repo / ".autoreview").mkdir()
    upstream_paths = {}
    expected = {}
    for rule_id, lines in PINNED_LINES.items():
        upstream_path = f"{PREFIX}/{rule_id}.dockerfile"
        source = git(upstream, "show", f"{PIN}:{upstream_path}")
        local = f"prod/{rule_id}.Dockerfile"
        (repo / local).write_bytes(source)
        (repo / f"dev/{rule_id}.Dockerfile").write_bytes(source)
        upstream_paths[local] = upstream_path
        # The native anchor points to the command on the continued RUN line.
        expected[local] = [5, *lines[1:]] if rule_id == "avoid-apk-upgrade" else lines

    (repo / "prod" / "clean.Dockerfile").write_text(
        "FROM debian:bookworm-slim\nRUN apt-get update\n"
        "RUN apt-get upgrade -y ca-certificates\n"
        "RUN echo 'apk upgrade'\n"
    )
    report = output / "report.json"
    cases = []
    for case, config, hits in (
        ("matching policy", "artifactChecks:\n  dockerfilePackageUpgrades:\n"
                            "    - paths: ['prod/**/*.Dockerfile']\n", expected),
        ("policy disabled", "{}\n", {}),
    ):
        (repo / ".autoreview" / "config.yaml").write_text(config)
        head = commit(repo, case)
        report.unlink(missing_ok=True)
        run = subprocess.run(
            [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
             "--static-only", "--changed-lines", "--report-json", report],
            cwd=repo, capture_output=True,
            env=dict(os.environ, AUTOREVIEW_FIXTURE_RULE_IDS=RULE, XDG_CACHE_HOME=str(output / "cache")),
        )
        assert run.returncode == 0 and report.is_file(), run.stderr.decode()
        data = json.loads(report.read_bytes())
        assert data["target"]["commits"]["head"] == head
        observed = {}
        for finding in data["findings"]:
            if finding["source"].get("ruleId") == RULE:
                location = finding["location"]
                observed.setdefault(location["path"], []).append(location["range"]["startLine"])
        assert {path: sorted(lines) for path, lines in observed.items()} == hits, observed
        assert not data.get("analysisCoverage"), data.get("analysisCoverage")
        cases.append({"case": case, "fixture_commit": head, "exact_native_hits": hits})

    print(json.dumps({
        "semgrep_pin": PIN,
        "detector_commit": sys.argv[3],
        "cli_sha256": hashlib.file_digest(cli.open("rb"), "sha256").hexdigest(),
        "rule_id": RULE,
        "upstream_paths": upstream_paths,
        "pinned_run_lines": PINNED_LINES,
        "cases": cases,
    }, indent=2))
