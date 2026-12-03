"""Replay the pinned Anthropic Messages required-argument fixtures."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
RULE = "anthropic-messages-missing-max-tokens"
ROOT = "ai/ai-best-practices/anthropic-missing-max-tokens"
EXPECTED = {
    "anthropic-missing-max-tokens-javascript.js": [7],
    "anthropic-missing-max-tokens-python.py": [6],
}
cli, upstream = (Path(arg).resolve(strict=True) for arg in sys.argv[1:3])


def git(root, *args):
    return subprocess.check_output(
        ["git", "-C", root, "-c", "user.name=Fixture replay",
         "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
        stderr=subprocess.PIPE,
    )


with tempfile.TemporaryDirectory(prefix="autoreview-anthropic-required-budget-") as directory:
    output = Path(directory)
    repo = output / "repo"
    repo.mkdir()
    git(repo, "init", "-q")
    git(repo, "commit", "--allow-empty", "-qm", "Empty fixture base")
    base = git(repo, "rev-parse", "HEAD").decode().strip()
    for filename in EXPECTED:
        (repo / filename).write_bytes(git(upstream, "show", f"{PIN}:{ROOT}/{filename}"))
    (repo / "other-client.js").write_text("unrelated.messages.create({messages: []});\n")
    (repo / "other_client.py").write_text("unrelated.messages.create(messages=[])\n")
    git(repo, "add", "--all")
    git(repo, "commit", "-qm", "Pinned Messages fixtures and unbound controls")
    head = git(repo, "rev-parse", "HEAD").decode().strip()
    report = output / "report.json"
    run = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--static-only", "--report-json", report],
        cwd=repo, capture_output=True,
        env=dict(os.environ, AUTOREVIEW_FIXTURE_RULE_IDS=RULE, XDG_CACHE_HOME=str(output / "cache")),
    )
    assert run.returncode in (0, 1) and report.is_file(), run.stderr.decode()
    data = json.loads(report.read_bytes())
    assert data["target"]["commits"]["head"] == head
    observed = {}
    for finding in data["findings"]:
        if finding["source"].get("ruleId") == RULE:
            location = finding["location"]
            observed.setdefault(location["path"], []).append(location["range"]["startLine"])
    assert observed == EXPECTED, observed
    print(json.dumps({
        "semgrep_pin": PIN,
        "detector_commit": sys.argv[3],
        "cli_sha256": hashlib.file_digest(cli.open("rb"), "sha256").hexdigest(),
        "rule_id": RULE,
        "fixture_commit": head,
        "static_exit_code": run.returncode,
        "exact_native_hits": observed,
        "other_analysis_coverage": [
            {"analyzer": issue["analyzer"], "reason": issue["reason"], "path": issue.get("path")}
            for issue in data.get("analysisCoverage", [])
        ],
    }, indent=2))
