"""Replay retired TLS declarations and explicit repository policy separately."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
OBSOLETE = "terraform-azure-obsolete-tls-minimum"
EXPLICIT = "terraform-azure-explicit-tls-minimum-required"
PREFIX = "terraform/azure/security"
FIXTURES = {
    "azure-mssql-service-mintls-version": ([10], []),
    "azure-storage-account-minimum-tlsversion": ([24, 40], [3]),
    "storage/storage-use-secure-tls-policy": ([23, 31], [12]),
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


with tempfile.TemporaryDirectory(prefix="autoreview-azure-tls-") as directory:
    output = Path(directory)
    repo = output / "repo"
    repo.mkdir()
    git(repo, "init", "-q")
    base = commit(repo, "Empty fixture base")
    for folder in ("prod", "dev", ".autoreview"):
        (repo / folder).mkdir()

    upstream_paths = {}
    active = {}
    default = {}
    for fixture, (obsolete, missing) in FIXTURES.items():
        upstream_path = f"{PREFIX}/{fixture}.tf"
        source = git(upstream, "show", f"{PIN}:{upstream_path}")
        name = f"{Path(fixture).name}.tf"
        for folder in ("prod", "dev"):
            local = f"{folder}/{name}"
            (repo / local).write_bytes(source)
            default[local] = {OBSOLETE: obsolete}
            active[local] = {OBSOLETE: obsolete}
            if folder == "prod":
                upstream_paths[local] = upstream_path
                if missing:
                    active[local][EXPLICIT] = missing

    config = json.dumps({"artifactChecks": {"terraformPolicies": {
        "azureExplicitMinimumTls": [
            {"paths": ["prod/**/*.tf"], "resourceTypes": ["azurerm_storage_account"]},
        ],
    }}})
    report = output / "report.json"
    cases = []
    for case, settings, expected in (
        ("automatic obsolete values", "{}\n", default),
        ("explicit policy applied", config, active),
    ):
        (repo / ".autoreview" / "config.yaml").write_text(settings)
        head = commit(repo, case)
        report.unlink(missing_ok=True)
        run = subprocess.run(
            [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
             "--static-only", "--report-json", report],
            cwd=repo, capture_output=True,
            env=dict(os.environ, AUTOREVIEW_FIXTURE_RULE_IDS=f"{OBSOLETE},{EXPLICIT}",
                     XDG_CACHE_HOME=str(output / "cache")),
        )
        assert run.returncode == 0 and report.is_file(), run.stderr.decode()
        data = json.loads(report.read_bytes())
        assert data["target"]["commits"]["head"] == head
        observed = {}
        for finding in data["findings"]:
            rule = finding["source"].get("ruleId")
            if rule in (OBSOLETE, EXPLICIT):
                loc = finding["location"]
                observed.setdefault(loc["path"], {}).setdefault(rule, []).append(loc["range"]["startLine"])
        for rules in observed.values():
            for lines in rules.values():
                lines.sort()
        assert observed == expected, (observed, expected)
        assert not data.get("analysisCoverage"), data.get("analysisCoverage")
        cases.append({"case": case, "fixture_commit": head, "exact_native_hits": expected})

    print(json.dumps({
        "semgrep_pin": PIN,
        "detector_commit": sys.argv[3],
        "cli_sha256": hashlib.file_digest(cli.open("rb"), "sha256").hexdigest(),
        "upstream_paths": upstream_paths,
        "cases": cases,
    }, indent=2))
