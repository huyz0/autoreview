"""Check pinned Docker Compose policy fixtures and independent clean controls."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
NO_NEW_PRIVILEGES = "docker-compose-no-new-privileges-policy"
READ_ONLY = "docker-compose-read-only-root-filesystem-policy"
PREFIX = "yaml/docker-compose/security"
FIXTURES = {
    "no-new-privileges": (NO_NEW_PRIVILEGES, [4, 7]),
    "writable-filesystem-service": (READ_ONLY, [4, 7]),
}
CLEAN = """services:
  app:
    image: example/api:1.2.3
    read_only: true
    security_opt: ["no-new-privileges=false", "no-new-privileges=TRUE"]
    tmpfs: ["/tmp"]
  inherited:
    extends:
      file: shared.yaml
      service: app
    image: example/api:1.2.3
"""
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


with tempfile.TemporaryDirectory(prefix="autoreview-compose-policies-") as directory:
    output = Path(directory)
    repo = output / "repo"
    repo.mkdir()
    git(repo, "init", "-q")
    base = commit(repo, "Empty base")
    for folder in ("prod/privileges", "prod/filesystem", "dev", ".autoreview"):
        (repo / folder).mkdir(parents=True, exist_ok=True)
    upstream_paths = {}
    expected = {}
    for rule_id, (native_rule, lines) in FIXTURES.items():
        upstream_path = f"{PREFIX}/{rule_id}.test.yaml"
        source = git(upstream, "show", f"{PIN}:{upstream_path}")
        directory = "privileges" if native_rule == NO_NEW_PRIVILEGES else "filesystem"
        local = f"prod/{directory}/compose.{rule_id}.yaml"
        (repo / local).write_bytes(source)
        (repo / f"dev/compose.{rule_id}.yaml").write_bytes(source)
        upstream_paths[local] = upstream_path
        expected[local] = {native_rule: lines}

    for directory in ("privileges", "filesystem"):
        (repo / f"prod/{directory}/compose.compliant.yaml").write_text(CLEAN)
    config = json.dumps({"artifactChecks": {
        "composeNoNewPrivileges": ["prod/privileges/**/*.yaml"],
        "composeReadOnlyRootFilesystem": ["prod/filesystem/**/*.yaml"],
    }})
    report = output / "report.json"
    cases = []
    for case, options, hits in (
        ("matching policy", config, expected),
        ("policy disabled", "{}\n", {}),
    ):
        (repo / ".autoreview" / "config.yaml").write_text(options)
        head = commit(repo, case)
        report.unlink(missing_ok=True)
        run = subprocess.run(
            [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
             "--static-only", "--changed-lines", "--report-json", report],
            cwd=repo, capture_output=True,
            env=dict(os.environ, AUTOREVIEW_FIXTURE_RULE_IDS=f"{NO_NEW_PRIVILEGES},{READ_ONLY}",
                     XDG_CACHE_HOME=str(output / "cache")),
        )
        assert run.returncode == 0 and report.is_file(), run.stderr.decode()
        data = json.loads(report.read_bytes())
        assert data["target"]["commits"]["head"] == head
        observed = {}
        for finding in data["findings"]:
            rule = finding["source"].get("ruleId")
            if rule in (NO_NEW_PRIVILEGES, READ_ONLY):
                loc = finding["location"]
                observed.setdefault(loc["path"], {}).setdefault(rule, []).append(loc["range"]["startLine"])
        for rules in observed.values():
            for lines in rules.values():
                lines.sort()
        assert observed == hits, (observed, hits)
        assert not data.get("analysisCoverage"), data.get("analysisCoverage")
        cases.append({"case": case, "fixture_commit": head, "exact_native_hits": hits})

    print(json.dumps({
        "semgrep_pin": PIN,
        "detector_commit": sys.argv[3],
        "cli_sha256": hashlib.file_digest(cli.open("rb"), "sha256").hexdigest(),
        "upstream_paths": upstream_paths,
        "cases": cases,
    }, indent=2))
