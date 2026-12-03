"""Replay the pinned Django REST framework settings under the default throttle policy."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
RULE = "django-rest-framework-default-throttling-required"
FIXTURE = "python/django/security/audit/django-rest-framework/missing-throttle-config.py"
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


with tempfile.TemporaryDirectory(prefix="autoreview-drf-throttle-") as directory:
    output = Path(directory)
    repo = output / "repo"
    repo.mkdir()
    git(repo, "init", "-q")
    base = commit(repo, "Empty fixture base")
    for folder in ("project", "clean", "override", ".autoreview"):
        (repo / folder).mkdir()
    source = git(upstream, "show", f"{PIN}:{FIXTURE}")
    (repo / "project/settings.py").write_bytes(source)
    clean, _, _ = source.partition(b"# ruleid")
    assert clean != source
    (repo / "clean/settings.py").write_bytes(clean)
    (repo / "override/settings.py").write_text(
        "REST_FRAMEWORK = {'PAGE_SIZE': 10}\nREST_FRAMEWORK.update(project_options)\n"
    )
    report = output / "report.json"
    cases = []
    for case, config, expected in (
        ("policy disabled", "{}\n", {}),
        (
            "default throttling required",
            "artifactChecks:\n  djangoRestFrameworkDefaultThrottling: true\n",
            {"project/settings.py": [16]},
        ),
    ):
        (repo / ".autoreview" / "config.yaml").write_text(config)
        head = commit(repo, case)
        report.unlink(missing_ok=True)
        run = subprocess.run(
            [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
             "--static-only", "--report-json", report],
            cwd=repo, capture_output=True,
            env=dict(os.environ, AUTOREVIEW_FIXTURE_RULE_IDS=RULE, XDG_CACHE_HOME=str(output / "cache")),
        )
        assert run.returncode == 0 and report.is_file(), run.stderr.decode()
        data = json.loads(report.read_bytes())
        assert data["target"]["commits"]["head"] == head
        observed = {}
        for finding in data["findings"]:
            if finding["source"].get("ruleId") == RULE:
                loc = finding["location"]
                observed.setdefault(loc["path"], []).append(loc["range"]["startLine"])
        assert observed == expected, (observed, expected)
        assert not data.get("analysisCoverage"), data.get("analysisCoverage")
        cases.append({"case": case, "fixture_commit": head, "exact_native_hits": observed})
    print(json.dumps({
        "semgrep_pin": PIN,
        "detector_commit": sys.argv[3],
        "cli_sha256": hashlib.file_digest(cli.open("rb"), "sha256").hexdigest(),
        "rule_id": RULE,
        "upstream_path": FIXTURE,
        "fixture_context": "Exact upstream bytes at project/settings.py; clean initial declaration replayed alone.",
        "cases": cases,
    }, indent=2))
