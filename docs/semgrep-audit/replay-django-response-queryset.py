"""Check pinned Django JSON and QuerySet fixtures with explicit provenance."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
JSON = "django-manual-json-response"
QUERYSET = "django-queryset-nonexistent-len-method"
JSON_FIXTURE = "python/django/best-practice/json_response.py"
QUERYSET_FIXTURE = "python/django/performance/upsell-count.py"
cli, upstream = (Path(arg).resolve(strict=True) for arg in sys.argv[1:3])


def git(root, *args):
    return subprocess.check_output(
        ["git", "-C", root, "-c", "user.name=Fixture replay",
         "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
        stderr=subprocess.PIPE,
    )


with tempfile.TemporaryDirectory(prefix="autoreview-django-json-queryset-") as directory:
    output = Path(directory)
    repo = output / "repo"
    repo.mkdir()
    git(repo, "init", "-q")
    git(repo, "commit", "--allow-empty", "-qm", "Empty fixture base")
    base = git(repo, "rev-parse", "HEAD").decode().strip()
    native_json = git(upstream, "show", f"{PIN}:{JSON_FIXTURE}")
    native_query = git(upstream, "show", f"{PIN}:{QUERYSET_FIXTURE}")
    scaffold = b"from django.db import models\nclass Entry(models.Model): pass\n"
    (repo / "json_response.py").write_bytes(native_json)
    (repo / "upsell_count.py").write_bytes(native_query)
    (repo / "bound_upsell_count.py").write_bytes(scaffold + native_query)
    (repo / "clean_responses.py").write_text(
        "from django.http import HttpResponse, JsonResponse\nimport json\n"
        "payload = json.dumps({'status': 'ok'})\n"
        "plain = HttpResponse(payload, content_type='text/plain')\n"
        "wrapped = JsonResponse({'status': 'ok'})\n"
    )
    (repo / "clean_queryset.py").write_bytes(
        scaffold + b"Entry.objects.filter(active=True).count()\nlen(Entry.objects.all())\n"
    )
    git(repo, "add", "--all")
    git(repo, "commit", "-qm", "Pinned Django source and independently bound cases")
    head = git(repo, "rev-parse", "HEAD").decode().strip()
    report = output / "report.json"
    run = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--static-only", "--report-json", report],
        cwd=repo, capture_output=True,
        env=dict(os.environ, AUTOREVIEW_FIXTURE_RULE_IDS=f"{JSON},{QUERYSET}",
                 XDG_CACHE_HOME=str(output / "cache")),
    )
    assert run.returncode == 0 and report.is_file(), run.stderr.decode()
    data = json.loads(report.read_bytes())
    assert data["target"]["commits"]["head"] == head
    observed = {}
    for finding in data["findings"]:
        rule = finding["source"].get("ruleId")
        if rule in (JSON, QUERYSET):
            loc = finding["location"]
            observed.setdefault(loc["path"], {}).setdefault(rule, []).append(loc["range"]["startLine"])
    for rules in observed.values():
        for lines in rules.values():
            lines.sort()
    expected = {
        "json_response.py": {JSON: [6, 11]},
        "bound_upsell_count.py": {QUERYSET: [4, 8]},
    }
    assert observed == expected, (observed, expected)
    assert not data.get("analysisCoverage"), data.get("analysisCoverage")
    print(json.dumps({
        "semgrep_pin": PIN,
        "detector_commit": sys.argv[3],
        "cli_sha256": hashlib.file_digest(cli.open("rb"), "sha256").hexdigest(),
        "fixture_commit": head,
        "upstream_paths": [JSON_FIXTURE, QUERYSET_FIXTURE],
        "queryset_scaffold": scaffold.decode().splitlines(),
        "exact_native_hits": observed,
    }, indent=2))
