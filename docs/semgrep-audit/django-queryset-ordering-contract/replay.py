"""Replay the Django earliest/latest audit in static-only mode."""

import argparse
import ast
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
ARCHIVE = "65446c7231c4bd53ec069b71d9d7c46acbc5cefa"
ARCHIVE_HASH = "6ca06edd45b3bb3bc49deaf98442674b084940e013126fb7deb1ead51db8015d"
STEM = "python/django/performance/upsell_earliest_latest"
UPSTREAM_RULE = "use-earliest-or-latest"
RULE = "django-queryset-nonexistent-len-method"

SOURCES = {
    "controls/ordering.py": """from django.db import models
from django.db.models import F as Field

class Entry(models.Model):
    published_at = models.DateTimeField(null=True)
    priority = models.IntegerField(default=0)
    editorial_sequence = models.IntegerField(unique=True)

    class Meta:
        ordering = ["-priority", "pk"]
        get_latest_by = ["published_at", "pk"]

def indexed_order():
    return Entry.objects.filter(priority__gt=0).order_by("editorial_sequence")[0]

def earliest_order():
    return Entry.objects.filter(priority__gt=0).earliest("editorial_sequence")

def indexed_optional():
    try:
        return Entry.objects.order_by("editorial_sequence")[0]
    except IndexError:
        return None

def earliest_optional():
    try:
        return Entry.objects.earliest("editorial_sequence")
    except Entry.DoesNotExist:
        return None

def unset_order():
    return Entry.objects.order_by()[0]

def metadata_order():
    return Entry.objects.earliest()

def nulls_last():
    return Entry.objects.order_by(Field("published_at").desc(nulls_last=True), "pk")[0]

def latest_default_null_order():
    return Entry.objects.latest("published_at", "-pk")

def latest_required_column():
    return Entry.objects.filter(published_at__isnull=False).latest("published_at", "-pk")

def mixed_order():
    return Entry.objects.order_by("-published_at", "pk")[0]

def wrong_tie_direction():
    return Entry.objects.latest("published_at", "pk")

def cached_index():
    ordered = Entry.objects.order_by("editorial_sequence")
    list(ordered)
    return ordered[0]

def already_sliced():
    return Entry.objects.order_by("editorial_sequence")[1:][0]

def unrelated(records):
    return records.order_by("editorial_sequence")[0]
""",
    "controls/comparator.py": """from django.db import models

class Entry(models.Model):
    priority = models.IntegerField(default=0)

def no_len_method():
    ordered = Entry.objects.filter(priority__gt=0).order_by("pk")
    return ordered.len()

def valid_count():
    return Entry.objects.filter(priority__gt=0).count()

def valid_len():
    return len(Entry.objects.filter(priority__gt=0))

def lookalike(records):
    return records.order_by("pk").len()
""",
}


def git(repo, env, *args):
    return subprocess.run(
        ["git", "-C", repo, "-c", "user.name=Fixture Replay",
         "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
        env=env, capture_output=True, check=True, timeout=15,
    ).stdout


def no_maintenance():
    env = dict(os.environ)
    index = int(env.get("GIT_CONFIG_COUNT", "0"))
    for i, (key, value) in enumerate((("maintenance.auto", "false"), ("gc.auto", "0")), index):
        env[f"GIT_CONFIG_KEY_{i}"] = key
        env[f"GIT_CONFIG_VALUE_{i}"] = value
    env["GIT_CONFIG_COUNT"] = str(index + 2)
    return env


def put(repo, path, data):
    target = repo / path
    target.parent.mkdir(parents=True, exist_ok=True)
    source = data.encode() if isinstance(data, str) else data
    if target.suffix == ".py":
        ast.parse(source, filename=path)
    target.write_bytes(source)


def commit(repo, env, title):
    git(repo, env, "add", "--all")
    git(repo, env, "commit", "-qm", title)
    return git(repo, env, "rev-parse", "HEAD").decode().strip()


def pin(repo, upstream, env):
    definition = git(upstream, env, "show", f"{PIN}:{STEM}.yaml")
    source = git(upstream, env, "show", f"{PIN}:{STEM}.py")
    assert re.findall(rb"^\s*- id: (.+)$", definition, re.MULTILINE) == [UPSTREAM_RULE.encode()]
    put(repo, "pins/upsell_earliest_latest.py", source)
    markers = {"positive": [], "informal_clean": []}
    for index, text in enumerate(source.decode().splitlines(), 1):
        if text.strip() == f"# ruleid:{UPSTREAM_RULE}":
            markers["positive"].append(index + 1)
        if text.strip() == "# OK":
            markers["informal_clean"].append(index + 1)
    assert markers == {"positive": [2, 7, 12], "informal_clean": [4, 9, 14, 18]}
    return {"definition": f"{STEM}.yaml", "source": f"{STEM}.py", "rule": UPSTREAM_RULE,
            "source_sha256": sha256(source).hexdigest(), "definition_sha256": sha256(definition).hexdigest(),
            "markers": markers}


def observe(cli, repo, receipt, env, base, head):
    env = dict(env, AUTOREVIEW_FIXTURE_RULE_IDS=RULE, XDG_CACHE_HOME=str(receipt.parent / "cache"))
    run = subprocess.run(
        [cli, "diff", "--static-only", "--base", base, "--head", head, "--expected-head", head,
         "--report-json", receipt],
        cwd=repo, env=env, capture_output=True, timeout=50,
    )
    assert receipt.is_file(), run.stderr.decode()
    result = json.loads(receipt.read_bytes())
    assert result["target"]["commits"] == {"base": base, "head": head}
    coverage = result.get("analysisCoverage", [])
    assert run.returncode == 0 and not coverage, (coverage, run.stderr.decode())
    exact = []
    for item in result["findings"]:
        if item["source"].get("ruleId") == RULE:
            site = item["location"]
            exact.append([site["path"], site["range"]["startLine"], sorted(
                [note["path"], note["range"]["startLine"]] for note in item.get("relatedLocations") or [])])
    assert exact == [["controls/comparator.py", 8, [["controls/comparator.py", 3]]]], exact
    return exact, coverage


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("upstream", type=lambda path: Path(path).resolve(strict=True))
    args = parser.parse_args()
    with args.cli.open("rb") as archive:
        digest = file_digest(archive, "sha256").hexdigest()
    assert digest == ARCHIVE_HASH, digest
    env = no_maintenance()
    with tempfile.TemporaryDirectory(prefix="autoreview-django-ordering-") as folder:
        stage = Path(folder)
        repo = stage / "repo"
        repo.mkdir()
        git(repo, env, "init", "-q")
        put(repo, "README.md", "Source-only Django QuerySet ordering controls\n")
        base = commit(repo, env, "Empty static fixture baseline")
        pinned = pin(repo, args.upstream, env)
        for path, text in SOURCES.items():
            put(repo, path, text)
        head = commit(repo, env, "Stage pinned definition and realistic QuerySet controls")
        exact, coverage = observe(args.cli, repo, stage / "report.json", env, base, head)
    print(json.dumps({"detector_commit": ARCHIVE, "cli_sha256": digest, "semgrep_pin": PIN,
                      "base": base, "head": head, "upstream": pinned, "native_rule": RULE,
                      "source_sha256": {p: sha256(s.encode()).hexdigest() for p, s in SOURCES.items()},
                      "exact_findings": exact, "analysis_coverage": coverage}, indent=2))


if __name__ == "__main__":
    main()
