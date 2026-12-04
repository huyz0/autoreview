"""Static replay of stock Django QuerySet length and result-type boundaries."""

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
ARCHIVE = "3d4318cdbb33d37b2dfc8f23873d6dde050c5e8f"
ARCHIVE_SHA256 = "cf3124b819b18c6a6981ddb037c2bb7f3ba26d45e8191049fd509d80a0bed9f0"
FIXTURE_BASE = "049fcd8f350c8c3776f4029f29d98ae2d2c7942f"
STEM = "python/django/performance/upsell-count"
PIN_ID = "use-count-method"
NATIVE = "django-queryset-nonexistent-len-method"
MODEL_PREFIX = b"from django.db import models\n\nclass Entry(models.Model):\n    pass\n\n"
CONTROLS = {
    "controls/querysets.py": """from django.db import models
from django.db.models import Count, QuerySet

class Report(models.Model):
    label = models.CharField(max_length=64)
    active = models.BooleanField(default=True)

def filtered_count():
    rows = Report.objects.filter(active=True).order_by("pk")
    return rows.len()

def direct_stock_queryset():
    return QuerySet(model=Report).len()

def values_projection():
    rows = Report.objects.filter(active=True)
    return rows.values("label").len()

def flat_projection():
    return Report.objects.order_by("pk").values_list("label", flat=True).len()

def grouped_projection():
    rows = Report.objects.values("active").annotate(total=Count("pk"))
    return rows.len()

def annotation_without_projection():
    return Report.objects.annotate(total=Count("pk")).len()

def fresh_page():
    return Report.objects.order_by("pk")[:10].len()

def fresh_page_with_step():
    return Report.objects.order_by("pk")[:10:2].len()

def cached_page():
    rows = Report.objects.order_by("pk")
    list(rows)
    return rows[:10].len()

def maybe_cached_page(load):
    rows = Report.objects.order_by("pk")
    load(rows)
    return rows[:10].len()

def page_builtin_length():
    return len(Report.objects.order_by("pk")[:10])

def loaded_and_counted_together():
    rows = Report.objects.filter(active=True)
    data = list(rows)
    return data, len(rows)

def model_instance(pk):
    return Report.objects.get(pk=pk).len()

def model_index():
    return Report.objects.order_by("pk")[0].len()

def aggregate_summary():
    return Report.objects.aggregate(total=Count("pk")).len()

def materialized_projection():
    return list(Report.objects.values("label")).len()

def streamed_result():
    return Report.objects.values("label").iterator().len()

def valid_projection_count():
    return Report.objects.values("label").count()

class CustomLengthQuerySet(models.QuerySet):
    def len(self):
        return self.count()

class CustomLengthReport(models.Model):
    objects = CustomLengthQuerySet.as_manager()

def custom_manager():
    return CustomLengthReport.objects.all().values("pk").len()

def constructed_custom_queryset():
    return CustomLengthQuerySet(model=Report).values("label").len()

def external_query(query):
    return query.values("label").len()
""",
    "reports/__init__.py": "",
    "reports/models.py": """from django.db import models

class Entry(models.Model):
    label = models.CharField(max_length=64)
""",
    "reports/model_api.py": "from .models import Entry as ReportEntry\n",
    "reports/queries.py": """from .model_api import ReportEntry

def reexported_baseline():
    return ReportEntry.objects.order_by("pk").len()

def reexported_projection():
    return ReportEntry.objects.order_by("pk").values_list("label", flat=True).len()
""",
}


def git(repo, env, *args):
    return subprocess.run(
        ["git", "-C", repo, "-c", "maintenance.auto=false", "-c", "gc.auto=0",
         "-c", "user.name=Fixture Replay", "-c", "user.email=fixture@example.invalid",
         "-c", "commit.gpgsign=false", *args],
        env=env, capture_output=True, check=True, timeout=15,
    ).stdout


def put(repo, path, source):
    if path.endswith(".py"):
        ast.parse(source, filename=path)
    target = repo / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(source)


def commit(repo, env, title):
    git(repo, env, "add", "--all")
    git(repo, env, "commit", "-qm", title)
    return git(repo, env, "rev-parse", "HEAD").decode().strip()


def stage(repo, env, upstream):
    definition = git(upstream, env, "show", f"{PIN}:{STEM}.yaml")
    source = git(upstream, env, "show", f"{PIN}:{STEM}.py")
    assert re.search(rb"^\s*- id: " + PIN_ID.encode() + rb"\s*$", definition, re.M)
    files = {path: text.encode() for path, text in CONTROLS.items()}
    files["pins/upsell-count.py"] = source
    files["adapted/bound_upsell_count.py"] = MODEL_PREFIX + source
    for path, value in files.items():
        put(repo, path, value)
    markers = {"ruleid": [], "ok": []}
    for line, text in enumerate(source.decode().splitlines(), 1):
        if match := re.fullmatch(rf"\s*#\s*(ruleid|ok):\s*{PIN_ID}\s*", text):
            markers[match[1]].append(line + 1)
    evidence = {"definition": f"{STEM}.yaml", "source": f"{STEM}.py",
                "definition_sha256": sha256(definition).hexdigest(),
                "rule_id": PIN_ID, "markers": markers,
                "adapted_marker_line_offset": MODEL_PREFIX.count(b"\n")}
    return evidence, {path: sha256(files[path]).hexdigest() for path in sorted(files)}


def observe(cli, repo, report, env, base, head):
    process = subprocess.run(
        [cli, "diff", "--static-only", "--base", base, "--head", head, "--expected-head", head,
         "--report-json", report],
        cwd=repo, env=dict(env, AUTOREVIEW_FIXTURE_RULE_IDS=NATIVE,
                           XDG_CACHE_HOME=str(report.parent / "cache")),
        capture_output=True, timeout=40,
    )
    assert report.is_file(), process.stderr.decode()
    result = json.loads(report.read_bytes())
    assert result["target"]["commits"] == {"base": base, "head": head}
    coverage = result.get("analysisCoverage", [])
    assert process.returncode == 0 and not coverage, (coverage, process.stderr.decode())
    hits = []
    for finding in result["findings"]:
        rule = finding["source"].get("ruleId")
        if rule != NATIVE:
            continue
        primary = finding["location"]
        related = sorted([loc["path"], loc["range"]["startLine"]]
                         for loc in finding.get("relatedLocations") or [])
        hits.append([rule, primary["path"], primary["range"]["startLine"], related])
    return sorted(hits), coverage


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda name: Path(name).resolve(strict=True))
    parser.add_argument("upstream", type=lambda name: Path(name).resolve(strict=True))
    parser.add_argument("--expected", type=Path)
    parser.add_argument("--candidate-sha")
    parser.add_argument("--candidate-commit")
    args = parser.parse_args()
    with args.cli.open("rb") as file:
        checksum = file_digest(file, "sha256").hexdigest()
    assert checksum == (args.candidate_sha or ARCHIVE_SHA256), checksum
    if args.candidate_sha:
        assert re.fullmatch(r"[0-9a-f]{40}", args.candidate_commit or "")
    env = dict(os.environ, GIT_CONFIG_COUNT="2",
               GIT_CONFIG_KEY_0="maintenance.auto", GIT_CONFIG_VALUE_0="false",
               GIT_CONFIG_KEY_1="gc.auto", GIT_CONFIG_VALUE_1="0")
    with tempfile.TemporaryDirectory(prefix="autoreview-django-queryset-length-") as folder:
        stage_dir = Path(folder)
        repo = stage_dir / "repo"
        repo.mkdir()
        git(repo, env, "init", "-q")
        put(repo, "README.md", b"Static Django QuerySet API verification\n")
        base = commit(repo, env, "Prepare queryset length baseline")
        upstream, hashes = stage(repo, env, args.upstream)
        head = commit(repo, env, "Stage raw, bound and authored QuerySet cases")
        hits, coverage = observe(args.cli, repo, stage_dir / "report.json", env, base, head)
    receipt = {"archive_commit": ARCHIVE, "archive_sha256": checksum, "fixture_base": FIXTURE_BASE,
               "semgrep_pin": PIN, "upstream": upstream, "source_sha256": hashes,
               "exact_findings": hits, "analysis_coverage": coverage}
    if args.expected or args.candidate_sha:
        expected_path = args.expected or Path(__file__).with_name("baseline.json")
        expected = json.loads(expected_path.read_bytes())
        if args.candidate_sha:
            receipt["candidate_commit"] = args.candidate_commit
            expected["candidate_commit"] = args.candidate_commit
            expected["archive_sha256"] = checksum
            expected["exact_findings"] = sorted(expected["exact_findings"] + [
                [NATIVE, "controls/querysets.py", line, [["controls/querysets.py", 4]]]
                for line in (17, 20, 24, 27)
            ] + [
                [NATIVE, "reports/queries.py", 7, [["reports/models.py", 3]]],
            ])
        assert receipt == expected, {"expected": expected, "actual": receipt}
    print(json.dumps(receipt, indent=2))


if __name__ == "__main__":
    main()
