"""Replay pinned Django model field fixtures with independent policy activation."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
NON_TEXT = "django-nontext-blank-field-needs-null"
NULLABLE_STRING = "django-string-field-redundant-null"
UNIQUE_TEXT = "django-blank-unique-textfield-needs-null"
UNIQUE_CHAR = "django-blank-unique-charfield-needs-null"
UPSTREAM = "python/django/correctness"
PINNED_FIXTURES = {
    "nontext_field.py": f"{UPSTREAM}/nontext-field-must-set-null-true.py",
    "string_fields.py": f"{UPSTREAM}/string-field-null-checks.py",
    "direct_imports.py": f"{UPSTREAM}/string-field-null-checks-import.py",
}


def git(root, *args):
    return subprocess.check_output(
        ["git", "-C", root, "-c", "user.name=Fixture replay", "-c",
         "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
        stderr=subprocess.PIPE,
    )


def commit(repo, title):
    git(repo, "add", "--all")
    git(repo, "commit", "--allow-empty", "-qm", title)
    return git(repo, "rev-parse", "HEAD").decode().strip()


def observe(cli, repo, output, base, head):
    report = output / "report.json"
    report.unlink(missing_ok=True)
    rules = (NON_TEXT, NULLABLE_STRING, UNIQUE_TEXT, UNIQUE_CHAR)
    run = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--static-only", "--report-json", report],
        cwd=repo,
        capture_output=True,
        env=dict(os.environ, AUTOREVIEW_FIXTURE_RULE_IDS=",".join(rules),
                 XDG_CACHE_HOME=str(output / "cache")),
    )
    assert report.is_file(), run.stderr.decode()
    data = json.loads(report.read_bytes())
    assert data["target"]["commits"]["head"] == head
    assert run.returncode == 0 and not data.get("analysisCoverage"), (
        run.returncode, data.get("analysisCoverage"), run.stderr.decode()
    )
    occurrences = {}
    for finding in data["findings"]:
        rule_id = finding["source"].get("ruleId")
        if rule_id in rules:
            loc = finding["location"]
            occurrences.setdefault(rule_id, {}).setdefault(loc["path"], []).append(
                loc["range"]["startLine"]
            )
    for files in occurrences.values():
        for lines in files.values():
            lines.sort()
    return occurrences


def replay_snapshots(cli, repo, output, disabled, enabled):
    cases = []
    for rule, files in enabled["exact_native_hits"].items():
        disabled_files = disabled["exact_native_hits"].get(rule, {})
        for path, lines in files.items():
            cases.append({
                "name": f"{rule} in {path}",
                "rule": {"tool": "autoreview-frameworks", "id": rule},
                "before": {"commit": enabled["fixture_commit"], "path": path, "lines": lines},
                "after": {"commit": disabled["fixture_commit"], "path": path,
                          "lines": disabled_files.get(path, [])},
            })
    suite = output / "suite.json"
    suite.write_text(json.dumps({"cases": cases}), encoding="utf-8")
    result = subprocess.run(
        [cli, "rules", "replay", "--suite", suite], cwd=repo, capture_output=True,
        env=dict(os.environ, XDG_CACHE_HOME=str(output / "cache")),
    )
    assert result.returncode == 0, (result.stdout.decode(), result.stderr.decode())
    data = json.loads(result.stdout)
    assert not data["failures"] and len(data["cases"]) == len(cases), data
    return len(cases)


def main():
    cli, upstream = (Path(arg).resolve(strict=True) for arg in sys.argv[1:3])
    controls = {
        "supported_integer.py": (
            "from django.db import models\n\n"
            "class Intake(models.Model):\n"
            "    quantity = models.IntegerField(blank=True)\n"
        ),
        "clean_fields.py": (
            "from django.db import models\n"
            "from project.settings import FIELD_NULLABLE, FIELD_OPTIONS\n\n"
            "class Contact(models.Model):\n"
            "    label = models.CharField(max_length=80)\n"
            "    alias = models.CharField(max_length=60, unique=True, blank=True, null=True)\n"
            "    description = models.TextField(unique=True, blank=True, null=True)\n"
            "    priority = models.IntegerField(blank=True, null=True)\n"
            "    rank = models.IntegerField(blank=True, default=0)\n"
            "    quantity = models.IntegerField()\n"
            "    rating = models.IntegerField(blank=True, null=FIELD_NULLABLE)\n"
            "    extra = models.TextField(null=True, **FIELD_OPTIONS)\n"
            "    members = models.ManyToManyField('Person', blank=True)\n\n"
            "class Normalized(models.Model):\n"
            "    value = models.IntegerField(blank=True)\n"
            "    def clean(self):\n"
            "        if self.value is None:\n"
            "            self.value = 0\n\n"
            "class Unrelated:\n"
            "    value = models.IntegerField(blank=True)\n"
            "    label = models.TextField(null=True)\n"
        ),
    }
    by_policy = {
        "djangoNullableNontextBlankFields": (
            NON_TEXT, {"nontext_field.py": [33], "supported_integer.py": [4]}
        ),
        "djangoStringFieldNullPolicy": (NULLABLE_STRING, {"string_fields.py": [6]}),
        "djangoNullableBlankUniqueTextFields": (
            UNIQUE_TEXT, {"string_fields.py": [16], "direct_imports.py": [16]}
        ),
    }
    cases = []
    with tempfile.TemporaryDirectory(prefix="autoreview-django-field-null-") as directory:
        output = Path(directory)
        repo = output / "repo"
        repo.mkdir()
        git(repo, "init", "-q")
        base = commit(repo, "Empty fixture base")
        for local, pinned in PINNED_FIXTURES.items():
            (repo / local).write_bytes(git(upstream, "show", f"{PIN}:{pinned}"))
        for local, contents in controls.items():
            (repo / local).write_text(contents, encoding="utf-8")
        config = repo / ".autoreview/config.yaml"
        config.parent.mkdir()
        for label, settings in (
            ("All policies disabled", ()),
            *((setting, (setting,)) for setting in by_policy),
            ("All policies enabled", tuple(by_policy)),
        ):
            config.write_text(
                "artifactChecks:\n" + "".join(f"  {setting}: true\n" for setting in settings)
                if settings else "{}\n",
                encoding="utf-8",
            )
            head = commit(repo, label)
            observed = observe(cli, repo, output, base, head)
            expected = {UNIQUE_CHAR: {"string_fields.py": [10]}}
            expected.update(by_policy[setting] for setting in settings)
            assert observed == expected, (label, observed, expected)
            cases.append({
                "case": label,
                "fixture_commit": head,
                "active_policies": list(settings),
                "exact_native_hits": observed,
            })
        config.write_text("{}\n", encoding="utf-8")
        disabled_after = {**cases[0], "fixture_commit": commit(repo, "Disable all policies again")}
        replayed_snapshots = replay_snapshots(cli, repo, output, disabled_after, cases[-1])
    with cli.open("rb") as binary:
        cli_digest = hashlib.file_digest(binary, "sha256").hexdigest()
    print(json.dumps({
        "semgrep_pin": PIN,
        "detector_commit": sys.argv[3],
        "cli_sha256": cli_digest,
        "pinned_fixtures": PINNED_FIXTURES,
        "fixture_notes": [
            "Every pinned file is replayed without editing its source bytes.",
            ("Pinned IntegerField passes an unsupported max_value keyword. "
             "The valid supported_integer.py case verifies the same missing null option."),
            ("Direct-import CharField assignment at line 10 is overwritten by the "
             "TextField at line 16. AutoReview checks the final field."),
        ],
        "cases": cases,
        "verified_snapshot_pairs": replayed_snapshots,
        "snapshot_policy_off_commit": disabled_after["fixture_commit"],
    }, indent=2))


if __name__ == "__main__":
    main()
