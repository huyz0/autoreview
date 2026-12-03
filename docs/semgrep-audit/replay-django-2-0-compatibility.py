"""Replay Django 2.0 API removals with a committed minimum-version setting."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
RULE = "python-django-removed-2-0-api"
UPSTREAM = "python/django/compatibility/django-2_0-compat.py"
SUPPLEMENTAL = {
    "bound_template_library.py": (
        "from django.template import Library as DjangoLibrary\n"
        "import django.template as templates\n\n"
        "register = DjangoLibrary()\n\n"
        "@register.assignment_tag()\n"
        "def format_label(value):\n"
        "    return str(value)\n\n"
        "other_register = templates.Library()\n"
        "other_register.assignment_tag(format_label)\n"
        "other_register.simple_tag(format_label)\n"
    ),
    "bound_signal.py": (
        "from django.dispatch import Signal as DjangoSignal\n\n"
        "def observe(sender, **kwargs):\n"
        "    return None\n\n"
        "changed = DjangoSignal()\n"
        "changed.disconnect(observe, weak=True)\n"
        "changed.disconnect(observe)\n"
        "changed.connect(observe, weak=True)\n"
    ),
    "bound_database_operations.py": (
        "from django.db import connection\n"
        "from django.db.backends.base.operations import BaseDatabaseOperations as Operations\n"
        "from django.db.models import Sum\n\n"
        "operations = Operations(connection)\n"
        "expression = Sum('price')\n"
        "operations.check_aggregate_support(expression)\n"
        "operations.check_expression_support(expression)\n"
    ),
    "bound_redirect_test.py": (
        "from django.test import TestCase as DjangoTestCase\n\n"
        "class ProfileRedirectTests(DjangoTestCase):\n"
        "    def test_redirect_when_logged_out(self):\n"
        "        response = self.client.get('/profile/')\n"
        "        self.assertRedirects(response, '/login/', host='testserver')\n"
        "        self.assertRedirects(response, '/login/')\n"
    ),
    "guarded_legacy.py": (
        "import django as framework\n"
        "from django.dispatch import Signal\n\n"
        "changed = Signal()\n"
        "if framework.VERSION < (2, 0):\n"
        "    from django.forms.extras import SelectDateWidget\n"
        "    changed.disconnect(dispatch_uid='observed', weak=False)\n"
        "else:\n"
        "    from django.forms.widgets import SelectDateWidget\n"
        "    changed.disconnect(dispatch_uid='observed')\n"
    ),
    "unrelated_apis.py": (
        "from django.forms import SelectDateWidget\n"
        "from django.forms.widgets import SelectDateWidget as DateWidget\n"
        "from project.forms import extras\n\n"
        "class Library:\n"
        "    def assignment_tag(self, value):\n"
        "        return value\n\n"
        "class Signal:\n"
        "    def disconnect(self, *, weak=False):\n"
        "        return weak\n\n"
        "class Operations:\n"
        "    def check_aggregate_support(self, expression):\n"
        "        return expression is not None\n\n"
        "class RedirectTest:\n"
        "    def assertRedirects(self, *, host):\n"
        "        return host\n\n"
        "Library().assignment_tag('value')\n"
        "Signal().disconnect(weak=True)\n"
        "Operations().check_aggregate_support('total')\n"
        "RedirectTest().assertRedirects(host='example.com')\n"
    ),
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
    run = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--static-only", "--report-json", report],
        cwd=repo,
        capture_output=True,
        env=dict(os.environ, AUTOREVIEW_FIXTURE_RULE_IDS=RULE,
                 XDG_CACHE_HOME=str(output / "cache")),
    )
    assert report.is_file(), run.stderr.decode()
    data = json.loads(report.read_bytes())
    assert data["target"]["commits"]["head"] == head
    assert run.returncode == 0 and not data.get("analysisCoverage"), (
        run.returncode, data.get("analysisCoverage"), run.stderr.decode()
    )
    observed = {}
    for finding in data["findings"]:
        if finding["source"].get("ruleId") == RULE:
            loc = finding["location"]
            observed.setdefault(loc["path"], []).append(loc["range"]["startLine"])
    for lines in observed.values():
        lines.sort()
    return observed


def main():
    cli, upstream = (Path(arg).resolve(strict=True) for arg in sys.argv[1:3])
    django_2_0_hits = {
        "pinned_compatibility.py": [15, 18, 21, 24, 27, 30, 33, 36],
        "bound_template_library.py": [6, 11],
        "bound_signal.py": [7],
        "bound_database_operations.py": [7],
        "bound_redirect_test.py": [6],
    }
    cases = []
    with tempfile.TemporaryDirectory(prefix="autoreview-django-compatibility-") as directory:
        output = Path(directory)
        repo = output / "repo"
        repo.mkdir()
        git(repo, "init", "-q")
        base = commit(repo, "Empty fixture base")
        (repo / "pinned_compatibility.py").write_bytes(git(upstream, "show", f"{PIN}:{UPSTREAM}"))
        for path, source in SUPPLEMENTAL.items():
            (repo / path).write_text(source, encoding="utf-8")
        config = repo / ".autoreview/config.yaml"
        config.parent.mkdir()
        for version, expected in ((None, {}), ("1.11", {}), ("2.0", django_2_0_hits)):
            config.write_text(
                f"artifactChecks:\n  djangoMinimumVersion: '{version}'\n" if version else "{}\n",
                encoding="utf-8",
            )
            head = commit(repo, f"Replay with Django minimum {version or 'unset'}")
            observed = observe(cli, repo, output, base, head)
            assert observed == expected, (version, observed, expected)
            cases.append({
                "django_minimum_version": version,
                "fixture_commit": head,
                "exact_native_hits": observed,
            })
    with cli.open("rb") as binary:
        cli_digest = hashlib.file_digest(binary, "sha256").hexdigest()
    print(json.dumps({
        "semgrep_pin": PIN,
        "detector_commit": sys.argv[3],
        "cli_sha256": cli_digest,
        "rule_id": RULE,
        "upstream_path": UPSTREAM,
        "fixture_notes": [
            "The pinned source is replayed without editing its bytes.",
            ("Pinned disconnect and aggregate calls use invalid member import paths. "
             "The supplemental cases use Django's real Signal and Operations imports."),
            ("Pinned redirect and assignment-tag calls lack a proven Django receiver. "
             "The supplemental cases use an imported Django TestCase and libraries."),
            "A bound django.VERSION check for pre-2.0 protects a legacy import and call.",
        ],
        "cases": cases,
    }, indent=2))


if __name__ == "__main__":
    main()
