"""Run exact Django translation and adjacent existing rules against source-only fixtures."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
ARCHIVE = "862a464606e63e1b7afa9a7653d0f2882ae0f430"
ARCHIVE_HASH = "e9fc3d9399442e7ac5910b8e27ffe082352e01f57761c13e50a82983fc90f40a"
STEMS = ("template-translate-as-no-escape", "template-blocktranslate-no-escape")
RULE_ID = "django-template-translation-attribute-unescaped"
NATIVE = {
    RULE_ID,
    "django-template-autoescape-block-disabled",
    "django-template-debug-tag",
    "django-template-safeseq-join",
    "django-template-post-form-without-csrf-token",
    "html-template-unquoted-dynamic-attribute",
    "html-template-direct-dynamic-href",
}

MANAGE = """import os
import sys

from django.core.management import execute_from_command_line

if __name__ == "__main__":
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "settings")
    execute_from_command_line(sys.argv)
"""

SETTINGS = """from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
LANGUAGE_CODE = "fr"
USE_I18N = True
LOCALE_PATHS = [BASE_DIR / "locale"]
TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [BASE_DIR / "templates"],
        "OPTIONS": {"libraries": {"custom_labels": "templatetags.custom_labels"}},
    },
]
"""

SOURCES = {
    "site/manage.py": MANAGE,
    "site/settings.py": SETTINGS,
    "site/locale/fr/LC_MESSAGES/django.po": """msgid ""
msgstr ""
"Language: fr\\n"
"Content-Type: text/plain; charset=UTF-8\\n"

msgid "Account preferences"
msgstr "Préférences du compte"

msgctxt "account action"
msgid "Account details"
msgstr "Renseignements sur le compte"

msgid "Search help"
msgstr "Aide à la recherche"

msgid "Session details"
msgstr "Informations de session"
""",
    "site/templatetags/__init__.py": "",
    "site/templatetags/custom_labels.py": """from django.template import Library

register = Library()

@register.simple_tag(name="translate")
def custom_translate(label):
    return str(label)
""",
    "site/templates/plain_attributes.html": """{% load i18n %}
{% translate "Account preferences" as label %}
<button type="button" title="{{ label }}">Account</button>
{% trans "Account details" as caption context "account action" %}
<button type="button" aria-label="{{ caption }}">Info</button>
{% translate "Search help" as hint %}
<input type="search" placeholder='{{ hint|escape }}'>
<div title="{% blocktranslate %}Session details{% endblocktranslate %}">Session</div>
{% translate "Search" as protected_label %}
<button title="{{ protected_label|force_escape }}">Search</button>
{% trans "Look up" as protected_caption %}
<button title="{% filter force_escape %}{{ protected_caption }}{% endfilter %}">Lookup</button>
<div title="{% filter force_escape %}{% blocktrans %}Session details{% endblocktrans %}{% endfilter %}">Session</div>
{% translate "Untouched caption" noop as literal_label %}
<button title="{{ literal_label }}">Local fallback</button>
{% translate "Intentionally styled heading" as rich_label %}
<h2>{{ rich_label }}</h2>
{% blocktranslate %}Approved editorial heading{% endblocktranslate %}
""",
    "site/templates/lexical_boundaries.html": """{% load i18n %}
{% translate "Outer caption" as label %}
{% with label="Local caption" %}
<button title="{{ label }}">Local</button>
{% endwith %}
<button title="{{ label }}">Outer</button>
{% if show_label %}
    {% translate "Branch caption" as branch_caption %}
{% endif %}
<button title="{{ branch_caption }}">Conditional origin</button>
{% translate recorded_name as dynamic_label %}
<button title="{{ dynamic_label }}">Dynamic source</button>
{% comment %}
{% translate "Commented caption" as hidden %}
<button title="{{ hidden }}">Commented</button>
{% endcomment %}
{% verbatim %}
{% translate "Literal example" as example %}
<button title="{{ example }}">Documentation</button>
{% endverbatim %}
""",
    "site/templates/custom_tag.html": """{% load i18n %}
{% load translate from custom_labels %}
{% translate "Custom label" as label %}
<button title="{{ label }}">Custom</button>
""",
    "site/templates/missing_library.html": """{% translate "No stock tag proof" as label %}
<button title="{{ label }}">Catalog unsure</button>
""",
    "site/templates/native_comparators.html": """{% load i18n %}
{% translate "Vehicle details" as label %}
{% autoescape off %}
<button title="{{ label }}">Details</button>
{% endautoescape %}
<p>{{ curated_items|safeseq|join:", " }}</p>
<p>{{ plain_items|escapeseq|join:", " }}</p>
{% debug %}
""",
    "unbound/templates/plain.html": """{% load i18n %}
{% translate "Catalog label" as label %}
<button title="{{ label }}">Unknown engine</button>
{% autoescape off %}{{ also_unbound }}{% endautoescape %}
""",
}

EXPECTED = [
    ["django-template-autoescape-block-disabled", "site/templates/native_comparators.html", 3,
     [["site/templates/native_comparators.html", 4]]],
    ["django-template-debug-tag", "site/templates/native_comparators.html", 8, []],
    ["django-template-safeseq-join", "site/templates/native_comparators.html", 6, []],
]


def extend_sources():
    for name in ("plain_attributes", "lexical_boundaries", "custom_tag", "missing_library"):
        original = f"site/templates/{name}.html"
        SOURCES[f"site/templates/{name}.django"] = SOURCES[original]
    SOURCES["site/templates/attribute_boundaries.djhtml"] = """{% load i18n %}
{% translate "Page description" as label %}
<div title="{{ label }}" TITLE="Visible">Duplicate attribute</div>
<template><button title="{{ label }}">Inert fragment</button></template>
<div data-title="{{ label }}">Custom data</div>
<a href="{{ label }}">URL interpolation</a>
<div title={{ label }}>Unquoted</div>
<{{ label }} title="{{ label }}">Unresolved element</{{ label }}>
<img alt="Label: {{ label }}" src="/logo.png">
{% load translate from custom_labels %}
{% translate "Custom label" as label %}
<button title="{{ label }}">Custom</button>
"""


def git(repo, *args):
    return subprocess.run(
        ["git", "-C", repo, "-c", "user.name=Fixture Replay",
         "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false",
         "-c", "maintenance.auto=false", "-c", "gc.auto=0", *args],
        capture_output=True, check=True, timeout=15,
    ).stdout


def write(repo, path, content):
    destination = repo / path
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(content.encode() if isinstance(content, str) else content)


def commit(repo, message):
    git(repo, "add", "--all")
    git(repo, "commit", "-qm", message)
    return git(repo, "rev-parse", "HEAD").decode().strip()


def load_pins(repo, upstream):
    pins = {}
    for stem in STEMS:
        base = f"python/django/security/audit/xss/{stem}"
        definition = git(upstream, "show", f"{PIN}:{base}.yaml")
        source = git(upstream, "show", f"{PIN}:{base}.html")
        assert re.findall(rb"^- id: (.+)$", definition, re.MULTILINE) == [stem.encode()]
        path = f"site/templates/pinned/{stem}.html"
        write(repo, path, source)
        markers = {"ruleid": [], "ok": []}
        for index, line in enumerate(source.decode().splitlines(), 1):
            marker = re.fullmatch(rf"\s*<!-- (ruleid|ok): {stem} -->\s*", line)
            if marker:
                markers[marker[1]].append(index + 1)
        pins[stem] = {
            "definition": f"{base}.yaml", "source": f"{base}.html", "path": path,
            "definition_sha256": sha256(definition).hexdigest(),
            "source_sha256": sha256(source).hexdigest(), "markers": markers,
        }
    return pins


def replay(cli, repo, receipt, base, head, candidate):
    env = dict(os.environ, AUTOREVIEW_FIXTURE_RULE_IDS=",".join(sorted(NATIVE)),
               XDG_CACHE_HOME=str(receipt.parent / "cache"))
    process = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--static-only", "--report-json", receipt],
        cwd=repo, capture_output=True, env=env, timeout=60,
    )
    assert receipt.is_file(), process.stderr.decode()
    result = json.loads(receipt.read_bytes())
    assert result["target"]["commits"] == {"base": base, "head": head}
    assert process.returncode == 0, (result.get("analysisCoverage"), process.stderr.decode())
    rows = []
    for finding in result["findings"]:
        rule = finding["source"].get("ruleId")
        if rule not in NATIVE:
            continue
        loc = finding["location"]
        rows.append([rule, loc["path"], loc["range"]["startLine"], sorted(
            [item["path"], item["range"]["startLine"]] for item in finding.get("relatedLocations") or []
        )])
    expected = list(EXPECTED)
    if candidate:
        for name, matches in {
            "plain_attributes.django": [(3, 2), (5, 4), (7, 6), (8, None)],
            "lexical_boundaries.django": [(6, 2)],
            "attribute_boundaries.djhtml": [(9, 2)],
        }.items():
            path = f"site/templates/{name}"
            expected.extend([RULE_ID, path, at, [[path, origin]] if origin else []]
                            for at, origin in matches)
    assert sorted(rows) == sorted(expected), rows
    return sorted(rows), result.get("analysisCoverage", [])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("upstream", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("--candidate-sha")
    args = parser.parse_args()
    assert git(args.upstream, "rev-parse", "HEAD").decode().strip() == PIN
    extend_sources()
    cli_hash = sha256(args.cli.read_bytes()).hexdigest()
    if not args.candidate_sha:
        assert cli_hash == ARCHIVE_HASH, cli_hash
    with tempfile.TemporaryDirectory(prefix="autoreview-django-translation-") as directory:
        stage = Path(directory)
        repo = stage / "repo"
        repo.mkdir()
        git(repo, "init", "-q")
        write(repo, "README.md", "Static Django translation fixture matrix\n")
        base = commit(repo, "Fixture baseline")
        pins = load_pins(repo, args.upstream)
        for path, content in SOURCES.items():
            write(repo, path, content)
        head = commit(repo, "Pinned sources and confirmed Django translation contexts")
        rows, skips = replay(args.cli, repo, stage / "receipt.json", base, head, bool(args.candidate_sha))
        print(json.dumps({"cli_commit": args.candidate_sha or ARCHIVE, "cli_hash": cli_hash, "semgrep_pin": PIN,
                          "base": base, "head": head, "pins": pins,
                          "authored_hashes": {p: sha256(s.encode()).hexdigest() for p, s in SOURCES.items()},
                          "exact_findings": rows, "analysis_coverage": skips}, indent=2))


if __name__ == "__main__":
    main()
