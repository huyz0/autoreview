"""Stage and replay pinned Django model field and relation policies."""

import argparse
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
BASELINE = "d6f56688f0749a4bf75d451e0c31078cba191b82"
NON_TEXT = "django-nontext-blank-field-needs-null"
CHAR = "django-blank-unique-charfield-needs-null"
TEXT = "django-blank-unique-textfield-needs-null"
REDUNDANT = "django-string-field-redundant-null"
FOREIGN_ID = "django-read-foreign-key-id-directly"
MONEY = "django-money-field-requires-decimal"
IDS = (NON_TEXT, CHAR, TEXT, REDUNDANT, FOREIGN_ID, MONEY)
NON_TEXT_SETTING = "djangoNullableNontextBlankFields"
TEXT_SETTING = "djangoNullableBlankUniqueTextFields"
REDUNDANT_SETTING = "djangoStringFieldNullPolicy"
MONEY_SETTING = "djangoDecimalMoneyFields"
CORRECTNESS = "python/django/correctness"
PERFORMANCE = "python/django/performance"
FIELDS = "controls/model_fields.py"
RELATION = "controls/model_relations.py"
CROSS_RELATION = "shop/views.py"

# Compare original positive and clean marks even where their semantic claims differ.
MAPPINGS = (
    (f"{CORRECTNESS}/nontext-field-must-set-null-true.yaml", "nontext-field-must-set-null-true",
     [NON_TEXT], [("nontext-field-must-set-null-true", [33], [9,13,15,17,19,21,23,25,27,29,31,38,49,56])]),
    (f"{CORRECTNESS}/string-field-null-checks.yaml", "string-field-must-set-null-true",
     [CHAR, TEXT], [("string-field-null-checks", [10,16], [22,29,38]),
                    ("string-field-null-checks-import", [10,16], [6,22,29,38])]),
    (f"{CORRECTNESS}/use-decimalfield-for-money.yaml", "use-decimalfield-for-money",
     [MONEY], [("use-decimalfield-for-money", [12,17], [10])]),
    (f"{PERFORMANCE}/access-foreign-keys.yaml", "access-foreign-keys",
     [FOREIGN_ID], [("access-foreign-keys", [12], [7,18])]),
    (f"{CORRECTNESS}/string-field-null-checks.yaml", "no-null-string-field",
     [REDUNDANT], [("string-field-null-checks", [6], [])]),
)

CONTROLS = {
    FIELDS: """from django.db import models as orm
from django.db.models import FloatField as RealFloat

class Invoice(orm.Model):
    due_days = orm.PositiveIntegerField(blank=True)
    past_due_days = orm.PositiveIntegerField(blank=True, null=True)
    retry_count = orm.PositiveIntegerField(blank=True, default=0)
    bookkeeping_total = RealFloat()
    settled_total = orm.DecimalField(max_digits=12, decimal_places=2)
    telemetry_amount = orm.FloatField()
    superseded_total = orm.FloatField()
    superseded_total = orm.DecimalField(max_digits=12, decimal_places=2)
    sample_label = orm.CharField(max_length=40, blank=True, unique=True)
    optional_ref = orm.CharField(max_length=64, blank=True, unique=True, null=True)
    note = orm.TextField(unique=True, blank=True)
    description = orm.TextField(null=True)
    computed_missing = orm.IntegerField(blank=True)

    def clean(self):
        if self.computed_missing is None:
            self.computed_missing = 0

class Draft(orm.Model):
    bookkeeping_total = RealFloat()

    class Meta:
        abstract = True

class Historical(orm.Model):
    bookkeeping_total = RealFloat()

    class Meta:
        managed = False

class MockConverter:
    bookkeeping_total = RealFloat()

class VendorInvoice(orm.Model):
    optional_ref = orm.CharField(max_length=64, blank=True, unique=True)

    class Meta:
        required_db_vendor = "oracle"
""",
    "outside/models.py": """from django.db import models as orm

class Invoice(orm.Model):
    bookkeeping_total = orm.FloatField()
""",
    RELATION: """from django.db import models as orm

class Customer(orm.Model):
    code = orm.CharField(max_length=40, unique=True)

class Shipment(orm.Model):
    customer = orm.ForeignKey(Customer, on_delete=orm.PROTECT)
    optional_customer = orm.ForeignKey(Customer, on_delete=orm.PROTECT, null=True, related_name="+")
    customer_by_code = orm.ForeignKey(Customer, on_delete=orm.PROTECT, to_field="code", related_name="+")

def inline(order):
    return Shipment.objects.get(pk=order).customer.id

def adjacent(order):
    row = Shipment.objects.get(pk=order)
    return row.customer.id

def already_direct(order):
    return Shipment.objects.get(pk=order).customer_id

def cached(order):
    row = Shipment.objects.select_related("customer").get(pk=order)
    return row.customer.id

def cached_earlier(order):
    row = Shipment.objects.get(pk=order)
    print(row.customer.code)
    return row.customer.id

def conditional():
    return Shipment.objects.get(pk=7).optional_customer.id

def alternate_key(order):
    return Shipment.objects.get(pk=order).customer_by_code.id
""",
    "shop/__init__.py": "",
    "shop/models.py": """from django.db import models

class Account(models.Model):
    title = models.CharField(max_length=90)

class Purchase(models.Model):
    account = models.ForeignKey(Account, on_delete=models.PROTECT)
""",
    CROSS_RELATION: """from .models import Purchase as Order

def fresh_identifier(order):
    return Order.objects.get(pk=order).account.id

def cached_identifier(order):
    return Order.objects.select_related("account").get(pk=order).account.id
""",
}

MONEY_CONFIG = [
    {"paths": ["pinned/use-decimalfield-for-money.py"],
     "models": {"Product": ["price", "old_price", "orignalPrice"]}},
    {"paths": [FIELDS], "models": {
        "Invoice": ["bookkeeping_total", "settled_total", "superseded_total"],
        "Draft": ["bookkeeping_total"], "Historical": ["bookkeeping_total"],
        "MockConverter": ["bookkeeping_total"],
    }},
]


def git(repo, *args):
    return subprocess.check_output(
        ["git", "-C", repo, "-c", "user.name=Fixture replay", "-c", "user.email=fixture@example.invalid",
         "-c", "commit.gpgsign=false", *args], stderr=subprocess.PIPE,
    )


def write(root, path, data):
    target = root / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)


def commit(repo, label):
    git(repo, "add", "--all")
    git(repo, "commit", "--allow-empty", "-qm", label)
    return git(repo, "rev-parse", "HEAD").decode().strip()


def marked(data, kind, rule):
    pattern = re.compile(rf"^\s*#\s*{kind}:\s*{re.escape(rule)}\s*$")
    return [i + 1 for i, line in enumerate(data.decode().splitlines(), 1) if pattern.fullmatch(line)]


def stage(repo, upstream):
    evidence = []
    for definition, upstream_id, native_ids, fixtures in MAPPINGS:
        rule = git(upstream, "show", f"{PIN}:{definition}")
        assert f"id: {upstream_id}".encode() in rule
        snapshots = []
        for name, positives, clean in fixtures:
            source = f"{Path(definition).parent.as_posix()}/{name}.py"
            data = git(upstream, "show", f"{PIN}:{source}")
            assert marked(data, "ruleid", upstream_id) == positives, (source, positives)
            assert marked(data, "ok", upstream_id) == clean, (source, clean)
            path = f"pinned/{name}.py"
            write(repo, path, data)
            snapshots.append(dict(path_at_pin=source, replay_path=path, sha256=sha256(data).hexdigest(),
                                  positives=positives, clean=clean))
        evidence.append(dict(upstream_path=definition, upstream_id=upstream_id, native_ids=native_ids,
                             definition_sha256=sha256(rule).hexdigest(), fixtures=snapshots))
    for fixture, source in CONTROLS.items():
        write(repo, fixture, source.encode())
    return evidence


def expected(settings, *, candidate=False):
    hits = {
        CHAR: {"pinned/string-field-null-checks.py": [10], FIELDS: [13]},
        FOREIGN_ID: {RELATION: [12,16]},
    }
    if settings.get(NON_TEXT_SETTING):
        hits[NON_TEXT] = {FIELDS: [5]}
        if not candidate:
            hits[NON_TEXT]["pinned/nontext-field-must-set-null-true.py"] = [33]
    if settings.get(TEXT_SETTING):
        hits[TEXT] = {"pinned/string-field-null-checks.py": [16],
                      "pinned/string-field-null-checks-import.py": [16], FIELDS: [15]}
    if settings.get(REDUNDANT_SETTING):
        hits[REDUNDANT] = {"pinned/string-field-null-checks.py": [6], FIELDS: [16]}
    if candidate:
        hits[FOREIGN_ID][CROSS_RELATION] = [4]
        if settings.get(MONEY_SETTING) == MONEY_CONFIG:
            hits[MONEY] = {"pinned/use-decimalfield-for-money.py": [12,17], FIELDS: [8]}
    return hits


def cases():
    yield "policy off", {}
    for key in (NON_TEXT_SETTING, TEXT_SETTING, REDUNDANT_SETTING):
        yield key, {key: True}
    yield "selected money fields", {MONEY_SETTING: MONEY_CONFIG}
    yield "nonmatching money scope", {MONEY_SETTING: [
        {"paths": ["unrelated/**/*.py"], "models": {"Invoice": ["bookkeeping_total"]}},
    ]}
    yield "combined checks", {
        NON_TEXT_SETTING: True, TEXT_SETTING: True, REDUNDANT_SETTING: True, MONEY_SETTING: MONEY_CONFIG,
    }


def replay(cli, repo, output, base, label, settings):
    write(repo, ".autoreview/config.yaml", json.dumps({"artifactChecks": settings}).encode())
    head = commit(repo, label)
    report_path = output / "report.json"
    report_path.unlink(missing_ok=True)
    result = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--aspects", "correctness,performance", "--static-only", "--report-json", report_path],
        cwd=repo, capture_output=True,
        env=dict(os.environ, AUTOREVIEW_FIXTURE_RULE_IDS=",".join(IDS), XDG_CACHE_HOME=str(output / "cache")),
    )
    assert report_path.is_file(), result.stderr.decode()
    report = json.loads(report_path.read_bytes())
    assert report["target"]["commits"]["head"] == head
    assert result.returncode == 0 and not report.get("analysisCoverage"), (
        result.returncode, report.get("analysisCoverage"), result.stderr.decode(),
    )
    hits = {}
    cross_file_related = []
    for finding in report["findings"]:
        rule = finding["source"].get("ruleId")
        if rule in IDS:
            location = finding["location"]
            path, line = location["path"], location["range"]["startLine"]
            hits.setdefault(rule, {}).setdefault(path, []).append(line)
            if rule == FOREIGN_ID and path == CROSS_RELATION:
                cross_file_related.extend(
                    [site["path"], site["range"]["startLine"]]
                    for site in finding.get("relatedLocations", [])
                    if site["path"] != path
                )
    for by_file in hits.values():
        for lines in by_file.values():
            lines.sort()
    return dict(case=label, fixture_commit=head, scopes=settings, exact_native_hits=hits,
                cross_file_related=sorted(cross_file_related))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("upstream", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("detector_commit")
    parser.add_argument("--candidate", action="store_true", help="require proposed candidate behavior")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="autoreview-django-models-") as tmp:
        output = Path(tmp)
        repo = output / "repo"
        repo.mkdir()
        git(repo, "init", "-q")
        base = commit(repo, "Empty base")
        mappings = stage(repo, args.upstream)
        results = []
        for label, settings in cases():
            case = replay(args.cli, repo, output, base, label, settings)
            want = expected(settings, candidate=args.candidate)
            assert case["exact_native_hits"] == want, (case, want)
            related = [["shop/models.py", 3], ["shop/models.py", 7]] if args.candidate else []
            assert case["cross_file_related"] == related, (case, related)
            case["proposed_candidate_hits"] = expected(settings, candidate=True)
            results.append(case)
    with args.cli.open("rb") as executable:
        cli_sha256 = file_digest(executable, "sha256").hexdigest()
    print(json.dumps(dict(semgrep_pin=PIN, compared_source_base=BASELINE,
                          detector_commit=args.detector_commit, cli_sha256=cli_sha256,
                          mappings=mappings, controls=list(CONTROLS), cases=results), indent=2))


if __name__ == "__main__":
    main()
