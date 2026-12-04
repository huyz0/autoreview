"""Replay scoped Terraform S3 Object Lock and independent S3 versioning evidence."""

import argparse
from collections import defaultdict
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "azure-flexible-db"))
from replay import PIN, commit, digest, git, write  # noqa: E402

CHECKOUT = "ab903af73dfac592379701712589822641fc90e0"
ARCHIVE = "50b0036dbfa8da238c50aed650d98705dc0b58ab"
CLI_SHA = "8addae111c2005515bb9e1d068fa4ae5513fb940b1ad6e314da27bf03ce12c37"
RULE = "terraform-aws-s3-bucket-object-lock-required"
NEIGHBOR = "terraform-aws-s3-bucket-versioning-not-enabled"
UPSTREAM = "aws-s3-object-lock-not-enabled"
S3 = "aws_s3_bucket"
STANDALONE = "aws_s3_bucket_object_lock_configuration"
TARGET = "aws_s3_bucket.fixture.id"
VARS = '''variable "lock_enabled" { type = bool }
variable "bucket_name" { type = string }
variable "external_bucket" { type = string }
'''


def bucket(lock=None, *, label="fixture", name=None, extra=""):
    name = name or f'"review-lock-{label}-fixture"'
    enabled = "" if lock is None else f"  object_lock_enabled = {lock}\n"
    return f'resource "{S3}" "{label}" {{\n  bucket = {name}\n{enabled}{extra}}}\n'


def bucket_json(lock=None, *, state=True, lifecycle=None):
    body = {"bucket": "review-lock-json-fixture"}
    if state:
        body["object_lock_enabled"] = lock
    if lifecycle is not None:
        body["lifecycle"] = lifecycle
    return json.dumps({"resource": {S3: {"fixture": body}}}, indent=2) + "\n"


def versioning(target=TARGET, status="Enabled", name="enabled"):
    return f'''resource "aws_s3_bucket_versioning" "{name}" {{
  bucket = {target}
  versioning_configuration {{
    status = "{status}"
  }}
}}
'''


def lock(target=TARGET, *, name="config", enabled=None, retention=False, depends=False, extra=""):
    option = "" if enabled is None else f"  object_lock_enabled = {enabled}\n"
    dependency = "  depends_on = [aws_s3_bucket_versioning.enabled]\n" if depends else ""
    retained = '''  rule {
    default_retention {
      mode = "COMPLIANCE"
      days = 30
    }
  }
''' if retention else ""
    return f'resource "{STANDALONE}" "{name}" {{\n  bucket = {target}\n{option}{dependency}{retained}{extra}}}\n'


def lock_json(*, retention=False):
    body = {"bucket": "\x24{" + TARGET + "}", "depends_on": ["aws_s3_bucket_versioning.enabled"]}
    if retention:
        body["rule"] = [{"default_retention": [{"mode": "GOVERNANCE", "days": 30}]}]
    return json.dumps({"resource": {STANDALONE: {"config": body}}}, indent=2) + "\n"


def controls():
    off = bucket("false")
    on = bucket("true")
    attached = {"bucket.tf": bucket(), "versioning.tf": versioning(), "lock.tf": lock(depends=True)}
    other = "aws_s3_bucket.other.bucket"
    fields = {
        "explicit-false": {"bucket.tf": off},
        "explicit-false-json": {"bucket.tf.json": bucket_json(False)},
        "explicit-false-versioning-enabled": {"bucket.tf": off, "versioning.tf": versioning()},
        "explicit-false-different-owner": {"bucket.tf": off, "other.tf": bucket("true", label="other"),
            "lock.tf": lock(other, retention=True)},
        "explicit-false-other-module": {"bucket.tf": off,
            "separate/bucket.tf": bucket("true", name='"review-lock-separate-fixture"'),
            "separate/lock.tf": lock(retention=True)},
        "explicit-false-tags-delegated": {"bucket.tf": bucket("false",
            extra="  lifecycle { ignore_changes = [tags] }\n")},
        "true-capability-only": {"bucket.tf": on},
        "true-and-distinct-retention": {"bucket.tf": on, "configuration.tf": lock(retention=True)},
        "omitted": {"bucket.tf": bucket()},
        "null": {"bucket.tf": bucket("null")},
        "explicit-null-json": {"bucket.tf.json": bucket_json(None)},
        "computed": {"bucket.tf": bucket("var.lock_enabled")},
        "counted": {"bucket.tf": bucket("false", extra="  count = 1\n")},
        "matrix": {"bucket.tf": bucket("false", extra='  for_each = toset(["example"])\n')},
        "lifecycle-delegated": {"bucket.tf": bucket("false",
            extra="  lifecycle { ignore_changes = [object_lock_enabled] }\n")},
        "lifecycle-ignore-all": {"bucket.tf": bucket("false", extra="  lifecycle { ignore_changes = all }\n")},
        "lifecycle-json-delegated": {"bucket.tf.json": bucket_json(False,
            lifecycle={"ignore_changes": ["object_lock_enabled"]})},
        "legacy-inline-enabled": {"bucket.tf": bucket(
            extra='  object_lock_configuration { object_lock_enabled = "Enabled" }\n')},
        "legacy-inline-disabled": {"bucket.tf": bucket(
            extra='  object_lock_configuration { object_lock_enabled = "Disabled" }\n')},
        "legacy-attribute-disabled": {"bucket.tf": bucket(
            extra='  object_lock_configuration = { object_lock_enabled = "Disabled" }\n')},
        "linked-default-enable": attached,
        "linked-explicit-enable": {**attached, "lock.tf": lock(enabled='"Enabled"', depends=True)},
        "linked-default-retention": {**attached, "lock.tf": lock(retention=True, depends=True)},
        "linked-json-enable": {"bucket.tf": bucket(), "versioning.tf": versioning(), "lock.tf.json": lock_json()},
        "linked-explicit-false-conflict": {**attached, "bucket.tf": off},
        "linked-explicit-false-json-conflict": {"bucket.tf": off,
            "versioning.tf": versioning(), "lock.tf.json": lock_json(retention=True)},
        "linked-bare-resource-bucket-name": {**attached, "bucket.tf": off,
            "lock.tf": lock("aws_s3_bucket.fixture.bucket", depends=True)},
        "linked-literal-bucket-name": {**attached, "bucket.tf": off,
            "lock.tf": lock('"review-lock-fixture-fixture"', depends=True)},
        "duplicate-linked-writers": {**attached, "bucket.tf": off,
            "other.tf": lock(name="second", retention=True, depends=True)},
        "duplicate-bucket-address": {"bucket.tf": off, "other.tf": bucket("true")},
        "controlled-external": {"bucket.tf": off, "lock.tf": lock("var.external_bucket")},
        "external-data-source": {"bucket.tf": off,
            "lock.tf": 'data "aws_s3_bucket" "external" { bucket = var.external_bucket }\n' +
            lock("data.aws_s3_bucket.external.id")},
        "computed-owner-data": {"bucket.tf": bucket("false", name="var.bucket_name"),
            "lock.tf": lock('"external-owner-fixture"')},
        "counted-writer": {**attached, "bucket.tf": off,
            "lock.tf": lock(depends=True, extra="  count = var.lock_enabled ? 1 : 0\n")},
        "computed-enable": {**attached, "bucket.tf": off,
            "lock.tf": lock(enabled="var.external_bucket", depends=True)},
        "object-lock-override": {"bucket.tf": off, "bucket_override.tf": on},
        "directory-bucket": {"bucket.tf": '''resource "aws_s3_directory_bucket" "fixture" {
  bucket = "review-lock-directory--usw2-az1--x-s3"
  location {
    name = "usw2-az1"
    type = "AvailabilityZone"
  }
}
'''},
        "versioning-calibration": {"bucket.tf": bucket(), "versioning.tf": versioning(status="Suspended")},
    }
    positives = {
        "explicit-false", "explicit-false-json", "explicit-false-versioning-enabled",
        "explicit-false-different-owner", "explicit-false-other-module", "explicit-false-tags-delegated",
    }
    return fields, positives


def line_for(contents, target):
    lines = [i for i, line in enumerate(contents.splitlines(), 1) if target in line]
    assert len(lines) == 1, target
    return lines[0]


def stage(repo, upstream):
    source = f"terraform/aws/best-practice/{UPSTREAM}"
    definition = git(upstream, "show", f"{PIN}:{source}.yaml")
    fixture = git(upstream, "show", f"{PIN}:{source}.tf")
    assert re.search(rb"\bid:\s*" + UPSTREAM.encode(), definition)
    assert tuple(i + 1 for i, line in enumerate(fixture.decode().splitlines(), 1)
                 if line == f"# ruleid: {UPSTREAM}") == (23, 32)
    pin_path = "pinned/object-lock/main.tf"
    write(repo, pin_path, fixture)
    pin = {"path": f"{source}.yaml", "fixture": f"{source}.tf", "id": UPSTREAM,
           "definition_sha256": digest(definition), "fixture_sha256": digest(fixture),
           "positive": [23, 32], "clean": [3, 12], "unannotated_default": 43, "replay_path": pin_path}
    matrix, positive = controls()
    expected, related, hashes = {}, {}, {}
    for scope in ("prod", "dev"):
        for label, files in matrix.items():
            folder = f"{scope}/{label}"
            write(repo, f"{folder}/variables.tf", VARS.encode())
            for filename, content in files.items():
                path = f"{folder}/{filename}"
                data = content.encode()
                write(repo, path, data)
                hashes[path] = digest(data)
                if scope == "prod" and label in positive and filename in ("bucket.tf", "bucket.tf.json"):
                    target = 'object_lock_enabled = false' if filename == "bucket.tf" else '"object_lock_enabled": false'
                    expected[path] = [line_for(content, target)]
                    related[path] = 1 if filename == "bucket.tf" else line_for(content, '"fixture":')
    calibration = {f"{scope}/versioning-calibration/versioning.tf": [4] for scope in ("prod", "dev")}
    return pin, hashes, expected, related, calibration


def settings(paths=None, kinds=(S3,), versioning_required=False):
    configured = {}
    if paths:
        configured["terraformPolicies"] = {"awsS3ObjectLock": [{"paths": paths, "resourceTypes": list(kinds)}]}
    if versioning_required:
        configured["terraformS3VersioningRequired"] = True
    return {"artifactChecks": configured}


def check(cli, repo, output, base, label, config, expected, related, neighbor, selector=RULE):
    write(repo, ".autoreview/config.yaml", (json.dumps(config) + "\n").encode())
    head = commit(repo, label)
    target = output / "report.json"
    target.unlink(missing_ok=True)
    env = dict(os.environ, XDG_CACHE_HOME=str(output / "cache"))
    env.pop("AUTOREVIEW_FIXTURE_RULE_IDS", None)
    if selector:
        env["AUTOREVIEW_FIXTURE_RULE_IDS"] = selector
    execution = subprocess.run([cli, "diff", "--base", base, "--head", head, "--expected-head", head,
                                "--static-only", "--report-json", target],
                               cwd=repo, env=env, capture_output=True, timeout=45)
    assert target.is_file() and execution.returncode in (0, 1), (label, execution.returncode)
    report = json.loads(target.read_bytes())
    assert report["target"]["commits"] == {"base": base, "head": head}
    assert not report.get("analysisCoverage"), (label, report.get("analysisCoverage"))
    hits = defaultdict(lambda: defaultdict(list))
    declarations = {}
    for finding in report["findings"]:
        rule = finding["source"].get("ruleId", "unknown")
        loc = finding["location"]
        path = loc["path"]
        hits[rule][path].append(loc["range"]["startLine"])
        if rule == RULE:
            evidence = finding.get("relatedLocations") or []
            lines = sorted({site["range"]["startLine"] for site in evidence if site["path"] == path})
            assert related[path] in lines, (label, path, lines)
            declarations[path] = lines
    assert hits.get(RULE, {}) == expected, (label, hits.get(RULE, {}), expected)
    assert hits.get(NEIGHBOR, {}) == neighbor, (label, hits.get(NEIGHBOR, {}), neighbor)
    return {"label": label, "selector": selector, "fixture_base": base, "fixture_head": head,
            "coverage_skips": [], "exact_lock": hits.get(RULE, {}), "bucket_evidence": declarations,
            "exact_versioning": hits.get(NEIGHBOR, {}), "other_ids": sorted(set(hits) - {RULE, NEIGHBOR})}


def unchanged(cli, output, candidate):
    files, _ = controls()
    records = []
    for case, fixture, wanted in (
        ("unchanged linked writer", "linked-explicit-false-conflict", False),
        ("unchanged JSON writer", "linked-explicit-false-json-conflict", False),
        ("unchanged unrelated writer", "explicit-false-different-owner", True),
        ("unchanged potentially linked", "controlled-external", False),
        ("unchanged override", "object-lock-override", False),
    ):
        sandbox = Path(tempfile.mkdtemp(prefix="s3-lock-ownership-", dir=output))
        git(sandbox, "init", "-q")
        config = settings(["bucket.tf"])
        if not candidate:
            config = settings()
        write(sandbox, ".autoreview/config.yaml", json.dumps(config).encode())
        for name, body in files[fixture].items():
            write(sandbox, name, body.encode())
        write(sandbox, "variables.tf", VARS.encode())
        base = commit(sandbox, "Already managed sibling configuration")
        updated = files[fixture]["bucket.tf"].removesuffix("}\n")
        write(sandbox, "bucket.tf", (updated + '  tags = { audit = "changed" }\n}\n').encode())
        expected = {"bucket.tf": [3]} if wanted else {}
        record = check(cli, sandbox, output, base, case, config, expected if candidate else {},
                       {"bucket.tf": 1}, {})
        record["proposed_lock_spans"] = expected
        records.append(record)
    return records


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("upstream", type=Path)
    parser.add_argument("checkout", type=Path)
    parser.add_argument("--checkpoint", default=CHECKOUT)
    parser.add_argument("--candidate", action="store_true")
    parser.add_argument("--receipt", type=Path, required=True)
    args = parser.parse_args()
    cli = args.cli.resolve(strict=True)
    cli_digest = digest(cli.read_bytes())
    assert git(args.checkout, "rev-parse", "HEAD").decode().strip() == args.checkpoint
    assert git(args.upstream, "rev-parse", PIN).decode().strip() == PIN
    if not args.candidate:
        assert cli_digest == CLI_SHA
    with tempfile.TemporaryDirectory(prefix="s3-object-lock-static-") as folder:
        output = Path(folder)
        repo = output / "fixtures"
        repo.mkdir()
        git(repo, "init", "-q")
        base = commit(repo, "Empty control tree")
        pin, files, proposed, related, calibration = stage(repo, args.upstream)
        enabled = ["pinned/**", "prod/*/bucket.tf", "prod/*/bucket.tf.json"]
        checks = [
            ("all static rules, policies off", settings(), {}, {}, None),
            ("exact S3 versioning policy on", settings(versioning_required=True), {}, calibration, NEIGHBOR),
        ]
        if args.candidate:
            checks.extend([
                ("owner path selected", settings(enabled), proposed, {}, RULE),
                ("owner path and independent versioning selected", settings(enabled, versioning_required=True),
                 proposed, calibration, RULE),
                ("lock policy off", settings(), {}, {}, RULE),
                ("owner kind excluded", settings(enabled, ("aws_s3_directory_bucket",)), {}, {}, RULE),
                ("only standalone lock config path selected", settings(["prod/**/lock.tf"]), {}, {}, RULE),
                ("owner path excluded", settings(["excluded/**"]), {}, {}, RULE),
            ])
        records = [check(cli, repo, output, base, name, config, wanted, related, neighbor, selector)
                   for name, config, wanted, neighbor, selector in checks]
        records.extend(unchanged(cli, output, args.candidate))
    receipt = {"source_checkout": args.checkpoint, "cli_archive": ARCHIVE, "cli_sha256": cli_digest,
               "mode": "candidate" if args.candidate else "archived baseline", "semgrep_pin": PIN,
               "pin": pin, "control_file_digests": files, "proposed_lock_spans": proposed,
               "proposed_bucket_evidence_lines": related, "runs": records}
    args.receipt.write_text(json.dumps(receipt, indent=2) + "\n")


if __name__ == "__main__":
    main()
