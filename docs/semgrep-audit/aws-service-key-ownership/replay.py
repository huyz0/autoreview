"""Replay explicit AWS encryption-key scope against pinned and authored sources."""

import argparse
from hashlib import sha256
import json
import re
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "azure-variable-account-encryption"))
from replay import PIN, commit, configure, git, run, write  # noqa: E402


RULE = "terraform-explicit-encryption-key-required"
PINS = {
    "aws-lambda-environment-unencrypted": (
        "aws_lambda_function", [],
    ),
    "aws-emr-encrypted-with-cmk": (
        "aws_emr_security_configuration", [5],
    ),
    "aws-opensearchserverless-encrypted-with-cmk": (
        "aws_opensearchserverless_security_policy", [6, 24],
    ),
}
CALIBRATION = "prod/calibration.tf"


def function(label, env, key="", lifecycle=""):
    return f'''resource "aws_lambda_function" "{label}" {{
  function_name = "audit-{label}"
  role          = data.aws_iam_role.fixture.arn
  runtime       = "python3.13"
  handler       = "handler.lambda_handler"
  filename      = "build.zip"
{env}{key}{lifecycle}}}
'''


def emr(label, config, lifecycle=""):
    return f'''resource "aws_emr_security_configuration" "{label}" {{
  name          = "audit-{label}"
  configuration = {config}
{lifecycle}}}
'''


def search(label, key, rules=None, kind="encryption"):
    if rules is None:
        rules = '[{ResourceType = "collection", Resource = ["collection/audit-*"]}]'
    return f'''resource "aws_opensearchserverless_security_policy" "{label}" {{
  name = "audit-{label}"
  type = "{kind}"
  policy = jsonencode({{
    Rules = {rules}
    {key}
  }})
}}
'''


def controls():
    environment = '  environment { variables = { LOG_LEVEL = var.log_level } }\n'
    aws_at_rest = """jsonencode({
    EncryptionConfiguration = {
      EnableAtRestEncryption = true
      AtRestEncryptionConfiguration = {
        S3EncryptionConfiguration = { EncryptionMode = "SSE-S3" }
        LocalDiskEncryptionConfiguration = { EncryptionKeyProviderType = "AwsKms", AwsKmsKey = var.key_arn }
      }
    }
  })"""
    return {
        "lambda-missing.tf": (function("missing", environment), [7]),
        "lambda-empty.tf": (function("empty", environment, '  kms_key_arn = ""\n'), [8]),
        "lambda-null.tf": (function("null", environment, "  kms_key_arn = null\n"), [8]),
        "lambda-customer.tf": (function("customer", environment, "  kms_key_arn = var.key_arn\n"), []),
        "lambda-unknown-env.tf": (function("unknown-env", "  environment { variables = var.environment }\n"), []),
        "lambda-empty-env.tf": (function("empty-env", "  environment { variables = {} }\n"), []),
        "lambda-no-env.tf": (function("no-env", "", '  kms_key_arn = ""\n'), []),
        "lambda-delegated.tf": (function("delegated", environment,
                                             lifecycle="  lifecycle { ignore_changes = [kms_key_arn] }\n"), []),
        "lambda-json.tf.json": (
            json.dumps({"resource": {"aws_lambda_function": {"json": {
                "function_name": "audit-json", "role": "${data.aws_iam_role.fixture.arn}",
                "runtime": "python3.13", "handler": "handler.lambda_handler", "filename": "build.zip",
                "environment": [{"variables": {"LOG_LEVEL": "${var.log_level}"}}],
            }}}}, indent=2) + "\n",
            [12],
        ),
        "emr-sse-s3.tf": (emr("sse-s3", aws_at_rest), [3]),
        "emr-sse-kms.tf": (emr("sse-kms", aws_at_rest.replace(
            'EncryptionMode = "SSE-S3"', 'EncryptionMode = "SSE-KMS", AwsKmsKey = var.key_arn')), []),
        "emr-unresolved.tf": (emr("unresolved", aws_at_rest.replace('"SSE-S3"', "var.mode")), []),
        "emr-inactive.tf": (emr("inactive", aws_at_rest.replace("= true", "= false")), []),
        "emr-delegated.tf": (emr("delegated", aws_at_rest,
                                     lifecycle="  lifecycle { ignore_changes = [configuration] }\n"), []),
        "search-aws.tf": (search("aws", "AWSOwnedKey = true"), [4]),
        "search-customer.tf": (search("customer", "AWSOwnedKey = false\n    KmsARN = var.key_arn"), []),
        "search-conflict.tf": (search("conflict", "AWSOwnedKey = true\n    KmsARN = var.key_arn"), []),
        "search-unknown.tf": (search("unknown", "AWSOwnedKey = var.aws_key"), []),
        "search-noncollection.tf": (search("noncollection", "AWSOwnedKey = true",
                                           '[{ResourceType = "dashboard", Resource = ["dashboard/audit-*"]}]'), []),
        "search-network.tf": (search("network", "AWSOwnedKey = true", kind="network"), []),
        "search-json.tf.json": (
            json.dumps({"resource": {"aws_opensearchserverless_security_policy": {"json": {
                "name": "audit-json", "type": "encryption",
                "policy": json.dumps({"AWSOwnedKey": True, "Rules": [
                    {"ResourceType": "collection", "Resource": ["collection/audit-json"]}
                ]}),
            }}}}, indent=2) + "\n",
            [7],
        ),
    }


def observe(cli, repo, out, base, label, policy, expected):
    configure(repo, {"explicitEncryptionKeys": policy} if policy else {})
    result = run(cli, repo, out, base, label, RULE)
    assert not result["analysis_coverage"], result
    actual = result["native_hits"].get(RULE, {})
    assert actual == expected, (label, actual, expected)
    result["native_hits"] = actual
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("upstream", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("detector_commit")
    parser.add_argument("--baseline", action="store_true")
    args = parser.parse_args()
    assert git(args.upstream, "rev-parse", "HEAD").decode().strip() == PIN
    with TemporaryDirectory(prefix="autoreview-aws-service-keys-") as tmp:
        out = Path(tmp)
        repo = out / "repo"
        repo.mkdir()
        git(repo, "init", "-q")
        base = commit(repo, "Static fixture base")
        pins, authored, expected = [], {}, {}
        for rule, (_, hits) in PINS.items():
            stem = f"terraform/aws/security/{rule}"
            definition = git(args.upstream, "show", f"{PIN}:{stem}.yaml")
            source = git(args.upstream, "show", f"{PIN}:{stem}.tf")
            assert re.search(rb"\bid:\s*" + rule.encode() + rb"[ \t]*$", definition, re.MULTILINE)
            positive = [n+1 for n, line in enumerate(source.decode().splitlines(), 1)
                        if f"# ruleid: {rule}" in line]
            clean = [n+1 for n, line in enumerate(source.decode().splitlines(), 1)
                     if f"# ok: {rule}" in line]
            path = f"pinned/{rule}.tf"
            write(repo, path, source)
            pins.append({
                "definition": f"{stem}.yaml", "fixture": f"{stem}.tf", "upstream_id": rule,
                "definition_sha256": sha256(definition).hexdigest(), "fixture_sha256": sha256(source).hexdigest(),
                "positive_lines": positive, "clean_lines": clean,
            })
            if hits:
                expected[path] = hits
        for name, (contents, hits) in controls().items():
            data = contents.encode()
            for scope in ("prod", "dev"):
                write(repo, f"{scope}/{name}", data)
            authored[f"prod/{name}"] = sha256(data).hexdigest()
            if hits:
                expected[f"prod/{name}"] = hits
        write(repo, CALIBRATION, b'resource "aws_backup_vault" "audit" { name = "audit" }\n')
        resource_types = [kind for kind, _ in PINS.values()]
        scope = {"paths": ["prod/**", "pinned/**"], "resourceTypes": resource_types}
        cases = [
            observe(args.cli, repo, out, base, "policy off", [], {}),
            observe(args.cli, repo, out, base, "selected AWS key policy", [scope],
                    {} if args.baseline else expected),
            observe(args.cli, repo, out, base, "policy paths excluded",
                    [{**scope, "paths": ["excluded/**"]}], {}),
            observe(args.cli, repo, out, base, "nearby exact Backup calibration",
                    [{**scope, "resourceTypes": ["aws_backup_vault"]}], {CALIBRATION: [1]}),
        ]
        for rule, (kind, _) in PINS.items():
            prefix = "search-" if "opensearch" in kind else "lambda-" if "lambda" in kind else "emr-"
            narrower = {path: hits for path, hits in expected.items()
                        if path == f"pinned/{rule}.tf" or path.startswith(f"prod/{prefix}")}
            cases.append(observe(args.cli, repo, out, base, f"selected only {kind}",
                                 [{**scope, "resourceTypes": [kind]}], {} if args.baseline else narrower))
        print(json.dumps({
            "semgrep_pin": PIN, "detector_commit": args.detector_commit,
            "cli_sha256": sha256(args.cli.read_bytes()).hexdigest(), "native_id": RULE,
            "pins": pins, "authored": authored, "cases": cases,
        }, indent=2))


if __name__ == "__main__":
    main()
