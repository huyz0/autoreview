"""Replay the pinned GitHub OIDC trust rule and scoped Terraform controls."""

import argparse
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import subprocess
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
ARCHIVE = "8fa137b4082abc79f752406b7613080dd7752e59"
ARCHIVE_SHA = "ab993a60d020d51ad5e94547796ec15070b8882eebcf27c730b4087face58335"
UPSTREAM = "terraform/aws/security/unrestricted-github-oidc-policy"
RULE = "terraform-aws-github-oidc-unrestricted-subject"
WILDCARD = "terraform-aws-iam-role-trust-wildcard-principal"
HOST = "token.actions.githubusercontent.com"
PROVIDER = f"arn:aws:iam::123456789012:oidc-provider/{HOST}"
RAW = "pinned/trust.tf"


def condition(key, values, test="StringLike"):
    return f'    condition {{\n      test = "{test}"\n      variable = "{key}"\n      values = {values}\n    }}\n'


def policy(*conditions, effect="Allow", action="sts:AssumeRoleWithWebIdentity", identifier=None,
           overrides="", extra="", kind="aws_iam_policy_document"):
    identifier = json.dumps(PROVIDER) if identifier is None else identifier
    return (f'data "{kind}" "sample" {{\n{overrides}  statement {{\n'
            f'    effect = "{effect}"\n    actions = ["{action}"]\n'
            f'    principals {{\n      type = "Federated"\n      identifiers = [{identifier}]\n    }}\n'
            + "".join(conditions) + extra + "  }\n}\n")


SUB = HOST + ":sub"
AUD = condition(HOST + ":aud", '["sts.amazonaws.com"]', "StringEquals")
SCOPED = condition(SUB, '["repo:example/tools:ref:refs/heads/main"]', "StringEquals")
UNBOUNDED = condition(SUB, '["repo:*/*:*", "repo:example/tools:*"]')
SOURCES = {
    "absent": (policy(), True),
    "audience_only": (policy(AUD), True),
    "unbounded_subject": (policy(AUD, UNBOUNDED), True),
    "fixed_repository": (policy(AUD, SCOPED), False),
    "range_limited_by_second_subject": (policy(UNBOUNDED, SCOPED), False),
    "specific_organization": (policy(condition(SUB, '["repo:example/*:*"]')), False),
    "unknown_subject": (policy(condition(SUB, "var.subjects")), False),
    "independent_condition": (policy(condition("aws:PrincipalOrgID", '["o-example"]', "StringEquals")), False),
    "other_issuer": (policy(identifier='"arn:aws:iam::123456789012:oidc-provider/issuer.example.invalid"'), False),
    "unrelated_action": (policy(action="sts:AssumeRole"), False),
    "denied": (policy(effect="Deny"), False),
    "non_policy_data": (policy(kind="unrelated_document"), False),
    "external_override": (policy(overrides="  override_policy_documents = var.overrides\n"), False),
    "opaque_condition": (policy(extra='    dynamic "condition" {\n      for_each = var.filters\n'
        '      content {\n        test = condition.value.test\n        variable = condition.value.variable\n'
        '        values = condition.value.values\n      }\n    }\n'), False),
    "arbitrary_principal_expression": (policy(identifier='"arn:aws:iam::${var.account_fragment}:oidc-provider/' + HOST + '"'), False),
}
JSON_POLICY = json.dumps({"data": {"aws_iam_policy_document": {"cloud": {"statement": [
    {"actions": ["sts:AssumeRoleWithWebIdentity"],
     "principals": [{"type": "Federated", "identifiers": [PROVIDER]}]},
    {"actions": ["sts:AssumeRoleWithWebIdentity"],
     "principals": [{"type": "Federated", "identifiers": [PROVIDER]}],
     "condition": [{"test": "StringEquals", "variable": SUB,
                    "values": ["repo:example/tools:ref:refs/heads/main"]}]},
]}}}}, indent=2) + "\n"
CALIBRATION = '''resource "aws_iam_role" "wildcard_principal" {
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = "sts:AssumeRole"
      Principal = { AWS = "*" }
    }]
  })
}
'''


def git(repo, *args):
    return subprocess.run(
        ["git", "-C", str(repo), "-c", "maintenance.auto=false", "-c", "gc.auto=0",
         "-c", "user.name=Static Fixture", "-c", "user.email=fixture@example.invalid",
         "-c", "commit.gpgsign=false", *args], check=True, capture_output=True, timeout=20,
    ).stdout


def commit(repo, message):
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", message)
    return git(repo, "rev-parse", "HEAD").decode().strip()


def replay(cli, upstream, candidate):
    with cli.open("rb") as image:
        digest = file_digest(image, "sha256").hexdigest()
    if not candidate:
        assert digest == ARCHIVE_SHA, digest
    definition = git(upstream, "show", f"{PIN}:{UPSTREAM}.yaml")
    pinned = git(upstream, "show", f"{PIN}:{UPSTREAM}.tf")
    assert b"id: unrestricted-github-oidc-policy" in definition
    assert pinned.splitlines()[22].strip() == b"# ruleid: unrestricted-github-oidc-policy"
    assert pinned.splitlines()[1].strip() == b"# ok: unrestricted-github-oidc-policy"
    with tempfile.TemporaryDirectory(prefix="autoreview-terraform-oidc-") as temp:
        fixture = Path(temp) / "source"
        fixture.mkdir()
        git(fixture, "init", "-q")
        (fixture / "README.md").write_text("Static Terraform trust policy fixtures\n")
        base = commit(fixture, "Empty fixture baseline")
        (fixture / "pinned").mkdir()
        (fixture / RAW).write_bytes(pinned)
        expected = {RAW: 24} if candidate else {}
        hashes = {}
        for name, (content, positive) in SOURCES.items():
            path = f"{name}.tf"
            (fixture / path).write_text(content)
            hashes[path] = sha256(content.encode()).hexdigest()
            if candidate and positive:
                expected[path] = 2
        (fixture / "json-policy.tf.json").write_text(JSON_POLICY)
        hashes["json-policy.tf.json"] = sha256(JSON_POLICY.encode()).hexdigest()
        if candidate:
            expected["json-policy.tf.json"] = 6
        (fixture / "calibration.tf").write_text(CALIBRATION)
        head = commit(fixture, "Pinned trust policy and scoped controls")
        report_path = Path(temp) / "static.json"
        selected = f"{RULE},{WILDCARD}" if candidate else WILDCARD
        result = subprocess.run(
            [cli, "diff", "--static-only", "--base", base, "--head", head, "--expected-head", head,
             "--report-json", report_path], cwd=fixture,
            env=dict(os.environ, AUTOREVIEW_FIXTURE_RULE_IDS=selected,
                     XDG_CACHE_HOME=str(Path(temp) / "cache")),
            check=False, capture_output=True, timeout=60,
        )
        assert report_path.is_file(), result.stderr.decode()
        report = json.loads(report_path.read_bytes())
        assert report["target"]["commits"] == {"base": base, "head": head}, report["target"]
        coverage = report.get("analysisCoverage", [])
        assert result.returncode == 0 and not coverage, (result.returncode, coverage)
        findings = [(item["source"].get("ruleId"), item["location"]["path"],
                     item["location"]["range"]["startLine"]) for item in report["findings"]]
        found = sorted((path, line) for rule, path, line in findings if rule == RULE)
        assert found == sorted(expected.items()), found
        calibration = [(path, line) for rule, path, line in findings if rule == WILDCARD]
        assert calibration == [("calibration.tf", 7)], calibration
    return {"cli_commit": candidate or ARCHIVE, "cli_sha256": digest, "semgrep_pin": PIN,
            "definition_sha256": sha256(definition).hexdigest(), "fixture_sha256": sha256(pinned).hexdigest(),
            "controls_sha256": hashes, "replay_target": {"base": base, "head": head},
            "exact_findings": found, "calibration": calibration, "analysis_coverage": coverage}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda text: Path(text).resolve(strict=True))
    parser.add_argument("upstream", type=lambda text: Path(text).resolve(strict=True))
    parser.add_argument("--candidate-sha")
    options = parser.parse_args()
    print(json.dumps(replay(options.cli, options.upstream, options.candidate_sha), indent=2))
