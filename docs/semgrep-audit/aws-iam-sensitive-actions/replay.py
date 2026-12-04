#!/usr/bin/env python3
"""Replay declared AWS IAM policy bounds without operations against AWS."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile


PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
SOURCE = "1ee5973ce1f1e25e0c1a858b6a289de76ea7bf9b"
ARCHIVED_BINARY = "caae90a35b578397c342d951550b3f213ec55a5431af0380c5248c5849bb714b"
AST_GREP = Path("/workspace/audit-runtime/test-tools/node_modules/@ast-grep/cli-linux-x64-gnu")
CREDS = "no-iam-creds-exposure"
DATA = "no-iam-data-exfiltration"
NATIVE = "terraform-aws-iam-sensitive-action-unrestricted"
UNRESTRICTED = "terraform-aws-iam-unrestricted-allow"
WILDCARD = "terraform-aws-iam-wildcard-action"
PASSROLE = "terraform-aws-iam-passrole-wildcard-resource"
RULES = {
    CREDS: ([42, 62, 93], [12, 25, 82, 105]),
    DATA: ([46, 57], [12, 25]),
}
CALIBRATION = {
    UNRESTRICTED: {"calibration/main.tf": [4]},
    WILDCARD: {"calibration/main.tf": [12]},
    PASSROLE: {"calibration/main.tf": [20]},
}
CONFIRMED_ACTIONS = ["ec2:GetPasswordData", "secretsmanager:GetSecretValue"]
SELECTOR = ",".join((CREDS, DATA, NATIVE, *CALIBRATION))


def pin_path(rule):
    return f"policies/pins/{rule}/main.tf"


def git(repo, *args):
    return subprocess.check_output(["git", "-C", repo, *args], timeout=8)


def sha(content):
    return hashlib.sha256(content).hexdigest()


def commit(repo, label):
    git(repo, "add", "--all")
    git(repo, "-c", "user.name=Fixture Replay", "-c", "user.email=fixture@example.invalid",
        "-c", "commit.gpgsign=false", "commit", "-qm", label, "--allow-empty")
    return git(repo, "rev-parse", "HEAD").decode().strip()


def write(repo, name, payload):
    path = repo / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(payload)


def markers(raw, rule, marker):
    match = f"# {marker}: {rule}".encode()
    return [i + 2 for i, line in enumerate(raw.splitlines()) if match in line]


def stage(repo, upstream):
    evidence = {}
    for rule, (positive, clean) in RULES.items():
        source = f"terraform/lang/security/iam/{rule}"
        definition = git(upstream, "show", f"{PIN}:{source}.yaml")
        raw = git(upstream, "show", f"{PIN}:{source}.tf")
        assert markers(raw, rule, "ruleid") == positive and markers(raw, rule, "ok") == clean
        write(repo, pin_path(rule), raw)
        evidence[rule] = {"definition": source + ".yaml", "fixture": source + ".tf",
                          "definition_sha256": sha(definition), "fixture_sha256": sha(raw),
                          "positive_marker_targets": positive, "clean_marker_targets": clean}
    fixtures = Path(__file__).with_name("controls")
    for name in ("identity.tf", "clean.tf", "literal.tf.json"):
        data = (fixtures / name).read_bytes()
        write(repo, f"policies/selected/{name}", data)
        write(repo, f"approved/{name}", data)
    write(repo, "calibration/main.tf", (fixtures / "calibration.tf").read_bytes())
    return evidence


def configure(repo, enabled):
    scoped = [{"paths": ["policies/**"], "actions": CONFIRMED_ACTIONS}]
    policy = {"awsIamSensitiveActions": scoped} if enabled else {}
    value = {"artifactChecks": {"terraformPolicies": policy}}
    write(repo, ".autoreview/config.yaml", (json.dumps(value) + "\n").encode())


def check(cli, repo, output, base, head, enabled, exact, candidate):
    output.unlink(missing_ok=True)
    env = dict(os.environ, XDG_CACHE_HOME=str(output.parent / "cache"))
    env.pop("AUTOREVIEW_FIXTURE_RULE_IDS", None)
    if exact:
        env["AUTOREVIEW_FIXTURE_RULE_IDS"] = SELECTOR
    process = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head, "--static-only",
         "--report-json", output], cwd=repo, env=env, capture_output=True, timeout=30,
    )
    if enabled and not candidate:
        assert process.returncode and not output.exists(), process.stderr.decode()
        assert "unknown field `awsIamSensitiveActions`" in process.stderr.decode()
        return {"policy_enabled": enabled, "selector": SELECTOR if exact else None,
                "base": base, "head": head, "config_rejected": "unknown field awsIamSensitiveActions"}
    assert process.returncode in (0, 1) and output.is_file(), process.stderr.decode()
    report = json.loads(output.read_text())
    assert report["target"]["commits"] == {"base": base, "head": head}
    assert not report.get("analysisCoverage"), report.get("analysisCoverage")
    findings = {}
    references = []
    for finding in report["findings"]:
        rule = finding["source"]["ruleId"]
        loc = finding["location"]
        path, line = loc["path"], loc["range"]["startLine"]
        findings.setdefault(rule, {}).setdefault(path, []).append(line)
        if rule == NATIVE:
            related = finding.get("relatedLocations", [])
            references.append({"path": path, "line": line, "related": [
                [entry["path"], entry["range"]["startLine"]] for entry in related]})
    for rule, expected in CALIBRATION.items():
        assert findings.get(rule) == expected, (rule, findings)
    assert not {CREDS, DATA}.intersection(findings), findings
    if not enabled or not candidate:
        assert NATIVE not in findings, findings
    else:
        expected = {
            pin_path(CREDS): [62],
            pin_path(DATA): [46],
            "policies/selected/identity.tf": [20, 29, 45, 54],
            "policies/selected/clean.tf": [55],
        }
        assert {path: sorted(lines) for path, lines in findings.get(NATIVE, {}).items()} == expected
    return {"policy_enabled": enabled, "selector": SELECTOR if exact else None, "base": base,
            "head": head, "findings": findings, "declaration_references": references,
            "coverage_skips": []}


def main():
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("cli", type=Path)
    args.add_argument("upstream", type=Path)
    args.add_argument("--receipt", type=Path, required=True)
    args.add_argument("--ast-grep-dir", type=Path, default=AST_GREP)
    args.add_argument("--candidate-sha256", help="Use the exact hash of a newer verification binary")
    options = args.parse_args()
    os.environ.update(GIT_CONFIG_COUNT="2", GIT_CONFIG_KEY_0="maintenance.auto",
                      GIT_CONFIG_VALUE_0="false", GIT_CONFIG_KEY_1="gc.auto", GIT_CONFIG_VALUE_1="0")
    if options.ast_grep_dir.is_dir():
        os.environ["PATH"] = str(options.ast_grep_dir.resolve()) + os.pathsep + os.environ["PATH"]
    cli = options.cli.resolve(strict=True)
    digest = sha(cli.read_bytes())
    assert digest == (options.candidate_sha256 or ARCHIVED_BINARY)
    assert git(options.upstream, "rev-parse", PIN).decode().strip() == PIN
    with tempfile.TemporaryDirectory(prefix="aws-iam-sensitive-actions-") as name:
        directory = Path(name)
        repo = directory / "fixture"
        repo.mkdir()
        git(repo, "init", "-q")
        base = commit(repo, "Empty fixture")
        pins = stage(repo, options.upstream)
        runs = []
        for enabled in (False, True):
            configure(repo, enabled)
            head = commit(repo, f"Stage Terraform with policy {'on' if enabled else 'off'}")
            for exact in (False, True):
                runs.append(check(cli, repo, directory / "report.json", base, head, enabled, exact,
                                  bool(options.candidate_sha256)))
    receipt = {"semgrep_pin": PIN, "pins": pins, "archived_source": SOURCE,
               "cli_sha256": digest, "candidate": bool(options.candidate_sha256), "runs": runs}
    options.receipt.write_text(json.dumps(receipt, indent=2) + "\n")
    print(json.dumps(receipt, indent=2))


if __name__ == "__main__":
    main()
