"""Replay exact Azure Service Fabric and Storage definitions and contextual controls."""
import argparse
from collections import defaultdict
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from matrix import COMMON_INPUTS, CONTROLS, FIREWALL, RAW

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
CHECKPOINT = "474e7aa0d627b446f0cfdad49def653c3e177052"
CLI_HASH = "f7c2d2f49c4a3e52ad741d419e592dd31880f1d8da54313ae043c6cac6f3b5d2"
VAULT = "terraform-azure-key-vault-requirements"


def git(repo, *args):
    return subprocess.check_output(
        ["git", "-C", repo, "-c", "user.name=Fixture Replay", "-c",
         "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
        stderr=subprocess.PIPE,
    )


def sha(data):
    return hashlib.sha256(data).hexdigest()


def write(repo, path, data):
    target = repo / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)


def commit(repo, label):
    git(repo, "add", "--all")
    git(repo, "commit", "-qm", label, "--allow-empty")
    return git(repo, "rev-parse", "HEAD").decode().strip()


def anchors(lines, mark):
    return [number for number, line in enumerate(lines, 1) if line.endswith(f"# {mark}")]


def stage(repo, upstream):
    pins = []
    for rule, (directory, positives, cleans) in RAW.items():
        stem = f"{directory}/{rule}"
        definition = git(upstream, "show", f"{PIN}:{stem}.yaml")
        fixture = git(upstream, "show", f"{PIN}:{stem}.tf")
        assert re.search(rb"\bid:\s*" + rule.encode() + rb"\s", definition)
        lines = fixture.decode().splitlines()
        assert positives == tuple(i + 1 for i in anchors(lines, f"ruleid: {rule}"))
        assert all(lines[i - 1].startswith("resource ") for i in cleans)
        path = f"pinned/{rule}/main.tf"
        write(repo, path, fixture)
        pins.append({"upstream_id": rule, "upstream_definition": f"{stem}.yaml",
                     "definition_sha256": sha(definition), "fixture_sha256": sha(fixture),
                     "replay_path": path, "positive_lines": positives, "clean_lines": cleans})
    controls, firewall_hits = {}, {}
    for scope in ("prod", "dev"):
        for name, files in CONTROLS.items():
            folder = f"{scope}/{name}"
            write(repo, f"{folder}/variables.tf", COMMON_INPUTS.encode())
            for filename, contents in files.items():
                path = f"{folder}/{filename}"
                data = contents.encode()
                write(repo, path, data)
                lines = contents.splitlines()
                if found := anchors(lines, "firewall"):
                    firewall_hits[path] = found
                proposed = {
                    check: hits for check in ("aad", "transport", "bypass")
                    if (scope == "prod" or check == "transport")
                    and (hits := anchors(lines, f"{check}-proposed"))
                }
                controls[path] = {"sha256": sha(data),
                                  "proposed_anchors": proposed}
    return pins, controls, firewall_hits


def run(cli, temporary, repo, base, label, policies, selector):
    write(repo, ".autoreview/config.yaml",
          (json.dumps({"artifactChecks": {"terraformPolicies": policies}}) + "\n").encode())
    head = commit(repo, label)
    report_path = temporary / "report.json"
    report_path.unlink(missing_ok=True)
    env = dict(os.environ, XDG_CACHE_HOME=str(temporary / "cache"))
    env.pop("AUTOREVIEW_FIXTURE_RULE_IDS", None)
    if selector is not None:
        env["AUTOREVIEW_FIXTURE_RULE_IDS"] = selector
    execution = subprocess.run([cli, "diff", "--base", base, "--head", head,
                                "--expected-head", head, "--static-only", "--report-json", report_path],
                               cwd=repo, env=env, capture_output=True, timeout=30)
    assert report_path.is_file(), execution.stderr.decode()
    report = json.loads(report_path.read_bytes())
    assert execution.returncode == 0, (execution.stderr.decode(), report.get("analysisCoverage"))
    assert report["target"]["commits"] == {"base": base, "head": head}
    assert not report.get("analysisCoverage", [])
    findings = defaultdict(lambda: defaultdict(list))
    for finding in report["findings"]:
        location = finding["location"]
        findings[finding["source"].get("ruleId", "unknown")][location["path"]].append(
            location["range"]["startLine"])
    return {"label": label, "policy_configuration": policies, "exact_selector": selector,
            "fixture_base": base, "fixture_head": head, "coverage_skips": [],
            "hits": {rule: {path: sorted(lines) for path, lines in paths.items()}
                     for rule, paths in findings.items()}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("upstream", type=Path)
    parser.add_argument("checkout", type=Path)
    parser.add_argument("receipt", type=Path)
    args = parser.parse_args()
    assert git(args.checkout, "rev-parse", "HEAD").decode().strip() == CHECKPOINT
    assert git(args.upstream, "rev-parse", PIN).decode().strip() == PIN
    digest = sha(args.cli.read_bytes())
    assert digest == CLI_HASH
    with tempfile.TemporaryDirectory(prefix="azure-fabric-static-") as path:
        temporary = Path(path)
        repo = temporary / "fixture"
        repo.mkdir()
        git(repo, "init", "-q")
        base = commit(repo, "Empty fixture base")
        pins, controls, firewall_hits = stage(repo, args.upstream)
        vault = {"paths": ["prod/controls/vault-key/**"],
                 "resourceTypes": ["azurerm_key_vault_key"], "checks": ["keyExpiration"]}
        cases = []
        for label, policies, selector, expected_vault in (
            ("all native rules, policies off", {}, None, {}),
            ("exact storage firewall default Allow, policies off", {}, FIREWALL, {}),
            ("exact Key Vault key expiration, policy on", {"azureKeyVaultRequirements": [vault]},
             VAULT, {"prod/controls/vault-key/main.tf": [1]}),
            ("exact Key Vault key expiration, path excluded",
             {"azureKeyVaultRequirements": [{**vault, "paths": ["excluded/**"]}]}, VAULT, {}),
            ("exact Key Vault key expiration, policy off", {}, VAULT, {}),
        ):
            case = run(args.cli.resolve(), temporary, repo, base, label, policies, selector)
            hits = case["hits"]
            assert hits.get(FIREWALL, {}) == firewall_hits, (label, hits)
            assert hits.get(VAULT, {}) == expected_vault, (label, hits)
            known_ids = {FIREWALL, VAULT, "duplicate-code-block", "duplicate-code-block-cross-file"}
            assert set(hits) <= known_ids, (label, set(hits) - known_ids)
            cases.append(case)
            args.receipt.write_text(json.dumps({"checkpoint": CHECKPOINT, "cli_sha256": digest,
                                                "semgrep_pin": PIN, "pins": pins,
                                                "controls": controls, "cases": cases},
                                               indent=2) + "\n")


if __name__ == "__main__":
    main()
