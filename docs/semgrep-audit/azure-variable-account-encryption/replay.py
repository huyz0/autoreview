"""Replay exact Azure encryption pins and static declaration controls."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from matrix import (
    AUTOMATION, BATCH, CONTROLS, COSMOS, INPUTS, NATIVE_COSMOS_NETWORK, NATIVE_COSMOS_WRITES,
    NATIVE_AUTOMATION, NATIVE_EXPLICIT_KEY, NATIVE_VAULT_KEY, RAW, RULES,
)

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
SOURCE = "fab018129ef0199df1fd32a836aa88043f725a09"
CLI_COMMIT = "474e7aa0d627b446f0cfdad49def653c3e177052"
CLI_SHA = "f7c2d2f49c4a3e52ad741d419e592dd31880f1d8da54313ae043c6cac6f3b5d2"
RULE_MARKERS = {"cosmos-network": NATIVE_COSMOS_NETWORK, "cosmos-writes": NATIVE_COSMOS_WRITES}
SCOPED_MARKERS = {"explicit-key": NATIVE_EXPLICIT_KEY, "vault-key": NATIVE_VAULT_KEY}


def git(repo, *args):
    return subprocess.check_output(["git", "-C", repo, "-c", "user.name=Fixture replay", "-c",
                                    "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false",
                                    *args], stderr=subprocess.PIPE)


def write(repo, path, content):
    target = repo / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(content)


def commit(repo, label):
    git(repo, "add", "--all")
    git(repo, "commit", "--allow-empty", "-qm", label)
    return git(repo, "rev-parse", "HEAD").decode().strip()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def stage(repo, upstream):
    pins, controls, unconditional, enabled, candidates = [], {}, {}, {}, {}
    pinned_candidates = {
        "azure-automation-encrypted": (NATIVE_AUTOMATION, [8, 13]),
        "azure-cosmosdb-have-cmk": (NATIVE_EXPLICIT_KEY, [3]),
    }
    proposed_rules = {"automation": NATIVE_AUTOMATION, "cosmos": NATIVE_EXPLICIT_KEY}
    for rule, positive, clean, observed in RAW:
        stem = f"terraform/azure/security/{rule}"
        definition = git(upstream, "show", f"{PIN}:{stem}.yaml")
        fixture = git(upstream, "show", f"{PIN}:{stem}.tf")
        assert re.search(rb"\bid:\s*" + rule.encode() + rb"\s", definition)
        lines = fixture.decode().splitlines()
        actual_positive = tuple(index + 2 for index, line in enumerate(lines) if line == f"# ruleid: {rule}")
        actual_clean = tuple(index + 2 for index, line in enumerate(lines) if line == "# pass")
        assert (actual_positive, actual_clean) == (positive, clean)
        path = f"pinned/{rule}/main.tf"
        write(repo, path, fixture)
        pins.append({"upstream_definition": f"{stem}.yaml", "upstream_id": rule,
                     "definition_sha256": digest(definition), "fixture_path": f"{stem}.tf",
                     "fixture_sha256": digest(fixture), "replay_path": path,
                     "pinned_positive_lines": positive, "pinned_clean_lines": clean,
                     "exact_native_comparators": observed})
        for rule_id, hits in observed.items():
            unconditional.setdefault(rule_id, {})[path] = hits
        if rule in pinned_candidates:
            native, hits = pinned_candidates[rule]
            candidates.setdefault(native, {})[path] = hits
    for name, files in CONTROLS.items():
        for prefix in ("prod", "dev"):
            folder = f"{prefix}/{name}"
            write(repo, f"{folder}/variables.tf", INPUTS.encode())
            for filename, contents in files.items():
                path = f"{folder}/{filename}"
                data = contents.encode()
                write(repo, path, data)
                proposed = {}
                for index, line in enumerate(contents.splitlines(), 1):
                    _, _, marker = line.rpartition(" # ")
                    if marker in RULE_MARKERS:
                        unconditional.setdefault(RULE_MARKERS[marker], {}).setdefault(path, []).append(index)
                    if prefix == "prod" and marker in SCOPED_MARKERS:
                        enabled.setdefault(SCOPED_MARKERS[marker], {}).setdefault(path, []).append(index)
                    if marker.endswith("-proposed"):
                        label = marker.removesuffix("-proposed")
                        proposed.setdefault(label, []).append(index)
                        if prefix == "prod" and label in proposed_rules:
                            candidates.setdefault(proposed_rules[label], {}).setdefault(path, []).append(index)
                if prefix == "prod":
                    controls[path] = {"sha256": digest(data), "proposed_policy_locations": proposed}
    return pins, controls, unconditional, enabled, candidates


def configure(repo, policies):
    content = {"artifactChecks": {"terraformPolicies": policies}}
    write(repo, ".autoreview/config.yaml", json.dumps(content).encode() + b"\n")


def run(cli, repo, output, base, label, selector):
    head = commit(repo, label)
    path = output / "report.json"
    path.unlink(missing_ok=True)
    env = dict(os.environ, XDG_CACHE_HOME=str(output / "cache"))
    env.pop("AUTOREVIEW_FIXTURE_RULE_IDS", None)
    if selector:
        env["AUTOREVIEW_FIXTURE_RULE_IDS"] = selector
    execution = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--static-only", "--report-json", path], cwd=repo, env=env, capture_output=True, timeout=50,
    )
    assert path.is_file(), execution.stderr.decode()
    report = json.loads(path.read_bytes())
    assert execution.returncode == 0, (execution.stderr.decode(), report.get("analysisCoverage"))
    assert report["target"]["commits"] == {"base": base, "head": head}
    findings = {}
    for finding in report["findings"]:
        location = finding["location"]
        rule = finding["source"].get("ruleId", "unknown")
        findings.setdefault(rule, {}).setdefault(location["path"], []).append(location["range"]["startLine"])
    return {"label": label, "exact_selector": selector, "fixture_head": head, "fixture_base": base,
            "analysis_coverage": report.get("analysisCoverage", []),
            "native_hits": {rule: {path: sorted(lines) for path, lines in paths.items()}
                            for rule, paths in findings.items()}}


def verify(case, expected):
    hits = {rule: paths for rule, paths in case["native_hits"].items() if rule in RULES}
    assert hits == expected, (case["label"], hits, expected)
    assert not case["analysis_coverage"], (case["label"], case["analysis_coverage"])


def replay(cli, repo, output, base, unconditional, enabled, candidates):
    paths = ["prod/governed/**", "prod/controls/**", "pinned/**"]
    azure_kinds = [BATCH, COSMOS]
    azure_kinds.extend(AUTOMATION + key for key in ("string", "datetime", "int"))
    key_scope = {"paths": paths, "resourceTypes": [*azure_kinds, "aws_backup_vault"]}
    vault_scope = {"paths": ["prod/controls/existing-vault-key-policy/**"],
                   "resourceTypes": ["azurerm_key_vault_key"], "checks": ["keyExpiration"]}
    candidate_keys = candidates.get(NATIVE_EXPLICIT_KEY, {})
    explicit = unconditional | {NATIVE_EXPLICIT_KEY: enabled[NATIVE_EXPLICIT_KEY] | candidate_keys}
    azure_only = unconditional | ({NATIVE_EXPLICIT_KEY: candidate_keys} if candidate_keys else {})
    vault = unconditional | {NATIVE_VAULT_KEY: enabled[NATIVE_VAULT_KEY]}
    automation_types = [AUTOMATION + key for key in ("string", "datetime", "int")]
    automation_scope = {"paths": paths, "resourceTypes": automation_types,
                        "checks": ["automationVariableEncryption"]}
    automation = unconditional | {NATIVE_AUTOMATION: candidates[NATIVE_AUTOMATION]} if candidates else unconditional
    cases = []
    for label, config, selector, hits in (
        ("all native IDs, policies off", {}, None, unconditional),
        ("exact Cosmos network, policies off", {}, NATIVE_COSMOS_NETWORK, unconditional),
        ("exact Cosmos account-key metadata writes, policies off", {}, NATIVE_COSMOS_WRITES, unconditional),
        ("exact explicit key policy, selected Azure and AWS kinds", {"explicitEncryptionKeys": [key_scope]},
         NATIVE_EXPLICIT_KEY, explicit),
        ("exact explicit key policy, inferred kinds", {"explicitEncryptionKeys": [{"paths": paths}]},
         NATIVE_EXPLICIT_KEY, explicit),
        ("exact explicit key policy, Azure kinds only", {"explicitEncryptionKeys": [{**key_scope, "resourceTypes": azure_kinds}]},
         NATIVE_EXPLICIT_KEY, azure_only),
        ("exact explicit key policy, excluded path", {"explicitEncryptionKeys": [{**key_scope, "paths": ["excluded/**"]}]},
         NATIVE_EXPLICIT_KEY, unconditional),
        ("exact explicit key policy, excluded kind", {"explicitEncryptionKeys": [{**key_scope, "resourceTypes": ["azurerm_resource_group"]}]},
         NATIVE_EXPLICIT_KEY, unconditional),
        ("exact Key Vault key expiration scope", {"azureKeyVaultRequirements": [vault_scope]},
         NATIVE_VAULT_KEY, vault),
        *((
            ("exact Automation variable encryption, selected paths and kinds",
             {"azureDeploymentRequirements": [automation_scope]}, NATIVE_AUTOMATION, automation),
            ("exact Automation variable encryption, excluded kind",
             {"azureDeploymentRequirements": [{**automation_scope, "resourceTypes": [COSMOS]}]},
             NATIVE_AUTOMATION, unconditional),
        ) if candidates else ()),
    ):
        configure(repo, config)
        case = run(cli, repo, output, base, label, selector)
        verify(case, hits)
        cases.append(case)
    return cases


def unchanged_batch_update(cli, output):
    repo = output / "unchanged-batch-encryption-patch"
    repo.mkdir()
    git(repo, "init", "-q")
    module = CONTROLS["governed/batch-matched-azapi-patch"]
    write(repo, "variables.tf", INPUTS.encode())
    for name, content in module.items():
        write(repo, name, content.encode())
    configure(repo, {"explicitEncryptionKeys": [{"paths": ["batch.tf"], "resourceTypes": [BATCH]}]})
    base = commit(repo, "Batch account and typed CMK patch already managed")
    body = module["batch.tf"].removesuffix("}\n")
    write(repo, "batch.tf", (body + '  tags = { evidence = "unchanged-encryption-owner" }\n}\n').encode())
    case = run(cli, repo, output, base, "Batch account changes with explicit unchanged same-account CMK patch", NATIVE_EXPLICIT_KEY)
    verify(case, {})
    return case


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda p: Path(p).resolve(strict=True))
    parser.add_argument("upstream", type=lambda p: Path(p).resolve(strict=True))
    parser.add_argument("checkout", type=lambda p: Path(p).resolve(strict=True))
    parser.add_argument("--receipt", type=Path, required=True)
    parser.add_argument("--candidate")
    args = parser.parse_args()
    sha = digest(args.cli.read_bytes())
    if not args.candidate:
        assert sha == CLI_SHA, sha
    assert git(args.checkout, "rev-parse", "HEAD").decode().strip() == (args.candidate or SOURCE)
    with tempfile.TemporaryDirectory(prefix="autoreview-azure-cmk-") as directory:
        output = Path(directory)
        repo = output / "repo"
        repo.mkdir()
        git(repo, "init", "-q")
        base = commit(repo, "Empty base")
        pins, controls, unconditional, enabled, candidates = stage(repo, args.upstream)
        cases = replay(args.cli, repo, output, base, unconditional, enabled, candidates if args.candidate else {})
        cases.append(unchanged_batch_update(args.cli, output))
    receipt = {"semgrep_pin": PIN, "source_checkpoint": SOURCE, "cli_commit": args.candidate or CLI_COMMIT,
               "cli_sha256": sha, "pinned_fixtures": pins, "control_fixtures": controls, "cases": cases}
    args.receipt.write_text(json.dumps(receipt, indent=2) + "\n")


if __name__ == "__main__":
    main()
