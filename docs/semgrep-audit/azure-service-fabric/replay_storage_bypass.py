"""Verify Storage firewall ownership controls with the archive or an integrated static CLI."""

import argparse
import json
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "azure-fabric-fixtures"))
from matrix import BYPASS, FIREWALL, RAW, account, inline, split
from replay import CLI_HASH, PIN, commit, git, run, sha, write

CHECKPOINT = "10b9a5efe5e293d116e1f62a7845deab9d3af55b"
ACCOUNT = "azurerm_storage_account"
STANDALONE = "azurerm_storage_account_network_rules"
FAMILY = "terraform-azure-storage-trusted-service-bypass-required"
POLICY = "azureStorageTrustedServiceBypass"
OWNER = "\x24{azurerm_storage_account.data.id}"
VARIABLES = 'variable "owner_id" { type = string }\nvariable "bypass" { type = set(string) }\n'


def make_account(network_rules=None, public=True):
    properties = {
        "name": "auditstorageonly01",
        "resource_group_name": "rg-storage",
        "location": "westus2",
        "account_tier": "Standard",
        "account_replication_type": "LRS",
        "public_network_access_enabled": public,
        "allow_nested_items_to_be_public": False,
    }
    if network_rules is not None:
        properties["network_rules"] = network_rules
    return json.dumps({"resource": {ACCOUNT: {"data": properties}}}, indent=2) + "\n"


def make_firewall(bypass, owner=OWNER, action="Deny"):
    properties = {"storage_account_id": owner, "default_action": action,
                  "ip_rules": ["100.0.0.1"], "bypass": bypass}
    return json.dumps({"resource": {STANDALONE: {"firewall": properties}}}, indent=2) + "\n"


def json_rule(bypass):
    return {"default_action": "Deny", "ip_rules": ["100.0.0.1"], "bypass": bypass}


def single_instance(body):
    return body.replace(' "data" {\n', ' "data" {\n  count = 1\n')


def build_controls():
    filed = {
        "inline-missing": {"account.tf": account(inline('["None"]'))},
        "inline-azure-first": {"account.tf": account(inline('["AzureServices", "Metrics"]'))},
        "inline-azure-middle": {"account.tf": account(inline('["Metrics", "AzureServices", "Logging"]'))},
        "inline-omitted": {"account.tf": account(inline(None))},
        "inline-invalid-case": {"account.tf": account(inline('["azureservices"]'))},
        "inline-invalid-value": {"account.tf": account(inline('["AzureServicesPlus"]'))},
        "inline-invalid-enum-list": {"account.tf": account(inline('["None", "Logging"]'))},
        "inline-computed-member": {"account.tf": account(inline('["Logging", var.owner_id]'))},
        "inline-computed": {"account.tf": account(inline("var.bypass")), "variables.tf": VARIABLES},
        "inline-empty": {"account.tf": account(inline("[]"))},
        "inline-duplicate-attribute": {"account.tf": account(inline('["None"]', extra='    bypass = ["AzureServices"]\n'))},
        "inline-two-blocks": {"account.tf": account(inline('["None"]') + inline('["AzureServices"]'))},
        "inline-absent": {"account.tf": account()},
        "inline-public-disabled": {"account.tf": account(inline('["Metrics"]'), public="false")},
        "inline-dynamic": {"account.tf": account(
            '  dynamic "network_rules" {\n    for_each = var.bypass\n'
            '    content { default_action = "Deny" }\n  }\n'), "variables.tf": VARIABLES},
        "inline-json-missing": {"account.tf.json": make_account([json_rule(["Metrics", "Logging"])])},
        "inline-json-clean": {"account.tf.json": make_account([json_rule(["AzureServices"])])},
        "split-json-disabled-owner-allow": {"account.tf.json": make_account(public=False),
             "firewall.tf": split('["None"]', action='"Allow"')},
        "split-hcl-disabled-owner-json-allow": {"account.tf": account(public="false"),
             "firewall.tf.json": make_firewall(["None"], action="Allow")},
        "split-missing": {"account.tf": account(), "firewall.tf": split('["Logging", "Metrics"]')},
        "split-azure": {"account.tf": account(), "firewall.tf": split('["Logging", "AzureServices"]')},
        "split-open": {"account.tf": account(), "firewall.tf": split('["None"]', action='"Allow"')},
        "split-json-owner": {"account.tf": account(), "firewall.tf.json": make_firewall(["None"])},
        "split-json-account": {"account.tf.json": make_account(), "firewall.tf": split('["None"]')},
        "split-computed-owner": {"account.tf": account(),
                                 "firewall.tf": split('["None"]', owner="var.owner_id"),
                                 "variables.tf": VARIABLES},
        "split-detached-owner": {"account.tf": account(),
                                 "firewall.tf": split('["None"]', owner="azurerm_storage_account.account_outside.id")},
        "split-unselected-owner": {"account.tf": account(),
             "firewall.tf": split('["None"]', owner="azurerm_storage_account.other.id"),
             "unselected.tf": account().replace('"data"', '"other"').replace('auditstorageonly01', 'auditstorageother01')},
        "split-type-metadata": {"account.tf": account(),
             "firewall.tf": split('["None"]', owner="azurerm_storage_account.data.name")},
        "split-indexed-owner": {"account.tf": single_instance(account()),
             "firewall.tf": split('["None"]', owner="azurerm_storage_account.data[0].id")},
        "split-duplicate-owner": {"account.tf": account(), "firewall.tf": split('["None"]'),
             "ambiguous.tf.json": make_firewall(["AzureServices"])},
        "split-duplicate-account": {"account.tf": account(), "firewall.tf": split('["None"]'),
             "duplicate.tf.json": make_account()},
        "split-conflicting-inline": {"account.tf": account(inline('["None"]')),
             "firewall.tf.json": make_firewall(["AzureServices"])},
        "split-unknown-competing-owner": {"account.tf": account(inline('["None"]')),
             "firewall.tf": split('["AzureServices"]', owner="var.owner_id"), "variables.tf": VARIABLES},
        "split-known-unrelated-sibling": {"account.tf": account(), "firewall.tf": split('["None"]'),
             "other.tf.json": make_firewall(["AzureServices"], "\x24{azurerm_storage_account.other.id}"),
             "unselected.tf": account().replace('"data"', '"other"').replace('auditstorageonly01', 'auditstorageother01')},
        "split-unknown-competing-with-known": {"account.tf": account(), "firewall.tf": split('["None"]'),
             "other.tf.json": make_firewall(["AzureServices"], "\x24{var.owner_id}"), "variables.tf": VARIABLES},
    }
    positives = {
        "inline-missing/account.tf", "inline-public-disabled/account.tf", "inline-json-missing/account.tf.json",
        "split-missing/firewall.tf", "split-json-owner/firewall.tf.json", "split-json-account/firewall.tf",
        "split-known-unrelated-sibling/firewall.tf",
    }
    return filed, positives


def matching_lines(contents, token):
    return [i for i, line in enumerate(contents.splitlines(), 1) if token in line]


def stage_all(repo, upstream):
    directory, positives, cleans = RAW[BYPASS]
    stem = f"{directory}/{BYPASS}"
    fixture = git(upstream, "show", f"{PIN}:{stem}.tf")
    definition = git(upstream, "show", f"{PIN}:{stem}.yaml")
    path = "pinned/storage-bypass/main.tf"
    write(repo, path, fixture)
    assert tuple(i + 1 for i in matching_lines(fixture.decode(), f"# ruleid: {BYPASS}")) == positives
    receipt = {"upstream_definition": f"{stem}.yaml", "upstream_rule_id": BYPASS,
               "fixture_sha256": sha(fixture), "definition_sha256": sha(definition),
               "pinned_positive_lines": positives, "pinned_clean_lines": cleans, "replay_path": path}
    controls, expected, firewalls = {}, {}, {}
    fixtures, candidate_positives = build_controls()
    token_for = {".tf": "bypass =", ".json": '"bypass":'}
    for scope in ("prod", "dev"):
        for name, files in fixtures.items():
            for filename, contents in files.items():
                relative = f"{name}/{filename}"
                path = f"{scope}/storage/{relative}"
                data = contents.encode()
                write(repo, path, data)
                controls[path] = sha(data)
                if scope == "prod" and relative in candidate_positives:
                    token = token_for[Path(filename).suffix]
                    expected[path] = matching_lines(contents, token)
                    assert len(expected[path]) == 1
                if name == "split-open" and filename == "firewall.tf":
                    firewalls[path] = matching_lines(contents, "default_action =")
    return receipt, controls, expected, firewalls


def inspect_all(cli, temporary, repo, base, candidate, policy_key, check, expected, firewalls):
    select = {"paths": ["prod/storage/**/account.tf", "prod/storage/**/account.tf.json"],
              "resourceTypes": [ACCOUNT]}
    if check:
        select["checks"] = [check]
    spec = [("all rules, policy off", {}, None, {}),
            ("exact neighboring storage firewall rule, policy off", {}, FIREWALL, {})]
    if candidate:
        spec.extend([
            ("exact bypass, selected owner policy on", {policy_key: [select]}, candidate, expected),
            ("exact bypass, selected owner policy off", {}, candidate, {}),
            ("exact bypass, selected owner path excluded",
             {policy_key: [{**select, "paths": ["excluded/**"]}]}, candidate, {}),
            ("exact bypass, only standalone path scoped",
             {policy_key: [{**select, "paths": ["prod/storage/**/firewall.tf"]}]}, candidate, {}),
        ])
    cases = []
    for label, config, selector, hits in spec:
        case = run(cli, temporary, repo, base, label, config, selector)
        findings = case["hits"]
        assert findings.get(FIREWALL, {}) == firewalls, (label, findings.get(FIREWALL, {}), firewalls)
        if candidate:
            assert findings.get(candidate, {}) == hits, (label, findings.get(candidate, {}), hits)
        else:
            allowed = {FIREWALL, "duplicate-code-block", "duplicate-code-block-cross-file"}
            assert set(findings) <= allowed, (label, set(findings) - allowed)
        cases.append(case)
    return cases


def inspect_unchanged(cli, temporary, candidate, policy_key, check):
    scenarios = (
        ("unchanged JSON firewall", {"account.tf": account(), "firewall.tf.json": make_firewall(["Metrics"])},
         "account.tf", {"firewall.tf.json": matching_lines(make_firewall(["Metrics"]), '"bypass":')}),
        ("unchanged HCL account", {"account.tf": account(), "firewall.tf": split('["None"]')},
         "firewall.tf", {"firewall.tf": [5]}),
        ("unchanged competing JSON firewall",
         {"account.tf": account(inline('["None"]')), "other.tf.json": make_firewall(["AzureServices"])},
         "account.tf", {}),
        ("unchanged competing JSON firewall with escaped resource kind",
         {"account.tf": account(inline('["None"]')),
          "other.tf.json": make_firewall(["AzureServices"]).replace(STANDALONE, r"azurerm\u005fstorage_account_network_rules")},
         "account.tf", {}),
        ("unchanged unresolvable competing firewall",
         {"account.tf": account(inline('["None"]')), "other.tf": split('["AzureServices"]', owner="var.owner_id"),
          "variables.tf": VARIABLES}, "account.tf", {}),
    )
    scope = {"paths": ["account.tf"], "resourceTypes": [ACCOUNT]}
    if check:
        scope["checks"] = [check]
    policies = {policy_key: [scope]} if candidate else {}
    cases = []
    for idx, (label, files, changed, expected) in enumerate(scenarios):
        repo = temporary / f"unchanged-{idx}"
        repo.mkdir()
        git(repo, "init", "-q")
        write(repo, ".autoreview/config.yaml",
              (json.dumps({"artifactChecks": {"terraformPolicies": policies}}) + "\n").encode())
        for path, body in files.items():
            write(repo, path, body.encode())
        base = commit(repo, "Already managed storage fixture")
        body = files[changed].removesuffix("}\n")
        write(repo, changed, (body + '  tags = { owner = "updated" }\n}\n').encode()
              if changed == "account.tf" else ('\n' + files[changed].replace('["None"]', '["Metrics"]')).encode())
        if changed == "firewall.tf":
            expected = {changed: [6]}
        case = run(cli, temporary, repo, base, label, policies, candidate or FIREWALL)
        assert case["hits"].get(FIREWALL, {}) == {}, (label, case["hits"])
        if candidate:
            assert case["hits"].get(candidate, {}) == expected, (label, case["hits"], expected)
        case["proposed_bypass_anchors"] = expected
        cases.append(case)
    return cases


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("upstream", type=Path)
    parser.add_argument("checkout", type=Path)
    parser.add_argument("--checkpoint", default=CHECKPOINT)
    parser.add_argument("--candidate", nargs="?", const=FAMILY, help="Run proposed rule assertions")
    parser.add_argument("--policy-key", default=POLICY)
    parser.add_argument("--check", help="Optional check enum for a shared policy")
    parser.add_argument("--receipt", type=Path, required=True)
    args = parser.parse_args()
    cli = args.cli.resolve(strict=True)
    digest = sha(cli.read_bytes())
    assert git(args.checkout, "rev-parse", "HEAD").decode().strip() == args.checkpoint
    assert git(args.upstream, "rev-parse", PIN).decode().strip() == PIN
    if not args.candidate:
        assert digest == CLI_HASH
    with tempfile.TemporaryDirectory(prefix="storage-trusted-bypass-") as folder:
        temporary = Path(folder)
        repo = temporary / "all"
        repo.mkdir()
        git(repo, "init", "-q")
        base = commit(repo, "Empty fixture base")
        pin, controls, expected, firewalls = stage_all(repo, args.upstream)
        cases = inspect_all(cli, temporary, repo, base, args.candidate, args.policy_key, args.check,
                            expected, firewalls)
        cases.extend(inspect_unchanged(cli, temporary, args.candidate, args.policy_key, args.check))
    receipt = {"source_checkout": args.checkpoint, "cli_sha256": digest, "semgrep_pin": PIN,
               "pinned_fixture": pin, "controls": controls, "proposed_bypass_anchors": expected,
               "cases": cases}
    args.receipt.write_text(json.dumps(receipt, indent=2) + "\n")


if __name__ == "__main__":
    main()
