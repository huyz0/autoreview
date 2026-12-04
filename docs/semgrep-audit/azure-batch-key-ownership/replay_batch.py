"""Compare exact Batch account key scope on an archived or integrated static CLI."""

import argparse
import hashlib
import json
from pathlib import Path
import sys
import tempfile

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "azure-variable-account-encryption"))

from matrix import (  # noqa: E402
    BATCH, CONTROLS, COSMOS, IDENTITY, INPUTS, KEY, STORE, VAULT_FILES as EXISTING_VAULT_FILES, VERSIONED_KEY, batch,
    batch_patch, cosmos,
)
from replay import PIN, commit, configure, git, run, write  # noqa: E402

UPSTREAM = "azure-batchaccount-uses-keyvault-encrpytion"
CHECKOUT = "9e4a4035a373d37ab64154f3b1f93b6469e7da3a"
CLI_COMMIT = "b60831240f00b1e906b51a75643dc81badf7709e"
CLI_SHA = "5a824bd342781cab987210f000e686e135ab9f1ddcb7a6914fa9583694b7aae8"
KEY_RULE = "terraform-explicit-encryption-key-required"
VAULT_NETWORK = "terraform-azure-key-vault-open-firewall"
ALLOCATION_VAULT = '"UserSubscription"'
ARM_TYPE = "Microsoft.Batch/batchAccounts@2025-06-01"
SYSTEM_IDENTITY = '  identity {\n    type = "SystemAssigned"\n  }\n'
BATCH_ID = "azurerm_batch_account.fixture.id"
BATCH_PRINCIPAL = "azurerm_batch_account.fixture.identity[0].principal_id"
LITERAL_KEY = '"https://audit-governed-vault.vault.azure.net/keys/audit-data-key"'
VAULT_FILES = {
    path: contents.replace("  soft_delete_retention_days = 90",
                            "  rbac_authorization_enabled = false\n  soft_delete_retention_days = 90")
    for path, contents in EXISTING_VAULT_FILES.items()
}


def digest(contents):
    return hashlib.sha256(contents).hexdigest()


def final_line(body, lines):
    return body.removesuffix("}\n") + lines + "}\n"


def patch_properties(text, target=BATCH_ID, label="encryption"):
    return (
        f'resource "azapi_update_resource" "{label}" {{\n'
        f'  type        = "{ARM_TYPE}"\n'
        f"  resource_id = {target}\n"
        f"  body = {{\n    properties = {{\n{text}    }}\n  }}\n}}\n"
    )


def system_vault(principal=BATCH_PRINCIPAL):
    initial = VAULT_FILES["vault.tf"]
    vault = initial.split('resource "azurerm_key_vault" "fixture" {', 1)[1].split("  access_policy {")[0]
    key = initial.split('resource "azurerm_key_vault_key" "cmk" {', 1)[1].rstrip()
    return (
        'resource "azurerm_key_vault" "fixture" {' + vault + '}\n'
        'resource "azurerm_key_vault_access_policy" "deployer" {\n'
        '  key_vault_id = azurerm_key_vault.fixture.id\n'
        '  tenant_id    = var.tenant_id\n'
        '  object_id    = var.deployer_id\n'
        '  key_permissions = ["Create", "Get", "Delete", "Recover", "Update", "List"]\n'
        '}\n'
        'resource "azurerm_key_vault_access_policy" "batch" {\n'
        '  key_vault_id = azurerm_key_vault.fixture.id\n'
        '  tenant_id    = var.tenant_id\n'
        f'  object_id    = {principal}\n'
        '  key_permissions = ["Get", "WrapKey", "UnwrapKey"]\n'
        '}\n'
        'resource "azurerm_key_vault_key" "cmk" {' +
        key.removesuffix("}") + "  depends_on = [azurerm_key_vault_access_policy.deployer]\n}\n"
    )


def system_patch(target=BATCH_ID, key=KEY):
    return final_line(batch_patch(target, key=key),
                      "  depends_on = [azurerm_key_vault_access_policy.batch]\n")


def json_patch(body, target=BATCH_ID):
    payload = {"type": ARM_TYPE, "resource_id": "\x24{" + target + "}", "body": body,
               "depends_on": ["azurerm_key_vault_access_policy.batch"]}
    return json.dumps({"resource": {"azapi_update_resource": {"encryption": payload}}}, indent=2) + "\n"


def azapi_account(key=None):
    encryption = "" if key is None else f'''      encryption = {{
        keySource = "Microsoft.KeyVault"
        keyVaultProperties = {{ keyIdentifier = {key} }}
      }}
'''
    return f'''resource "azapi_resource" "batch" {{
  type      = "{ARM_TYPE}"
  name      = "auditbatchazapi"
  parent_id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/audit-cmk"
  location  = "eastus"
  identity {{
    type         = "UserAssigned"
    identity_ids = [azurerm_user_assigned_identity.cmk.id]
  }}
  body = {{
    properties = {{
      poolAllocationMode = "BatchService"
{encryption}    }}
  }}
}}
'''


def fixtures():
    local = batch(identity=SYSTEM_IDENTITY, lifecycle=True)
    vault_system = {"vault.tf": system_vault()}
    explicit_platform = '      encryption = { keySource = "Microsoft.Batch" }\n'
    linked_cmk = {"batch.tf": local, "patch.tf": system_patch(), **vault_system}
    named_other = batch(label="other", identity=SYSTEM_IDENTITY, lifecycle=True)
    shared = batch_patch().replace('"Microsoft.KeyVault"', "var.batch_key_source")
    selected = {
        "platform-default": {"batch.tf": batch()},
        "allocation-reference": {"batch.tf": batch(allocation=ALLOCATION_VAULT, vault=True), **VAULT_FILES},
        "storage-artifact-key": {"batch.tf": batch(storage=True), "storage.tf": STORE, **VAULT_FILES},
        "inline-versionless": {"batch.tf": batch(key=KEY, identity=IDENTITY), **VAULT_FILES},
        "inline-versioned": {"batch.tf": batch(key=VERSIONED_KEY, identity=IDENTITY), **VAULT_FILES},
        "inline-computed-key": {"batch.tf": batch(key="var.key_uri", identity=IDENTITY), **VAULT_FILES},
        "inline-computed-identity": {"batch.tf": batch(key=KEY, identity=IDENTITY.replace(
            '[azurerm_user_assigned_identity.cmk.id]', 'var.cmk_identity_ids')), **VAULT_FILES},
        "inline-dynamic-encryption": {"batch.tf": batch(computed=True, identity=IDENTITY), **VAULT_FILES},
        "inline-key-literal": {"batch.tf": batch(key=LITERAL_KEY, identity=IDENTITY), **VAULT_FILES},
        "matched-system-azapi": linked_cmk,
        "matched-system-json-azapi": {
            "batch.tf": local,
            "patch.tf.json": json_patch({"properties": {"encryption": {
                "keySource": "Microsoft.KeyVault",
                "keyVaultProperties": {"keyIdentifier": "\x24{" + KEY + "}"},
            }}}),
            **vault_system,
        },
        "platform-delegated": {"batch.tf": local, "patch.tf": patch_properties(explicit_platform)},
        "known-unrelated-field": {"batch.tf": batch(), "patch.tf": patch_properties(
            '      publicNetworkAccess = "Disabled"\n')},
        "unrelated-batch-owner": {"batch.tf": batch(), "other.tf": named_other,
            "patch.tf": system_patch("azurerm_batch_account.other.id"),
            "vault.tf": system_vault("azurerm_batch_account.other.identity[0].principal_id")},
        "computed-owner": {"batch.tf": batch(identity=SYSTEM_IDENTITY),
            "patch.tf": batch_patch("var.batch_resource_id")},
        "literal-external-owner": {"batch.tf": batch(identity=SYSTEM_IDENTITY),
            "patch.tf": batch_patch('"/subscriptions/00000000-0000-0000-0000-000000000000/'
                                    'resourceGroups/external/providers/Microsoft.Batch/batchAccounts/'
                                    'sharedbatch"')},
        "computed-mode": {"batch.tf": local, "patch.tf": shared, **vault_system},
        "computed-key": {"batch.tf": local, "patch.tf": system_patch(key="var.key_uri"), **vault_system},
        "unknown-body": {"batch.tf": local, "patch.tf": batch_patch().split("  body = {", 1)[0]
            + "  body = var.batch_patch_body\n}\n"},
        "local-vault-other-purpose": {"batch.tf": batch(), **VAULT_FILES},
        "allocation-vault-arm-patch": {"batch.tf": batch(allocation=ALLOCATION_VAULT, vault=True),
            "patch.tf": patch_properties('      keyVaultReference = { id = azurerm_key_vault.fixture.id, '
                                         'url = azurerm_key_vault.fixture.vault_uri }\n'), **VAULT_FILES},
        "two-writers": {**linked_cmk, "competing.tf": patch_properties(explicit_platform, label="platform")},
        "overridden": {**linked_cmk, "batch_override.tf": patch_properties(explicit_platform)},
        "provider-key-and-arm-writer": {
            "batch.tf": batch(key=KEY, identity=IDENTITY),
            "patch.tf": patch_properties(explicit_platform),
            **VAULT_FILES,
        },
        "delegate-unproven": {"batch.tf": local},
        "direct-azapi-clean": {"batch.tf": azapi_account(KEY), **VAULT_FILES},
        "direct-azapi-platform": {"batch.tf": azapi_account(), **VAULT_FILES},
    }
    proposed = {
        "platform-default", "allocation-reference", "storage-artifact-key", "platform-delegated",
        "known-unrelated-field", "unrelated-batch-owner", "local-vault-other-purpose",
        "allocation-vault-arm-patch",
    }
    return selected, proposed


MORE_INPUTS = (
    INPUTS + 'variable "cmk_identity_ids" { type = list(string) }\n'
    'variable "batch_key_source" { type = string }\nvariable "batch_patch_body" { type = any }\n'
)


def stage(repo, upstream):
    base_path = f"terraform/azure/security/{UPSTREAM}"
    rule = git(upstream, "show", f"{PIN}:{base_path}.yaml")
    fixture = git(upstream, "show", f"{PIN}:{base_path}.tf")
    assert any(line.strip() == f"- id: {UPSTREAM}" for line in rule.decode().splitlines())
    assert tuple(i + 1 for i, line in enumerate(fixture.decode().splitlines(), 1)
                 if line == f"# ruleid: {UPSTREAM}") == (3,)
    raw_path = "pinned/batch/main.tf"
    write(repo, raw_path, fixture)
    selected, expected = fixtures()
    controls, proposed = {}, {}
    for scope in ("prod", "dev"):
        for label, files in selected.items():
            for name, body in files.items():
                path = f"{scope}/batch/{label}/{name}"
                data = body.encode()
                write(repo, path, data)
                controls[path] = digest(data)
                if scope == "prod" and label in expected and name == "batch.tf":
                    proposed[path] = [1]
            write(repo, f"{scope}/batch/{label}/variables.tf", MORE_INPUTS.encode())
    cosmos_path = "prod/calibration/cosmos/main.tf"
    backup_path = "prod/calibration/aws/backup.tf"
    write(repo, cosmos_path, cosmos().encode())
    write(repo, backup_path, CONTROLS["controls/existing-key-policy"]["backup.tf"].encode())
    pinned = {"id": UPSTREAM, "definition": f"{base_path}.yaml", "fixture": f"{base_path}.tf",
              "definition_sha256": digest(rule), "fixture_sha256": digest(fixture),
              "raw_path": raw_path, "positive": [3], "clean": [16]}
    return pinned, controls, proposed, {cosmos_path: [1], backup_path: [1]}


def expect(cli, repo, out, base, label, policy, expected, selector=KEY_RULE):
    configure(repo, policy)
    result = run(cli, repo, out, base, label, selector)
    assert not result["analysis_coverage"], result["analysis_coverage"]
    hits = result["native_hits"]
    assert hits.get(KEY_RULE, {}) == expected, (label, hits.get(KEY_RULE, {}), expected)
    changes = git(repo, "diff", "--name-only", base, result["fixture_head"]).decode().splitlines()
    expected_open_vaults = {
        path: [i for i, line in enumerate((repo / path).read_text().splitlines(), 1)
               if line.startswith('resource "azurerm_key_vault" ')]
        for path in changes if Path(path).name == "vault.tf"
    }
    assert hits.get(VAULT_NETWORK, {}) == expected_open_vaults, (
        label, hits.get(VAULT_NETWORK, {}), expected_open_vaults,
    )
    accepted = {KEY_RULE, VAULT_NETWORK, "duplicate-code-block", "duplicate-code-block-cross-file"}
    assert set(hits) <= accepted, (label, set(hits) - accepted)
    return result


def policy(paths, kinds):
    return {"explicitEncryptionKeys": [{"paths": paths, "resourceTypes": kinds}]}


def sibling_replays(cli, out, candidate):
    linked, _ = fixtures()
    protected = linked["matched-system-azapi"]
    uncovered = linked["platform-delegated"]
    cases = (
        ("selected changed account with unchanged complete patch", protected, "batch.tf", False),
        ("selected changed account with unchanged platform patch", uncovered, "batch.tf", True),
        ("changed platform patch and unchanged selected account", protected, "patch.tf", True),
        ("unchanged overriding declaration", linked["overridden"], "batch.tf", False),
        ("unchanged writer for a different account", linked["unrelated-batch-owner"], "batch.tf", True),
    )
    records = []
    config = policy(["batch.tf"], [BATCH])
    for index, (label, files, changed, would_find) in enumerate(cases):
        repo = out / f"sibling-{index}"
        repo.mkdir()
        git(repo, "init", "-q")
        configure(repo, config)
        for path, content in files.items():
            write(repo, path, content.encode())
        base = commit(repo, "Already deployed declarative fixture")
        body = patch_properties('      encryption = { keySource = "Microsoft.Batch" }\n')
        if changed == "batch.tf":
            body = final_line(files[changed], '  tags = { scope = "first-change" }\n')
        write(repo, changed, body.encode())
        proposed = {"batch.tf": [1]} if would_find else {}
        result = expect(cli, repo, out, base, label, config, proposed if candidate else {})
        result["proposed_batch_findings"] = proposed
        records.append(result)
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
    digest_cli = digest(cli.read_bytes())
    assert git(args.checkout, "rev-parse", "HEAD").decode().strip() == args.checkpoint
    assert git(args.upstream, "rev-parse", PIN).decode().strip() == PIN
    if not args.candidate:
        assert digest_cli == CLI_SHA
    with tempfile.TemporaryDirectory(prefix="azure-batch-key-") as temp:
        out = Path(temp)
        repo = out / "all"
        repo.mkdir()
        git(repo, "init", "-q")
        base = commit(repo, "Empty fixture base")
        pin, controls, proposed, calibration = stage(repo, args.upstream)
        selected_batch = proposed if args.candidate else {}
        selected = ["prod/batch/**/batch.tf"]
        cases = [
            expect(cli, repo, out, base, "all static rules, key policy off", {}, {}, None),
            expect(cli, repo, out, base, "exact explicit key on, Batch only", policy(selected, [BATCH]),
                   selected_batch),
            expect(cli, repo, out, base, "exact explicit key on, comparable supported kinds",
                   policy(["prod/calibration/**"], [COSMOS, "aws_backup_vault"]), calibration),
            expect(cli, repo, out, base, "exact explicit key on, Batch and supported kinds",
                   policy([*selected, "prod/calibration/**"], [BATCH, COSMOS, "aws_backup_vault"]),
                   selected_batch | calibration),
            expect(cli, repo, out, base, "exact explicit key, wrong account scope",
                   policy(selected, ["azurerm_storage_account"]), {}),
            expect(cli, repo, out, base, "exact explicit key, only patch path selected",
                   policy(["prod/batch/**/patch.tf"], [BATCH, "azapi_update_resource"]), {}),
            expect(cli, repo, out, base, "exact explicit key, scope excluded",
                   policy(["excluded/**"], [BATCH]), {}),
        ]
        cases.extend(sibling_replays(cli, out, args.candidate))
    receipt = {"source": args.checkpoint, "semgrep_pin": PIN, "archive_cli_commit": CLI_COMMIT,
               "execution": "candidate" if args.candidate else "baseline", "cli_sha256": digest_cli,
               "rule": KEY_RULE, "pin": pin, "controls": controls,
               "proposed_batch_findings": proposed, "cases": cases}
    args.receipt.write_text(json.dumps(receipt, indent=2) + "\n")


if __name__ == "__main__":
    main()
