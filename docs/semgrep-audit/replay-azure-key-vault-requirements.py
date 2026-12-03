"""Replay seven Key Vault declaration rules with exact native findings."""

import argparse
import hashlib
import json
from pathlib import Path
import runpy
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
RULE = "terraform-azure-key-vault-requirements"
POLICY = "azureKeyVaultRequirements"
KEY = "azurerm_key_vault_key"
SECRET = "azurerm_key_vault_secret"
SHARED = runpy.run_path(str(Path(__file__).with_name("replay-gke-operations-policy.py")))
git, commit, write, replay = (SHARED[name] for name in ("git", "commit", "write", "replay"))

# Category, pinned rule, Terraform kind, configured check, upstream positive
# resource line, upstream clean resource lines, expected native line.
RAW = (
    ("best-practice", "azure-secret-content-type", SECRET,
     "secretContentType", 3, (14,), 3),
    ("best-practice", "azure-secret-expiration-date", SECRET,
     "secretExpiration", 3, (14,), 3),
    ("security", "azure-key-no-expiration-date", KEY,
     "keyExpiration", 3, (20,), 3),
    ("security", "azure-key-backedby-hsm", KEY,
     "hardwareBackedKey", 3, (20, 38), 6),
    ("security/keyvault", "keyvault-content-type-for-secret", SECRET,
     "secretContentType", 9, (1,), 9),
    ("security/keyvault", "keyvault-ensure-key-expires", KEY,
     "keyExpiration", 19, (1,), 19),
    ("security/keyvault", "keyvault-ensure-secret-expires", SECRET,
     "secretExpiration", 19, (1, 36, 54), 19),
)

SECRET_INPUTS = '''variable "vault_id" {
  type = string
}
variable "secret_input" {
  type      = string
  sensitive = true
}
'''
KEY_INPUTS = '''variable "vault_id" {
  type = string
}
'''


def secret(name, setting="", marker=""):
    header = f'resource "{SECRET}" "{name}" {{{marker}'
    return f'''{header}
  name             = "{name.replace("_", "-")}"
  key_vault_id     = var.vault_id
  value_wo         = var.secret_input
  value_wo_version = 1
{setting}
}}
'''


def key(name, *, backing='"RSA"', settings="", marker="", type_marker=""):
    header = f'resource "{KEY}" "{name}" {{{marker}'
    size = 'curve    = "P-256"' if backing in ('"EC"', '"EC-HSM"') else "key_size = 2048"
    return f'''{header}
  name         = "{name.replace("_", "-")}"
  key_vault_id = var.vault_id
  key_type     = {backing}{type_marker}
  {size}
  key_opts     = ["sign", "verify"]
{settings}
}}
'''


CONTROLS = {
    "secret-metadata.tf": (SECRET, "secretContentType", "\n".join((
        SECRET_INPUTS,
        'variable "secret_content_type" { type = string }\n',
        secret("metadata_omitted", marker=" # hit"),
        secret("metadata_empty", '  content_type = " " # hit'),
        secret("metadata_present", '  content_type = "application/json"'),
        secret("metadata_computed", "  content_type = var.secret_content_type"),
        '''data "azurerm_key_vault_secret" "external" {
  name         = "external"
  key_vault_id = var.vault_id
}
''',
    ))),
    "secret-expiration.tf": (SECRET, "secretExpiration", "\n".join((
        SECRET_INPUTS,
        'variable "secret_expiry" { type = string }\n',
        secret("expiry_omitted", marker=" # hit"),
        secret("expiry_unset", "  expiration_date = null # hit"),
        secret("expiry_present", '  expiration_date = "2036-01-01T00:00:00Z"'),
        secret("expiry_computed", "  expiration_date = var.secret_expiry"),
    ))),
    "key-expiration.tf": (KEY, "keyExpiration", "\n".join((
        KEY_INPUTS,
        'variable "key_expiry" { type = string }\n',
        key("expiry_omitted", marker=" # hit"),
        key("rotation_without_current_expiry", marker=" # hit", settings='''  rotation_policy {
    automatic {
      time_after_creation = "P60D"
    }
    expire_after = "P90D"
  }'''),
        key("expiry_present", settings='  expiration_date = "2036-01-01T00:00:00Z"'),
        key("expiry_computed", settings="  expiration_date = var.key_expiry"),
    ))),
    "key-backing.tf": (KEY, "hardwareBackedKey", "\n".join((
        KEY_INPUTS,
        'variable "key_type" { type = string }\n',
        key("software_rsa", type_marker=" # hit"),
        key("hardware_rsa", backing='"RSA-HSM"'),
        key("hardware_ec", backing='"EC-HSM"'),
        key("backing_computed", backing="var.key_type"),
        '''data "azurerm_key_vault_key" "external" {
  name         = "external"
  key_vault_id = var.vault_id
}
''',
    ))),
}


def stage(repo, upstream):
    fixtures, scopes, expected = [], [], {}
    for category, upstream_id, kind, check, positive, clean, hit in RAW:
        stem = f"terraform/azure/{category}/{upstream_id}"
        definition = git(upstream, "show", f"{PIN}:{stem}.yaml")
        source = git(upstream, "show", f"{PIN}:{stem}.tf")
        lines = source.decode().splitlines()
        assert f"id: {upstream_id}".encode() in definition, stem
        assert lines[positive - 2] == f"# ruleid: {upstream_id}", stem
        assert all(lines[line - 1].startswith(f'resource "{kind}"') for line in clean), stem
        path = f"prod/{upstream_id}.tf"
        write(repo, path, source)
        write(repo, f"dev/{upstream_id}.tf", source)
        scopes.append({"paths": [path], "resourceTypes": [kind], "checks": [check]})
        expected[path] = [hit]
        fixtures.append({
            "upstream_id": upstream_id,
            "upstream_definition": stem + ".yaml",
            "upstream_fixture": stem + ".tf",
            "definition_sha256": hashlib.sha256(definition).hexdigest(),
            "fixture_sha256": hashlib.sha256(source).hexdigest(),
            "pinned_positive_resource": positive,
            "pinned_clean_resources": clean,
        })
    for name, (kind, check, source) in CONTROLS.items():
        path = f"prod/controls/{name}"
        write(repo, path, source.encode())
        scopes.append({"paths": [path], "resourceTypes": [kind], "checks": [check]})
        expected[path] = [line for line, value in enumerate(source.splitlines(), 1)
                          if value.endswith("# hit")]
    return fixtures, scopes, expected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("upstream", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("detector_commit")
    parser.add_argument("--baseline", action="store_true", help="Replay the policy-off case alone.")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="autoreview-azure-key-vault-") as directory:
        output = Path(directory)
        repo = output / "repo"
        repo.mkdir()
        git(repo, "init", "-q")
        base = commit(repo, "Empty base")
        fixtures, scopes, expected = stage(repo, args.upstream)
        configured = [("policy off", [], {})]
        if not args.baseline:
            configured.extend((
                ("matching policy", scopes, expected),
                ("nonmatching path", [{**scope, "paths": ["stage/**"]} for scope in scopes], {}),
                ("different resource", [{**scope, "resourceTypes": ["azurerm_key_vault"]}
                                        for scope in scopes], {}),
                ("resource type omitted", [{key: value for key, value in scope.items()
                                            if key != "resourceTypes"} for scope in scopes], expected),
            ))
        cases = []
        policy = "azureDefenderStandardPricing" if args.baseline else POLICY
        for label, selected, hits in configured:
            case = replay(args.cli, repo, output, base, label, selected, policy=policy, rule=RULE)
            assert case["exact_native_hits"] == hits, (case, hits)
            cases.append(case)
    print(json.dumps({
        "semgrep_pin": PIN,
        "detector_commit": args.detector_commit,
        "cli_sha256": hashlib.sha256(args.cli.read_bytes()).hexdigest(),
        "native_rule_id": RULE,
        "pinned_fixtures": fixtures,
        "fixture_semantics": [
            (
                "Content type is secret metadata. The scoped check rejects omission, null and blank "
                "values, including secrets that use the write-only value field. The policy reads "
                "only the metadata declaration."
            ),
            (
                "Expiration checks an explicit declaration for the current key or secret version. "
                "Several raw clean pins use historical dates. The policy checks presence while "
                "calendar validity, elapsed lifetime and rotation operations need separate evidence."
            ),
            (
                "Rotation expiry applies to newly rotated key versions, so a rotation policy "
                "with no expiration date on the current version remains a finding."
            ),
            (
                "The HSM policy distinguishes supported literal AzureRM key types and skips "
                "unresolved backing types. Deployment eligibility depends on the selected vault "
                "and migration plan."
            ),
        ],
        "cases": cases,
    }, indent=2))


if __name__ == "__main__":
    main()
