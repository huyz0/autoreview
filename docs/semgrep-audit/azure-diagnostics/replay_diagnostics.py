"""Replay pinned Azure Queue logging and VM extension rules and current-schema controls."""

import argparse
import json
from pathlib import Path
import sys
import tempfile
from textwrap import dedent

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "azure-service-fabric"))
from replay import PIN, commit, git, run, sha, write

CHECKOUT = "862a464606e63e1b7afa9a7653d0f2882ae0f430"
ARCHIVE = "10b9a5efe5e293d116e1f62a7845deab9d3af55b"
ARCHIVE_DIGEST = "bcda812711f144c43fd0f97a82dd08089e833176b8d83ab7d4117191b9ed8169"
QUEUE = "storage-queue-services-logging"
EXTENSION = "azure-instance-extensions"
DIAGNOSTIC = "azurerm_monitor_diagnostic_setting"
LINUX = "azurerm_linux_virtual_machine"
WINDOWS = "azurerm_windows_virtual_machine"
ACCOUNT = "azurerm_storage_account"
HTTP_NATIVE = "terraform-azure-storage-allows-http"
DEPLOYMENT_NATIVE = "terraform-azure-deployment-requirements"
ACTIONS = ("StorageRead", "StorageWrite", "StorageDelete")
ACCOUNT_REFERENCE = "\x24{azurerm_storage_account.data.id}"
QUEUE_TARGET = f'"{ACCOUNT_REFERENCE}/queueServices/default"'
WORKSPACE = '"/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-logging/providers/Microsoft.OperationalInsights/workspaces/audit-log-workspace"'

RAW = {
    QUEUE: ("terraform/azure/security/storage", (19,), (1,)),
    EXTENSION: ("terraform/azure/security", (45, 65, 87, 107), (2, 23)),
}

VARIABLES = '''
variable "vm_password" {
  type      = string
  sensitive = true
}
variable "ssh_public_key" { type = string }
variable "nic_id" { type = string }
variable "os_disk_id" { type = string }
variable "enable_extensions" { type = bool }
variable "provision_agent" { type = bool }
variable "diagnostic_target" { type = string }
variable "diagnostic_action" { type = string }
variable "workspace_id" { type = string }
'''.lstrip()


def tf(body):
    return dedent(body).strip() + "\n"


def storage(kind="StorageV2", tls=True, body=""):
    tier = "Premium" if kind in ("BlockBlobStorage", "FileStorage") else "Standard"
    extra = "" if tls else "  https_traffic_only_enabled = false # http-native\n"
    return f'''resource "{ACCOUNT}" "data" {{
  name                            = "auditqueuedata01"
  resource_group_name             = "rg-queue"
  location                        = "westus2"
  account_kind                    = "{kind}"
  account_tier                    = "{tier}"
  account_replication_type        = "LRS"
  allow_nested_items_to_be_public = false
{extra}{body}}}
'''


def monitor(actions=ACTIONS, target=QUEUE_TARGET, group=None, workspace=WORKSPACE, name="queue"):
    return (
        f'resource "{DIAGNOSTIC}" "{name}" {{\n'
        f'  name                       = "{name}-audit"\n'
        f'  target_resource_id         = {target}\n'
        f'  log_analytics_workspace_id = {workspace}\n'
        + "".join(f'  enabled_log {{ category = "{action}" }}\n' for action in actions)
        + (f'  enabled_log {{ category_group = "{group}" }}\n' if group else "")
        + ('  enabled_metric { category = "Transaction" }\n' if not actions and not group else "")
        + "}\n"
    )


def log_json():
    payload = {"name": "queue-audit", "target_resource_id": QUEUE_TARGET.strip('"'),
               "log_analytics_workspace_id": WORKSPACE.strip('"'),
               "enabled_log": [{"category": a} for a in ACTIONS]}
    return json.dumps({"resource": {DIAGNOSTIC: {"queue": payload}}}, indent=2) + "\n"


def legacy_queue(delete="true", read="true", write_value="true"):
    return f'''  queue_properties {{
    logging {{
      delete  = {delete}
      read    = {read}
      write   = {write_value}
      version = "1.0"
    }}
  }}
'''


def linked_classic(delete="true", owner="azurerm_storage_account.data.id"):
    analytics = legacy_queue(delete=delete).splitlines()[1:-1]
    return (
        'resource "azurerm_storage_account_queue_properties" "legacy" {\n'
        f'  storage_account_id = {owner}\n'
        + "\n".join(line[2:] for line in analytics) + "\n}\n"
    )


LEGACY_PROVIDER = tf("""
terraform {
  required_providers {
    azurerm = {
      source = "hashicorp/azurerm"
      version = "~> 4.49"
    }
  }
}
""")


def vm(kind=LINUX, setting=None, agent=None, specialized=False):
    resource = f'''resource "{kind}" "test" {{
  name                  = "az-audit-vm"
  location              = "westus2"
  resource_group_name   = "rg-compute"
  size                  = "Standard_D2s_v5"
  network_interface_ids = [var.nic_id]
'''
    if specialized:
        return resource + "  os_managed_disk_id = var.os_disk_id\n}\n"
    os = "linux" if kind == LINUX else "windows"
    resource += f'  admin_username = "audituser"\n'
    if os == "windows":
        resource += tf('''
          admin_password = var.vm_password
          source_image_reference {
            publisher = "MicrosoftWindowsServer"
            offer     = "WindowsServer"
            sku       = "2022-datacenter-azure-edition"
            version   = "latest"
          }
        ''')
    else:
        resource += tf('''
          admin_ssh_key {
            username   = "audituser"
            public_key = var.ssh_public_key
          }
          source_image_reference {
            publisher = "Canonical"
            offer     = "0001-com-ubuntu-server-jammy"
            sku       = "22_04-lts-gen2"
            version   = "latest"
          }
        ''')
    if setting is not None:
        resource += f"  allow_extension_operations = {setting}\n"
    if agent is not None:
        resource += f"  provision_vm_agent = {agent}\n"
    return resource + tf('''
      os_disk {
        caching              = "ReadWrite"
        storage_account_type = "Standard_LRS"
      }
      }
    ''')


def stage(repo, upstream):
    pins, folders = [], {}
    for rule, (directory, positive, clean) in RAW.items():
        semgrep = f"{directory}/{rule}"
        definition = git(upstream, "show", f"{PIN}:{semgrep}.yaml")
        fixture = git(upstream, "show", f"{PIN}:{semgrep}.tf")
        position = tuple(i + 1 for i, line in enumerate(fixture.decode().splitlines(), 1)
                         if line == f"# ruleid: {rule}")
        assert position == positive
        path = f"pinned/{rule}/main.tf"
        write(repo, path, fixture)
        pins.append({"definition_path": f"{semgrep}.yaml", "definition_hash": sha(definition),
                     "tf_fixture_hash": sha(fixture), "upstream_id": rule, "fixture_path": path,
                     "pinned_positive_lines": positive, "pinned_clean_lines": clean})
    workspace = WORKSPACE
    queues = {
        "absent": {"account.tf": storage()},
        "matched": {"account.tf": storage(), "diagnostic.tf": monitor()},
        "matched-json": {"account.tf": storage(), "diagnostic.tf.json": log_json()},
        "partial": {"account.tf": storage(), "diagnostic.tf": monitor(ACTIONS[:2])},
        "metrics-only": {"account.tf": storage(), "diagnostic.tf": monitor(())},
        "wrong-service": {"account.tf": storage(), "diagnostic.tf": monitor(target=QUEUE_TARGET.replace("queueServices", "blobServices"))},
        "account-target": {"account.tf": storage(), "diagnostic.tf": monitor(target=f'"{ACCOUNT_REFERENCE}"')},
        "external-target": {"account.tf": storage(), "diagnostic.tf": monitor(target="var.diagnostic_target")},
        "computed-category": {"account.tf": storage(), "diagnostic.tf": monitor(ACTIONS[:2]).replace(
            '  enabled_log { category = "StorageWrite" }',
            '  enabled_log { category = var.diagnostic_action }')},
        "dynamic-categories": {"account.tf": storage(), "diagnostic.tf": monitor(ACTIONS[:2]).removesuffix("}\n") +
            '  dynamic "enabled_log" {\n    for_each = toset(["StorageDelete"])\n'
            '    content { category = enabled_log.value }\n  }\n}\n'},
        "group-unproven": {"account.tf": storage(), "diagnostic.tf": monitor((), group="allLogs")},
        "sink-unproven": {"account.tf": storage(), "diagnostic.tf": monitor(workspace="var.workspace_id")},
        "sibling-split": {"account.tf": storage(), "primary.tf": monitor(ACTIONS[:2], workspace=workspace),
            "delete.tf": monitor(ACTIONS[2:], workspace=workspace, name="queue-delete")},
        "wrong-owner": {"account.tf": storage(),
            "other.tf": storage().replace('"data" {', '"other" {').replace("auditqueuedata01", "auditqueuedata02"),
            "diagnostic.tf": monitor(target=QUEUE_TARGET.replace(".data.id", ".other.id"))},
        "no-queue-blob": {"account.tf": storage("BlockBlobStorage")},
        "no-queue-file": {"account.tf": storage("FileStorage")},
        "legacy-full": {"account.tf": storage(body=legacy_queue()), "versions.tf": LEGACY_PROVIDER},
        "legacy-disabled-action": {"account.tf": storage(body=legacy_queue(delete="false")),
            "versions.tf": LEGACY_PROVIDER},
        "legacy-removed-inline": {"account.tf": storage(body=legacy_queue())},
        "linked-classic-full": {"account.tf": storage(), "analytics.tf": linked_classic()},
        "linked-classic-disabled": {"account.tf": storage(), "analytics.tf": linked_classic(delete="false")},
        "linked-classic-unknown-owner": {"account.tf": storage(),
            "analytics.tf": linked_classic(owner="var.diagnostic_target")},
        "linked-classic-duplicate": {"account.tf": storage(), "analytics.tf": linked_classic(delete="false"),
            "other.tf": linked_classic().replace('"legacy" {', '"duplicate" {')},
        "other-owner-azapi": {"account.tf": storage(), "diagnostic.tf": f'''resource "azapi_resource" "queue_diagnostics" {{
  type      = "Microsoft.Insights/diagnosticSettings@2021-05-01-preview"
  name      = "queue-audit"
  parent_id = {QUEUE_TARGET}
  body = {{
    properties = {{
      workspaceId = {workspace}
      logs = [
        {{ category = "StorageRead", enabled = true }},
        {{ category = "StorageWrite", enabled = true }},
        {{ category = "StorageDelete", enabled = true }}
      ]
    }}
  }}
}}
'''},
        "independent-http": {"account.tf": storage(tls=False), "diagnostic.tf": monitor()},
    }
    extensions = {
        "linux-default": vm(),
        "linux-enabled": vm(setting="true"),
        "windows-default": vm(WINDOWS),
        "windows-enabled": vm(WINDOWS, "true"),
        "windows-null": vm(WINDOWS, "null"),
        "linux-disabled": vm(setting="false"),
        "windows-disabled": vm(WINDOWS, "false"),
        "no-agent": vm(setting="false", agent="false"),
        "agent-unknown": vm(setting="true", agent="var.provision_agent"),
        "computed": vm(setting="var.enable_extensions"),
        "specialized-linux": vm(specialized=True),
        "specialized-windows": vm(WINDOWS, specialized=True),
        "approved-extension-required": vm() + tf('''
          resource "azurerm_virtual_machine_extension" "managed_monitoring" {
            name                       = "AzureMonitorLinuxAgent"
            virtual_machine_id         = azurerm_linux_virtual_machine.test.id
            publisher                  = "Microsoft.Azure.Monitor"
            type                       = "AzureMonitorLinuxAgent"
            type_handler_version       = "1.0"
            auto_upgrade_minor_version = true
          }
        '''),
    }
    gaps = {"absent", "partial", "metrics-only", "wrong-service", "account-target",
            "wrong-owner", "legacy-disabled-action", "linked-classic-disabled"}
    settings = {"linux-default", "linux-enabled", "windows-default", "windows-enabled", "windows-null"}
    expected = {"queue": {}, "vm": {}, "http": {}, "scope_calibration": {}}
    for scope in ("prod", "dev"):
        for family, kinds in (("queue", queues), ("vm", {name: {"main.tf": body}
                                                           for name, body in extensions.items()})):
            for name, files in kinds.items():
                folder = f"{scope}/{family}/{name}"
                write(repo, f"{folder}/variables.tf", VARIABLES.encode())
                for filename, code in files.items():
                    path = f"{folder}/{filename}"
                    data = code.encode()
                    write(repo, path, data)
                    folders[path] = sha(data)
                    if scope == "prod" and family == "queue" and name in gaps and filename == "account.tf":
                        expected["queue"][path] = [1]
                    if scope == "prod" and family == "vm" and name in settings:
                        expected["vm"][path] = [next((i for i, line in enumerate(code.splitlines(), 1)
                                                       if "allow_extension_operations" in line and " = true" in line), 1)]
                    if family == "queue" and name == "independent-http" and filename == "account.tf":
                        expected["http"][path] = [next(i for i, line in enumerate(code.splitlines(), 1)
                                                     if line.endswith("# http-native"))]
    disk = tf('''
      resource "azurerm_managed_disk" "policy_control" {
        name                 = "audit-disk"
        location             = "westus2"
        resource_group_name  = "rg-compute"
        storage_account_type = "Standard_LRS"
        create_option        = "Empty"
        disk_size_gb         = 16
      }
    ''')
    for scope in ("prod", "dev"):
        path = f"{scope}/controls/disk/main.tf"
        write(repo, path, disk.encode())
        folders[path] = sha(disk.encode())
    expected["scope_calibration"]["prod/controls/disk/main.tf"] = [1]
    return pins, folders, expected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("upstream", type=Path)
    parser.add_argument("source", type=Path)
    parser.add_argument("--receipt", type=Path, required=True)
    parser.add_argument("--vm-candidate")
    args = parser.parse_args()
    detector = args.vm_candidate or CHECKOUT
    assert git(args.source, "rev-parse", "HEAD").decode().strip() == detector
    assert git(args.upstream, "rev-parse", PIN).decode().strip() == PIN
    cli = args.cli.resolve(strict=True)
    digest = sha(cli.read_bytes())
    if not args.vm_candidate:
        assert digest == ARCHIVE_DIGEST
    with tempfile.TemporaryDirectory(prefix="azure-diagnostic-baseline-") as root:
        temporary = Path(root)
        repo = temporary / "fixture"
        repo.mkdir()
        git(repo, "init", "-q")
        base = commit(repo, "Empty fixture base")
        pins, controls, expected = stage(repo, args.upstream)
        selection = {"resourceTypes": ["azurerm_managed_disk"], "checks": ["diskEncryptionSet"]}
        cases = []
        cases_to_run = [
            ("all native rules, policies off", None, {}, {}),
            ("exact neighboring Azure Storage HTTP rule", HTTP_NATIVE, {}, {}),
            ("exact neighboring Azure deployment policy on", DEPLOYMENT_NATIVE,
             {"azureDeploymentRequirements": [{**selection, "paths": ["prod/controls/disk/**"]}]},
             expected["scope_calibration"]),
            ("exact neighboring Azure deployment policy excluded", DEPLOYMENT_NATIVE,
             {"azureDeploymentRequirements": [{**selection, "paths": ["unselected/**"]}]}, {}),
            ("exact neighboring Azure deployment policy off", DEPLOYMENT_NATIVE, {}, {}),
        ]
        if args.vm_candidate:
            scopes = {"paths": ["prod/vm/linux-*/**", "prod/vm/windows-*/**", "prod/vm/no-agent/**",
                                "prod/vm/agent-unknown/**", "prod/vm/computed/**", "prod/vm/specialized-*/**",
                                f"pinned/{EXTENSION}/**"], "resourceTypes": [LINUX, WINDOWS],
                      "checks": ["disableVmExtensionOperations"]}
            vm_hits = expected["vm"] | {f"pinned/{EXTENSION}/main.tf": [45, 82, 87, 124]}
            cases_to_run.extend([
                ("exact selected VM extension operations", DEPLOYMENT_NATIVE,
                 {"azureDeploymentRequirements": [scopes]}, vm_hits),
                ("exact VM operations, excluded kind", DEPLOYMENT_NATIVE,
                 {"azureDeploymentRequirements": [{**scopes, "resourceTypes": ["azurerm_virtual_machine"]}]}, {}),
                ("exact VM operations, excluded path", DEPLOYMENT_NATIVE,
                 {"azureDeploymentRequirements": [{**scopes, "paths": ["excluded/**"]}]}, {}),
            ])
        for label, selector, policies, scoped in cases_to_run:
            case = run(cli, temporary, repo, base, label, policies, selector)
            hits = case["hits"]
            assert hits.get(HTTP_NATIVE, {}) == expected["http"], (label, hits.get(HTTP_NATIVE))
            assert hits.get(DEPLOYMENT_NATIVE, {}) == scoped, (label, hits.get(DEPLOYMENT_NATIVE))
            approved = {HTTP_NATIVE, DEPLOYMENT_NATIVE, "duplicate-code-block", "duplicate-code-block-cross-file"}
            assert set(hits) <= approved, (label, set(hits) - approved)
            cases.append(case)
    receipt = {"source_checkout": detector, "cli_commit": args.vm_candidate or ARCHIVE, "cli_sha256": digest,
               "pin": PIN, "raw_pins": pins, "control_files": controls, "expected": expected, "cases": cases}
    args.receipt.write_text(json.dumps(receipt, indent=2) + "\n")


if __name__ == "__main__":
    main()
