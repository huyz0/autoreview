"""Replay scoped Azure deployment requirements against pinned and modern Terraform."""

import argparse
import hashlib
import json
from pathlib import Path
import runpy
import tempfile


COMMON = runpy.run_path(str(Path(__file__).with_name("replay-cloud-policy-parity.py")))
PIN = COMMON["PIN"]
git = COMMON["git"]
replay = COMMON["replay"]
RULE = "terraform-azure-deployment-requirements"
SETTING = "azureDeploymentRequirements"

VMSS = ["azurerm_linux_virtual_machine_scale_set", "azurerm_windows_virtual_machine_scale_set"]
FIXTURES = {
    "best-practice/azure-aks-uses-azure-policies-addon": (["azurerm_kubernetes_cluster"], "aksPolicy", [3, 34, 55]),
    "security/aks/azure-aks-uses-disk-encryptionset": (["azurerm_kubernetes_cluster"], "diskEncryptionSet", [3]),
    "security/azure-managed-disk-encryption-set": (["azurerm_managed_disk"], "diskEncryptionSet", [3]),
    "security/azure-dataexplorer-uses-disk-encryption": (["azurerm_kusto_cluster"], "dataExplorerDiskEncryption", [3, 33]),
    "security/azure-dataexplorer-double-encryption-enabled": (["azurerm_kusto_cluster"], "dataExplorerDoubleEncryption", [3, 24]),
    "security/azure-vmencryption-at-host-enabled": (VMSS, "vmssHostEncryption", [3, 46, 74, 117]),
    "best-practice/azure-vmscale-sets-auto-os-image-patching-enabled": (["azurerm_virtual_machine_scale_set"], "vmssAutomaticImageUpgrade", [3, 88, 326]),
    "best-practice/azure-synapse-workscape-enables-managed-virtual-network": (["azurerm_synapse_workspace"], "synapseManagedNetwork", [10, 24]),
    "best-practice/azure-networkinterface-enable-ip-forwarding": (["azurerm_network_interface"], "disableNicForwarding", [13]),
}

MODERN_CONTROL = """variable "disk_encryption_set_id" { type = string }
variable "synapse_filesystem_id" { type = string }
variable "subnet_id" { type = string }

resource "azurerm_kubernetes_cluster" "governed" {
  name                = "example-governed"
  resource_group_name = "example-compute"
  location            = "East US"
  dns_prefix          = "example-governed"

  azure_policy_enabled   = true
  disk_encryption_set_id = var.disk_encryption_set_id

  default_node_pool {
    name       = "system"
    node_count = 2
    vm_size    = "Standard_D4s_v5"
  }

  identity { type = "SystemAssigned" }
}

resource "azurerm_managed_disk" "application" {
  name                   = "example-data"
  location               = "East US"
  resource_group_name    = "example-compute"
  storage_account_type   = "Premium_LRS"
  create_option          = "Empty"
  disk_size_gb           = 128
  disk_encryption_set_id = var.disk_encryption_set_id
}

resource "azurerm_kusto_cluster" "analytics" {
  name                      = "exampleanalytics"
  location                  = "East US"
  resource_group_name       = "example-compute"
  disk_encryption_enabled   = true
  double_encryption_enabled = true

  sku {
    name     = "Standard_D13_v2"
    capacity = 2
  }
}

resource "azurerm_linux_virtual_machine_scale_set" "worker" {
  name                       = "example-worker"
  location                   = "East US"
  resource_group_name        = "example-compute"
  sku                        = "Standard_DS2_v2"
  instances                  = 2
  admin_username             = "exampleadmin"
  upgrade_mode               = "Automatic"
  encryption_at_host_enabled = true

  admin_ssh_key {
    username   = "exampleadmin"
    public_key = var.admin_public_key
  }

  automatic_os_upgrade_policy {
    automatic_os_upgrade_enabled = true
    automatic_rollback_enabled   = true
  }

  source_image_reference {
    publisher = "Canonical"
    offer     = "0001-com-ubuntu-server-jammy"
    sku       = "22_04-lts-gen2"
    version   = "latest"
  }

  os_disk {
    caching              = "ReadWrite"
    storage_account_type = "Standard_LRS"
  }

  network_interface {
    name    = "example-worker"
    primary = true
    ip_configuration {
      name      = "internal"
      primary   = true
      subnet_id = var.subnet_id
    }
  }
}
variable "admin_public_key" { type = string }

resource "azurerm_synapse_workspace" "analytics" {
  name                                 = "example-private-analytics"
  resource_group_name                  = "example-compute"
  location                             = "East US"
  storage_data_lake_gen2_filesystem_id  = var.synapse_filesystem_id
  sql_administrator_login              = "exampleadmin"
  sql_administrator_login_password     = var.synapse_password
  managed_virtual_network_enabled      = true
  data_exfiltration_protection_enabled = true
  public_network_access_enabled        = false

  identity { type = "SystemAssigned" }
}
variable "synapse_password" {
  type      = string
  sensitive = true
}

resource "azurerm_network_interface" "application" {
  name                  = "example-app-nic"
  location              = "East US"
  resource_group_name   = "example-compute"
  ip_forwarding_enabled = false

  ip_configuration {
    name                          = "internal"
    subnet_id                     = var.subnet_id
    private_ip_address_allocation = "Dynamic"
  }
}
"""

MODERN_VIOLATIONS = {
    "azure_policy_enabled   = true": "azure_policy_enabled   = false",
    "disk_encryption_enabled   = true": "disk_encryption_enabled   = false",
    "double_encryption_enabled = true": "double_encryption_enabled = false",
    "encryption_at_host_enabled = true": "encryption_at_host_enabled = false",
    "automatic_os_upgrade_enabled = true": "automatic_os_upgrade_enabled = false",
    "managed_virtual_network_enabled      = true": "managed_virtual_network_enabled      = false",
    "ip_forwarding_enabled = false": "ip_forwarding_enabled = true",
}


def write_controls(repo, scopes, expected):
    clean = "prod/azure-deployment-clean.tf"
    (repo / clean).write_text(MODERN_CONTROL)
    prior = "prod/azure-deployment-earlier-azurerm.tf"
    (repo / prior).write_text(MODERN_CONTROL.replace(
        "automatic_rollback_enabled   = true", "disable_automatic_rollback   = false",
    ).replace("automatic_os_upgrade_enabled", "enable_automatic_os_upgrade"))
    violations = "prod/azure-deployment-policy-violations.tf"
    contents = MODERN_CONTROL.replace("data_exfiltration_protection_enabled = true",
                                      "data_exfiltration_protection_enabled = false")
    for original, replacement in MODERN_VIOLATIONS.items():
        assert contents.count(original) == 1, original
        contents = contents.replace(original, replacement)
    (repo / violations).write_text(contents)
    expected[violations] = [
        number for number, line in enumerate(contents.splitlines(), 1)
        if line.strip() in MODERN_VIOLATIONS.values()
    ]
    assert len(expected[violations]) == len(MODERN_VIOLATIONS)
    checks = sorted({check for _, check, _ in FIXTURES.values()})
    kinds = sorted({kind for resources, _, _ in FIXTURES.values() for kind in resources})
    scopes.append({"paths": [clean, prior, violations], "resourceTypes": kinds, "checks": checks})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda arg: Path(arg).resolve(strict=True))
    parser.add_argument("upstream", type=lambda arg: Path(arg).resolve(strict=True))
    parser.add_argument("detector")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="autoreview-azure-deployment-") as directory:
        output = Path(directory)
        repo = output / "repo"
        for folder in (".autoreview", "prod", "dev"):
            (repo / folder).mkdir(parents=True)
        git(repo, "init", "-q")
        git(repo, "commit", "--allow-empty", "-qm", "Empty fixture base")
        base = git(repo, "rev-parse", "HEAD").decode().strip()
        expected, upstream_paths, scopes = {}, {}, []
        for upstream, (kinds, check, lines) in FIXTURES.items():
            upstream_path = f"terraform/azure/{upstream}.tf"
            filename = Path(upstream_path).name
            pinned = git(args.upstream, "show", f"{PIN}:{upstream_path}")
            for folder in ("prod", "dev"):
                (repo / folder / filename).write_bytes(pinned)
            selected = f"prod/{filename}"
            expected[selected] = lines
            upstream_paths[selected] = upstream_path
            scopes.append({"paths": [selected], "resourceTypes": kinds, "checks": [check]})
        write_controls(repo, scopes, expected)
        cases = [
            ("policy off", [], {}),
            ("matching policy", scopes, expected),
            ("nonmatching path", [{**scope, "paths": ["staging/**/*.tf"]} for scope in scopes], {}),
            ("different resource", [{**scope, "resourceTypes": ["azurerm_resource_group"]} for scope in scopes], {}),
            ("resource type omitted", [{key: scope[key] for key in ("paths", "checks")} for scope in scopes], expected),
        ]
        receipts = []
        for label, entries, expected_hits in cases:
            receipt = replay(args, repo, output / "cache", base, label, SETTING, RULE, entries)
            assert receipt["exact_native_hits"] == expected_hits, (receipt, expected_hits)
            receipts.append(receipt)
        print(json.dumps({
            "semgrep_pin": PIN,
            "detector_commit": args.detector,
            "cli_sha256": hashlib.file_digest(args.cli.open("rb"), "sha256").hexdigest(),
            "rule_id": RULE,
            "upstream_paths": upstream_paths,
            "cases": receipts,
        }, indent=2))


if __name__ == "__main__":
    main()
