"""Provider-shaped Azure variable and account key controls for static replay."""

from textwrap import dedent

AUTOMATION = "azurerm_automation_variable_"
BATCH = "azurerm_batch_account"
COSMOS = "azurerm_cosmosdb_account"
NATIVE_COSMOS_NETWORK = "terraform-azure-cosmosdb-unrestricted-public-access"
NATIVE_COSMOS_WRITES = "terraform-azure-cosmosdb-account-key-metadata-writes"
NATIVE_EXPLICIT_KEY = "terraform-explicit-encryption-key-required"
NATIVE_VAULT_KEY = "terraform-azure-key-vault-requirements"
NATIVE_AUTOMATION = "terraform-azure-deployment-requirements"
RULES = (NATIVE_COSMOS_NETWORK, NATIVE_COSMOS_WRITES, NATIVE_EXPLICIT_KEY, NATIVE_VAULT_KEY, NATIVE_AUTOMATION)

RAW = (
    ("azure-automation-encrypted", (3, 13), (21,), {}),
    ("azure-batchaccount-uses-keyvault-encrpytion", (3,), (16,), {}),
    ("azure-cosmosdb-have-cmk", (3,), (42,), {
        NATIVE_COSMOS_NETWORK: [3, 42], NATIVE_COSMOS_WRITES: [3, 42],
    }),
)

INPUTS = '''variable "tenant_id" { type = string }
variable "deployer_id" { type = string }
variable "secret_value" {
  type      = string
  sensitive = true
}
variable "should_encrypt" { type = bool }
variable "key_uri" { type = string }
variable "batch_resource_id" { type = string }
variable "managed_identity_id" { type = string }
'''

VAULT = '''resource "azurerm_user_assigned_identity" "cmk" {
  name                = "audit-key-reader"
  resource_group_name = "audit-cmk"
  location            = "eastus"
}
resource "azurerm_key_vault" "fixture" {
  name                       = "audit-governed-vault"
  resource_group_name        = "audit-cmk"
  location                   = "eastus"
  tenant_id                  = var.tenant_id
  sku_name                   = "standard"
  soft_delete_retention_days = 90
  purge_protection_enabled   = true

  access_policy {
    tenant_id       = var.tenant_id
    object_id       = var.deployer_id
    key_permissions = ["Create", "Get", "Delete", "Recover", "Update", "List"]
  }
  access_policy {
    tenant_id       = var.tenant_id
    object_id       = azurerm_user_assigned_identity.cmk.principal_id
    key_permissions = ["Get", "WrapKey", "UnwrapKey"]
  }
}
resource "azurerm_key_vault_key" "cmk" { @tag@
  name         = "audit-data-key"
  key_vault_id = azurerm_key_vault.fixture.id
  key_type     = "RSA"
  key_size     = 2048
  key_opts     = ["wrapKey", "unwrapKey"]
}
'''

IDENTITY = '''  identity {
    type         = "UserAssigned"
    identity_ids = [azurerm_user_assigned_identity.cmk.id]
  }
'''
KEY = "azurerm_key_vault_key.cmk.versionless_id"
VERSIONED_KEY = "azurerm_key_vault_key.cmk.id"


def build(kind, label, lines, *, marker=""):
    return "\n".join([f'resource "{kind}" "{label}" {{{marker}', *lines, '}', ''])


def variable(kind="string", *, value="var.secret_value", encryption=None, marker=""):
    lines = ['  name                    = "audit-runbook-value"',
             '  resource_group_name     = "audit-cmk"',
             '  automation_account_name = azurerm_automation_account.fixture.name',
             f"  value                   = {value}"]
    if encryption is not None:
        lines.append(f"  encrypted               = {encryption}")
    return build(AUTOMATION + kind, "fixture", lines, marker=marker)


def automation_account(cmk=False):
    lines = ['  name                = "audit-automation"', '  location            = "eastus"',
             '  resource_group_name = "audit-cmk"', '  sku_name            = "Basic"']
    if cmk:
        lines.extend([IDENTITY.rstrip(), "  encryption {", f"    key_vault_key_id          = {VERSIONED_KEY}",
                      "    user_assigned_identity_id = azurerm_user_assigned_identity.cmk.id", "  }"])
    return build("azurerm_automation_account", "fixture", lines)


def batch(*, label="fixture", allocation=None, key=None, vault=False, identity="", storage=False,
          lifecycle=False, marker="", computed=False):
    lines = [f'  name                = "auditbatch{label}"', '  location            = "eastus"',
             '  resource_group_name = "audit-cmk"']
    if allocation is not None:
        lines.append(f"  pool_allocation_mode = {allocation}")
    if storage:
        lines.extend(['  storage_account_id                  = azurerm_storage_account.artifacts.id',
                      '  storage_account_authentication_mode = "StorageKeys"'])
    if identity:
        lines.append(identity.rstrip())
    if vault:
        lines.extend(['  key_vault_reference {', '    id  = azurerm_key_vault.fixture.id',
                      '    url = azurerm_key_vault.fixture.vault_uri', '  }'])
    if key is not None:
        lines.extend(["  encryption {", f"    key_vault_key_id = {key}", '  }'])
    if computed:
        lines.extend(['  dynamic "encryption" {', '    for_each = var.should_encrypt ? [var.key_uri] : []',
                      '    content {', '      key_vault_key_id = encryption.value', '    }', '  }'])
    if lifecycle:
        lines.extend(["  lifecycle {", "    ignore_changes = [encryption]", "  }"])
    return build(BATCH, label, lines, marker=marker)


def cosmos(*, key=None, marker="", identity=False, public=False, ignore=None):
    lines = ['  name                = "audit-cosmos-cmk"', '  location            = "eastus"',
             '  resource_group_name = "audit-cmk"', '  offer_type          = "Standard"',
             '  kind                = "GlobalDocumentDB"']
    if public:
        lines.extend(['  public_network_access_enabled = true # cosmos-network',
                      '  access_key_metadata_writes_enabled = true # cosmos-writes'])
    else:
        lines.extend(['  public_network_access_enabled = false',
                      '  access_key_metadata_writes_enabled = false'])
    lines.extend(['  consistency_policy {', '    consistency_level = "Session"', '  }',
                  '  geo_location {', '    location          = "eastus"', '    failover_priority = 0', '  }'])
    if identity:
        lines.extend([IDENTITY.rstrip(),
                      '  default_identity_type = "UserAssignedIdentity=${azurerm_user_assigned_identity.cmk.id}"'])
    if key is not None:
        lines.append(f"  key_vault_key_id = {key}")
    if ignore is not None:
        lines.extend(["  lifecycle {", f"    ignore_changes = {ignore}", "  }"])
    return build(COSMOS, "fixture", lines, marker=marker)


def batch_patch(target="azurerm_batch_account.fixture.id", *, key=KEY):
    return build("azapi_update_resource", "encryption", [
        '  type        = "Microsoft.Batch/batchAccounts@2025-06-01"',
        f"  resource_id = {target}", '  body = {', '    properties = {', '      encryption = {',
        '        keySource = "Microsoft.KeyVault"', '        keyVaultProperties = {',
        f"          keyIdentifier = {key}", '        }', '      }', '    }', '  }',
    ])


STORE = dedent('''\
    resource "azurerm_storage_account" "artifacts" {
      name                     = "auditbatchartifacts"
      location                 = "eastus"
      resource_group_name      = "audit-cmk"
      account_kind             = "StorageV2"
      account_tier             = "Standard"
      account_replication_type = "LRS"
      min_tls_version          = "TLS1_2"
      identity {
        type         = "UserAssigned"
        identity_ids = [azurerm_user_assigned_identity.cmk.id]
      }
      lifecycle {
        ignore_changes = [customer_managed_key]
      }
    }
    resource "azurerm_storage_account_customer_managed_key" "artifacts" {
      storage_account_id        = azurerm_storage_account.artifacts.id
      key_vault_key_id          = azurerm_key_vault_key.cmk.id
      user_assigned_identity_id = azurerm_user_assigned_identity.cmk.id
    }
''')
VAULT_FILES = {"vault.tf": VAULT.replace(" @tag@", "")}

CONTROLS = {
    "governed/automation-sensitive-value-omitted": {"variable.tf": variable(marker=" # automation-proposed"),
        "account.tf": automation_account()},
    "governed/automation-sensitive-value-explicit-false": {"variable.tf": variable(encryption="false # automation-proposed"),
        "account.tf": automation_account()},
    "governed/automation-sensitive-value-protected": {"variable.tf": variable(encryption="true"),
        "account.tf": automation_account()},
    "governed/automation-datetime-omitted": {"variable.tf": variable("datetime", value='"2026-04-24T21:40:54Z"',
        marker=" # automation-proposed"), "account.tf": automation_account()},
    "governed/automation-integer-protected": {"variable.tf": variable("int", value="5", encryption="true"),
        "account.tf": automation_account()},
    "governed/automation-computed-encryption": {"variable.tf": variable(encryption="var.should_encrypt"),
        "account.tf": automation_account()},
    "governed/automation-account-cmk-is-separate": {"variable.tf": variable(encryption="false # automation-proposed"),
        "account.tf": automation_account(cmk=True), **VAULT_FILES},
    "public/automation-open-configuration": {"variable.tf": variable(value='"eastus"', encryption="false"),
        "account.tf": automation_account()},
    "governed/batch-platform-default": {"batch.tf": batch(marker=" # batch-proposed")},
    "governed/batch-vault-reference-only": {"batch.tf": batch(allocation='"UserSubscription"',
        vault=True, marker=" # batch-proposed"), **VAULT_FILES},
    "governed/batch-inline-key": {"batch.tf": batch(key=KEY, identity=IDENTITY), **VAULT_FILES},
    "governed/batch-inline-external-key": {"batch.tf": batch(key="var.key_uri", identity=IDENTITY), **VAULT_FILES},
    "governed/batch-dynamic-key": {"batch.tf": batch(computed=True, identity=IDENTITY), **VAULT_FILES},
    "governed/batch-computed-identity": {"batch.tf": batch(key=KEY, identity=IDENTITY.replace(
        "azurerm_user_assigned_identity.cmk.id", "var.managed_identity_id")), **VAULT_FILES},
    "governed/batch-auto-storage-key-only": {"batch.tf": batch(storage=True, marker=" # batch-proposed"),
        "storage.tf": STORE, **VAULT_FILES},
    "governed/batch-matched-azapi-patch": {"batch.tf": batch(identity=IDENTITY, lifecycle=True),
        "encryption.tf": batch_patch(), **VAULT_FILES},
    "governed/batch-unrelated-azapi-patch": {"batch.tf": batch(marker=" # batch-proposed"),
        "other.tf": batch(label="other", identity=IDENTITY, lifecycle=True),
        "encryption.tf": batch_patch("azurerm_batch_account.other.id"), **VAULT_FILES},
    "governed/batch-unresolved-azapi-patch": {"batch.tf": batch(identity=IDENTITY, lifecycle=True),
        "encryption.tf": batch_patch("var.batch_resource_id"), **VAULT_FILES},
    "governed/cosmos-platform-default": {"cosmos.tf": cosmos(marker=" # cosmos-proposed")},
    "governed/cosmos-null-key": {"cosmos.tf": cosmos(key="null # cosmos-proposed")},
    "governed/cosmos-inline-key": {"cosmos.tf": cosmos(key=KEY, identity=True), **VAULT_FILES},
    "governed/cosmos-inline-external-key": {"cosmos.tf": cosmos(key="var.key_uri", identity=True), **VAULT_FILES},
    "governed/cosmos-unreferenced-vault-key": {"cosmos.tf": cosmos(marker=" # cosmos-proposed"), **VAULT_FILES},
    "governed/cosmos-external-management": {"cosmos.tf": cosmos(ignore="[key_vault_key_id]")},
    "governed/cosmos-ignore-unrelated": {"cosmos.tf": cosmos(ignore="[tags]", marker=" # cosmos-proposed")},
    "public/cosmos-neighboring-rules": {"cosmos.tf": cosmos(public=True)},
    "controls/existing-key-policy": {"backup.tf": 'resource "aws_backup_vault" "fixture" { # explicit-key\n'
        '  name = "audit-key-policy"\n}\n'},
    "controls/existing-vault-key-policy": {"vault.tf": VAULT.replace(" @tag@", " # vault-key")},
}
