from textwrap import dedent

AAD = "azure-ad-used-auth-service-fabric"
PROTECTION = "azure-service-fabric-cluster-protection-level"
BYPASS = "storage-allow-microsoft-service-bypass"
FIREWALL = "terraform-azure-storage-firewall-default-allow"
CLASSIC = "azurerm_service_fabric_cluster"
STORAGE = "azurerm_storage_account"
SPLIT = "azurerm_storage_account_network_rules"

RAW = {
    AAD: ("terraform/azure/best-practice", (3,), (22,)),
    PROTECTION: ("terraform/azure/security", (3,), (22,)),
    BYPASS: ("terraform/azure/security/storage", (35, 55), (2, 22)),
}

def hcl(value):
    return dedent(value).strip() + "\n"

CLASSIC_BODY = hcl('''
resource "azurerm_service_fabric_cluster" "cluster" {
  name                = "audit-classic-cluster"
  resource_group_name = "rg-service-fabric"
  location            = "westus2"
  reliability_level   = "Bronze"
  upgrade_mode        = "Automatic"
  vm_image            = "Windows"
  management_endpoint = "https://audit-classic-cluster.westus2.cloudapp.azure.com:19080"

  certificate {
    thumbprint      = var.cluster_certificate_thumbprint
    x509_store_name = "My"
  }
  node_type {
    name                 = "primary"
    instance_count       = 3
    is_primary           = true
    client_endpoint_port = 19000
    http_endpoint_port   = 19080
  }
@settings@}
''')

CLIENT = """  client_certificate_thumbprint {
    is_admin   = true
    thumbprint = var.client_certificate_thumbprint
  }
"""
ENTRA = """  azure_active_directory {
    client_application_id  = var.client_application_id
    cluster_application_id = var.cluster_application_id
    tenant_id              = var.tenant_id
  }
"""

def protection(value, section='"Security"'):
    return f"""  fabric_settings {{
    name = {section}
    parameters = {{
      ClusterProtectionLevel = {value}
    }}
  }}
"""

def classic(settings="", marker=None):
    text = CLASSIC_BODY.replace("@settings@", settings)
    if marker:
        text = text.replace(' "cluster" {', f' "cluster" {{ # {marker}')
    return text

def account(rule="", public="true"):
    return f"""resource "azurerm_storage_account" "data" {{
  name                            = "auditstorageonly01"
  resource_group_name             = "rg-storage"
  location                        = "westus2"
  account_tier                    = "Standard"
  account_replication_type        = "LRS"
  public_network_access_enabled   = {public}
  allow_nested_items_to_be_public = false
{rule}}}
"""

def inline(bypass, action='"Deny"', extra="", marker=""):
    attribute = f"    bypass = {bypass}{marker}\n" if bypass else ""
    return f"""  network_rules {{
    default_action = {action}
    ip_rules = ["100.0.0.1"]
{attribute}{extra}  }}
"""

def split(bypass, owner="azurerm_storage_account.data.id", action='"Deny"', marker=""):
    return f"""resource "azurerm_storage_account_network_rules" "data" {{
  storage_account_id = {owner}
  default_action = {action}
  ip_rules = ["100.0.0.1"]
  bypass = {bypass}{marker}
}}
"""

COMMON_INPUTS = hcl("""
variable "tenant_id" { type = string }
variable "client_application_id" { type = string }
variable "cluster_application_id" { type = string }
variable "cluster_certificate_thumbprint" { type = string }
variable "client_certificate_thumbprint" { type = string }
variable "manage_entra" { type = bool }
variable "protection_level" { type = string }
variable "section_name" { type = string }
variable "storage_bypass" { type = set(string) }
variable "storage_account_id" { type = string }
variable "managed_admin_password" {
  type = string
  sensitive = true
}
""")

MANAGED = hcl('''
resource "azapi_resource" "managed" {
  type      = "Microsoft.ServiceFabric/managedClusters@2026-02-01"
  name      = "audit-managed-cluster"
  parent_id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-service-fabric"
  location  = "westus2"
  sku = {
    name = "Standard"
  }
  body = {
    properties = {
      dnsName       = "audit-managed-cluster"
      adminUserName = "clusteroperator"
      adminPassword = var.managed_admin_password
      azureActiveDirectory = {
        clientApplication  = var.client_application_id
        clusterApplication = var.cluster_application_id
        tenantId             = var.tenant_id
      }
      fabricSettings = [{
        name = "Security"
        parameters = [{ name = "ClusterProtectionLevel", value = "EncryptAndSign" }]
      }]
    }
  }
}
''')

VAULT_CONTROL = hcl('''
resource "azurerm_key_vault_key" "control" {
  name         = "audit-key"
  key_vault_id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-audit/providers/Microsoft.KeyVault/vaults/auditvault"
  key_type     = "RSA"
  key_size     = 2048
  key_opts     = ["encrypt", "decrypt"]
}
''')

CONTROLS = {
    "fabric/certificate-only": {"main.tf": classic(CLIENT, "aad-proposed")},
    "fabric/explicit-entra": {"main.tf": classic(ENTRA)},
    "fabric/mixed-entra-cert": {"main.tf": classic(ENTRA + CLIENT)},
    "fabric/entra-computed-presence": {"main.tf": classic(CLIENT + """  dynamic "azure_active_directory" {
    for_each = var.manage_entra ? [1] : []
    content {
      client_application_id  = var.client_application_id
      cluster_application_id = var.cluster_application_id
      tenant_id              = var.tenant_id
    }
  }
""")},
    "fabric/transport-sign": {"main.tf": classic(ENTRA + protection('"Sign" # transport-proposed'))},
    "fabric/transport-none": {"main.tf": classic(ENTRA + protection('"None" # transport-proposed'))},
    "fabric/transport-encryptandsign": {"main.tf": classic(ENTRA + protection('"EncryptAndSign"'))},
    "fabric/transport-omitted": {"main.tf": classic(ENTRA)},
    "fabric/transport-unknown-value": {"main.tf": classic(ENTRA + protection("var.protection_level"))},
    "fabric/transport-unknown-section": {"main.tf": classic(ENTRA + protection('"Sign"', "var.section_name"))},
    "fabric/managed-arm-owner": {"main.tf": MANAGED},
    "storage/inline-denied": {"main.tf": account(inline('["None"]', marker=" # bypass-proposed"))},
    "storage/inline-disabled-public": {"main.tf": account(inline('["Metrics"]', marker=" # bypass-proposed"), public="false")},
    "storage/inline-enabled": {"main.tf": account(inline('["AzureServices", "Metrics"]'))},
    "storage/inline-default": {"main.tf": account(inline(None))},
    "storage/resource-instance-alternative": {"main.tf": account(inline('["None"]', extra="""    private_link_access {
      endpoint_resource_id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-storage/providers/Microsoft.DataProtection/backupVaults/auditbackup"
    }
"""))},
    "storage/inline-computed": {"main.tf": account(inline("var.storage_bypass"))},
    "storage/split-open": {"account.tf": account(), "firewall.tf": split('["None"]', action='"Allow" # firewall')},
    "storage/split-denied": {"account.tf": account(), "firewall.tf": split('["Metrics"]', marker=" # bypass-proposed")},
    "storage/split-enabled": {"account.tf": account(), "firewall.tf": split('["AzureServices", "Logging"]')},
    "storage/split-unknown-owner": {"account.tf": account(), "firewall.tf": split('["None"]', owner="var.storage_account_id")},
    "storage/split-unrelated-owner": {"account.tf": account(), "firewall.tf": split('["None"]', owner="azurerm_storage_account.other.id"),
         "other.tf": account().replace('"data"', '"other"').replace("auditstorageonly01", "auditstorageonly02")},
    "controls/vault-key": {"main.tf": VAULT_CONTROL},
}
