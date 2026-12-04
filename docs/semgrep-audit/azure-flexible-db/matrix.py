"""Azure Flexible Server policy controls and pinned Single Server carryovers."""

from textwrap import dedent

PG = "azurerm_postgresql_flexible_server"
MYSQL = "azurerm_mysql_flexible_server"
PG_CONFIG = PG + "_configuration"
MYSQL_CONFIG = MYSQL + "_configuration"
BACKUPS = "terraform-database-backup-policy"
SETTINGS = "terraform-azure-flexible-database-settings"
POLICY = "azureFlexibleDatabaseSettings"

RAW = (
    ("best-practice/azure-mysql-geo-backup-enabled", (3, 23), (40,)),
    ("best-practice/azure-mysql-server-tlsenforcement-enabled", (3,), (25,)),
    ("best-practice/azure-postgresql-flexi-server-geo-backup-enabled", (23, 44), (2,)),
    ("best-practice/azure-postgresql-geo-backup-enabled", (3, 26), (45,)),
    ("best-practice/azure-postgresql-server-connection-throttling-enabled", (3,), (11,)),
    ("best-practice/azure-postgresql-server-log-checkpoint-enabled", (3,), (11,)),
    ("best-practice/azure-postgresql-server-log-connections-enabled", (3,), (11,)),
    ("best-practice/azure-postgresql-ssl-enforcement-enabled", (3,), (25,)),
    ("security/azure-mysql-mintls-version", (21,), (25,)),
    ("security/azure-postgresql-min-tls-version", (21,), (25,)),
)

INPUTS = dedent('''
variable "resource_group_name" { type = string }
variable "administrator_password" {
  type      = string
  sensitive = true
}
variable "geo_enabled" { type = bool }
variable "runtime_parameter" { type = string }
variable "external_server_id" { type = string }
''').lstrip()


def server(kind, version, *, geo=True, mode="Default", name="fixture"):
    fields = [
        f'  name                = "audit-{name}-db"',
        '  location            = "eastus2"',
        '  resource_group_name = var.resource_group_name',
        f'  create_mode         = "{mode}"',
        ('  public_network_access_enabled = false' if kind == PG else '  public_network_access = "Disabled"'),
    ]
    if mode == "Default":
        fields += ['  administrator_login    = "fixtureadmin"',
                   '  administrator_password = var.administrator_password',
                   '  sku_name               = "GP_Standard_D2ds_v4"', f'  version = "{version}"']
    else:
        fields.append(f'  source_server_id = {kind}.fixture.id')
    if geo is not None:
        fields.append(f"  geo_redundant_backup_enabled = {geo if isinstance(geo, str) else str(geo).lower()}")
    return f'resource "{kind}" "{name}" {{\n' + "\n".join(fields) + "\n}\n"


def setting(kind, label, key, value, *, tag="", server_ref=None):
    server_ref = server_ref or f"{kind.removesuffix('_configuration')}.fixture.id"
    return dedent(f'''\
        resource "{kind}" "{label}" {{
          name      = "{key}"
          server_id = {server_ref}
          value     = {value}{' # check ' + tag if tag else ''}
        }}
    ''')


def geo_expect(source):
    return source.replace('geo_redundant_backup_enabled = false',
        'geo_redundant_backup_enabled = false # check geoBackup')


CONTROLS = {
    "pg-transport-off": (server(PG, "16"), setting(PG_CONFIG, "transport", "require_secure_transport", '"off"', tag="secureTransport")),
    "pg-transport-on": (server(PG, "16"), setting(PG_CONFIG, "transport", "require_secure_transport", '"on"')),
    "mysql-transport-off": (server(MYSQL, "8.4"), setting(MYSQL_CONFIG, "transport", "require_secure_transport", '"OFF"', tag="secureTransport")),
    "mysql-transport-on": (server(MYSQL, "8.4"),
        setting(MYSQL_CONFIG, "transport", "require_secure_transport", '"ON"') +
        setting(MYSQL_CONFIG, "unrelated", "general_log", '"OFF"')),
    "pg-transport-off-tls12": (server(PG, "16"),
        setting(PG_CONFIG, "transport", "require_secure_transport", '"off"', tag="secureTransport") +
        setting(PG_CONFIG, "tls_minimum", "ssl_min_protocol_version", '"TLSv1.2"', tag="explicitTls13Floor")),
    "pg-modern-config-disabled": (server(PG, "16"),
        setting(PG_CONFIG, "connections", "log_connections", '"off"', tag="logConnections") +
        setting(PG_CONFIG, "checkpoints", "log_checkpoints", '"off"', tag="logCheckpoints") +
        setting(PG_CONFIG, "throttle", "connection_throttle.enable", '"off"', tag="connectionThrottling")),
    "pg-modern-config-enabled": (server(PG, "16"),
        setting(PG_CONFIG, "connections", "log_connections", '"on"') +
        setting(PG_CONFIG, "checkpoints", "log_checkpoints", '"on"') +
        setting(PG_CONFIG, "throttle", "connection_throttle.enable", '"on"') +
        setting(PG_CONFIG, "different", "log_statement", '"none"')),
    "pg18-version-traits": (server(PG, "18"), setting(PG_CONFIG, "connections", "log_connections", '"all"')),
    "pg-unresolved-value": (server(PG, "16"), setting(PG_CONFIG, "checkpoints", "log_checkpoints", 'var.runtime_parameter')),
    "pg-unresolved-owner": (server(PG, "16"), setting(PG_CONFIG, "external", "log_checkpoints", '"off"', server_ref="var.external_server_id")),
    "pg-secure-default": (server(PG, "16"), ""),
    "mysql-secure-default": (server(MYSQL, "8.4"), ""),
    "pg-tls12-policy": (server(PG, "16"), setting(PG_CONFIG, "tls_minimum", "ssl_min_protocol_version", '"TLSv1.2"', tag="explicitTls13Floor")),
    "pg-tls13-policy": (server(PG, "16"), setting(PG_CONFIG, "tls_minimum", "ssl_min_protocol_version", '"TLSv1.3"')),
    "mysql-tls12-policy": (server(MYSQL, "8.4"), setting(MYSQL_CONFIG, "tls_versions", "tls_version", '"TLSv1.2"', tag="explicitTls13Floor")),
    "mysql-tls13-policy": (server(MYSQL, "8.4"), setting(MYSQL_CONFIG, "tls_versions", "tls_version", '"TLSv1.3"')),
    "mysql57-no-tls13": (server(MYSQL, "5.7"), setting(MYSQL_CONFIG, "tls_versions", "tls_version", '"TLSv1.2"')),
    "pg-default-geo-false": (geo_expect(server(PG, "16", geo=False)), ""),
    "pg-default-geo-omitted": (server(PG, "16", geo=None).replace(' "fixture" {', ' "fixture" { # check geoBackup'), ""),
    "pg-default-geo-computed": (server(PG, "16", geo="var.geo_enabled"), ""),
    "mysql-default-geo-false": (geo_expect(server(MYSQL, "8.4", geo=False)), ""),
    "mysql-default-geo-omitted": (server(MYSQL, "8.4", geo=None).replace(' "fixture" {', ' "fixture" { # check geoBackup'), ""),
    "mysql-default-geo-computed": (server(MYSQL, "8.4", geo="var.geo_enabled"), ""),
    "pg-replica-geo-inherited": (server(PG, "16") + server(PG, "16", name="replica", geo=None, mode="Replica"), ""),
    "mysql-replica-geo-inherited": (server(MYSQL, "8.4") + server(MYSQL, "8.4", name="replica", geo=None, mode="Replica"), ""),
}
