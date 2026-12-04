# Azure Flexible Server fixture audit

The detached comparison and archived test-built CLI both use `e74c388fd1a334bb4be7911f298009635ac1d2d9`. The SHA-256 is `1ede733adc76b6428b531ff33f13b06edf89b4e23f27faf4906e25587278f583`. The raw audit preserves 13 positive markers and 10 explicit clean declarations at Semgrep `a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2`. No infrastructure was provisioned.

The only equivalent native detector is `terraform-database-backup-policy` for the current PostgreSQL Flexible Server. When its scope matches, it reports the pinned explicit `geo_redundant_backup_enabled = false` at line 35 and omitted setting at resource line 44. The positive modern controls match at field line 11 and resource line 1. The explicit enabled, computed, replica, MySQL, excluded paths, unrelated kinds, and disabled policy cases stay quiet. The fifth scan changes only the separate runtime configuration file while its Flexible Server declaration remains in the snapshot. It finds no current mapped behavior. The final supervised baseline took 7.41 seconds, produced no analysis coverage issues, and kept the PID 1 zombie count at 31.

| Upstream definition ID | Exact pinned positives and clean | Modern comparison and scope |
| --- | --- | --- |
| `azure-postgresql-flexi-server-geo-backup-enabled` | 23, 44 / 2 | Current native hits 35, 44 with scope enabled. Explicit `false` or omitted on the default creation path. Replicas, restores, and unresolved modes stay quiet. Current partial verdict remains appropriate. |
| `azure-postgresql-geo-backup-enabled` | 3, 26 / 45 | Raw retired PostgreSQL Single Server has no native hit. The current equivalent is already exercised by the same PostgreSQL Flexible baseline. Keep the raw syntax retirement explicit in any contextual mapping. |
| `azure-mysql-geo-backup-enabled` | 3, 23 / 40 | Raw retired resource and modern MySQL equivalents have no native hit. Extend `terraform-database-backup-policy` for `azurerm_mysql_flexible_server` default creation. Provider geo default is false and a change can force replacement. Reuse the PostgreSQL helper's default mode guard, leaving replicas, restores and unknown values quiet. |
| `azure-mysql-server-tlsenforcement-enabled` | 3 / 25 | `secureTransport` check on `azurerm_mysql_flexible_server_configuration` named `require_secure_transport`; explicit `OFF` is actionable, `ON` and valid service-default omission are clean. Retired root setter is outside the modern rule. |
| `azure-postgresql-ssl-enforcement-enabled` | 3 / 25 | The analogous `require_secure_transport` setting lives in `azurerm_postgresql_flexible_server_configuration`. Treat literal `off` as provider-supported disabled TLS. Explicit `on` and omission are clean for the default service contract. |
| `azure-postgresql-server-log-checkpoint-enabled` | 3 / 11 | `logCheckpoints` can report explicit `log_checkpoints = off`. Start with PG16, match opt-in repository policy, and leave default or computed values quiet. Declared checkpoint logging gives no evidence of exported or retained logs. |
| `azure-postgresql-server-log-connections-enabled` | 3 / 11 | `logConnections` can report explicit disabled logging. PostgreSQL 18 adds selectable connection events and Azure documentation lists values such as `all`. Avoid treating anything besides `on` as disabled. Keep default omission and ambiguous custom values quiet for the initial slice. |
| `azure-postgresql-server-connection-throttling-enabled` | 3 / 11 | Flexible Server uses `connection_throttle.enable`. Check known supported versions and explicit `off` via `connectionThrottling`; Azure lists major versions 11–17 for this flag. PG18 and unresolved ownership or version should not imply disabled throttling. |
| `azure-mysql-mintls-version` | 21 / 25 | Raw matches TLS 1.0 and 1.1. Current service disallows those values and defaults to TLS 1.2. An independent opt-in `explicitTls13Floor` can report a downgrade to a supported 1.2 setting on a TLS 1.3-capable server, with TLS 1.3 and MySQL 5.7 non-applicable controls. This policy is not parity with the historical floor. |
| `azure-postgresql-min-tls-version` | 21 / 25 | Raw positively annotates TLS 1.2 when SSL enforcement is disabled, while its clean sample uses the same TLS literal with enforcement enabled. `secureTransport` captures the disabled-enforcement behavior in a combined modern control. The separate TLS 1.3 floor is a stricter optional policy on supported servers. It does not address cleartext by itself. |

Use proposed `azureFlexibleDatabaseSettings` with native ID `terraform-azure-flexible-database-settings` for per-parameter checks. Reuse Terraform `Source` and typed scopes, `module_context::direct_reference` and `Siblings` for version-aware ownership. Scope the finding to the configuration resource's `value` line. A direct local configuration owner provides version and kind without applying the Terraform. Explicit TLS enforcement and log settings review the declaration. Azure determines deployment state, available versions and settings, log routing, and backup geography. Add an explicit declaration or verified service contract before extending omission-based checks.

`matrix.py` uses current provider-shaped declarations with no literal credential in the added controls. It tests old and modern types, selector path isolation with mirrored `dev/`, policy off/on, false, true and omitted geo settings, computed settings, replicas, explicit logging/transport flags, an independent TLS floor and enforcement example, and unresolved server IDs. `replay.py --candidate DETECTOR_COMMIT` proposes exact-ID cases with single-check active, inactive, excluded path, unrelated kind, inferred kinds, and unchanged sibling scopes. It also expects MySQL geo support under the existing native backup ID. Candidate mode remains unrun pending implementation.

[PostgreSQL Single Server lifecycle](https://learn.microsoft.com/en-us/lifecycle/end-of-support/end-of-support-2025) · [MySQL Single Server lifecycle](https://learn.microsoft.com/en-us/lifecycle/end-of-support/end-of-support-2024) · [AzureRM MySQL Flexible Server](https://registry.terraform.io/providers/hashicorp/azurerm/4.57.0/docs/resources/mysql_flexible_server) · [AzureRM PostgreSQL Flexible configuration](https://registry.terraform.io/providers/hashicorp/azurerm/4.57.0/docs/resources/postgresql_flexible_server_configuration) · [AzureRM MySQL Flexible configuration](https://registry.terraform.io/providers/hashicorp/azurerm/4.57.0/docs/resources/mysql_flexible_server_configuration) · [Azure PostgreSQL TLS configuration](https://learn.microsoft.com/en-us/azure/postgresql/security/security-tls) · [Azure MySQL TLS configuration](https://learn.microsoft.com/en-us/azure/mysql/security/security-tls-how-to-connect) · [Azure PostgreSQL server parameter catalog](https://learn.microsoft.com/en-us/azure/postgresql/server-parameters/concepts-server-parameters) · [PostgreSQL 18 logging parameters](https://www.postgresql.org/docs/18/runtime-config-logging.html)

```sh
. /workspace/audit-runtime/conformance-env.sh
python3 /workspace/audit-runtime/supervise.py --timeout 110 -- \
  python3 /workspace/audit-runtime/azure-flexible-db-fixtures/replay.py \
  /workspace/audit-runtime/aws-nacl-fixtures/autoreview-e74c388f \
  /workspace/semgrep-rules \
  /workspace/autoreview-azure-flexible-db-fixtures \
  --receipt /workspace/audit-runtime/azure-flexible-db-fixtures/baseline.json
```

## Candidate replay

Candidate `52cd6dc9` passed 31 exact static cases with no analysis skips.
The existing backup ID matches both authored MySQL default creation cases
in addition to the PostgreSQL controls. The new parameter ID detects the
five selected checks on supported current resources, including a parameter
change with its associated server unchanged in the snapshot. Older raw
resource kinds remain quiet with the parameter policy selected.
