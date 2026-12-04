# Cloud SQL PostgreSQL numeric logging flags

The pinned `gcp-postgresql-log-min-duration` and `gcp-postgresql-log-temp` rules require the spellings `"-1"` and `"0"` respectively. Both use lexical resource patterns that require some `database_flags` block. Neither pattern binds the database engine. The archived native rule `terraform-gcp-cloud-sql-postgres-flag-policy` checks a recognized PostgreSQL version and a complete settings block under an explicit repository path policy. It compares resolved strings with configured exact values. [Native policy](../../../crates/core/src/analyzers/terraform/cloud_sql_flag_policy.rs) [Typed settings and flags](../../../crates/core/src/analyzers/terraform/gcp_exposure.rs)

## Exact static replay

The CLI archive came from `feeafc82f4342e6e2a0e2f8ef70da1bc3dbc4bb2` and had SHA-256 `6ccfda1ba2c493975b7fa61923dd2c7d50943698ea117bd04ad9169630e4a5b7`. Both upstream fixtures and definitions came byte-for-byte from `a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2`. The off, scoped required-value, and scoped forbidden-value runs took 2.113 seconds, reported zero coverage issues, and measured 41 zombies both before and after with zero adopted processes. No Terraform or database operations ran.

| Case | Exact native result |
| --- | --- |
| Pinned minimum statement duration | Raw resource positive at line 3 mapped to `log_min_duration_statement` value line 37. Raw clean resource at line 45 stayed quiet. |
| Pinned temporary-file logging | Raw resource positive at line 3 mapped to `log_temp_files` value line 33. Raw clean resources at lines 46 and 89 stayed quiet. |
| Strict required-value policy | Explicit opposite values at `controls/strict/main.tf:51` and `:56` reported. Both absent declarations reported on line 61 with distinct flag snippets. The duplicate duration flag remained unresolved while the known temporary-file mismatch reported at line 151. |
| Diagnostic path policy | Required values of 250 ms and 64 KB accepted their explicit declarations and reported the wrong values at `controls/diagnostic/main.tf:31` and `:36`. |
| Forbidden-only policy | Only the explicit sentinels at strict lines 51 and 56 reported. Omitted flags stayed quiet. |
| Off and excluded | No target finding when policy was off or for the byte-identical strict file copied outside selected paths. The selected MySQL instance also stayed quiet. |
| Unresolved representations | Same-module locals at strict lines 81 and 86, direct numeric literals at lines 101 and 106, variable defaults at lines 121 and 126, and a dynamically expanded flag inventory all stayed quiet. |

The scoped required rule enforces a declaration. Cloud SQL PostgreSQL documents a default of `-1` for statement-duration logging and `0` for temporary-file logging, so omission may already yield the same effective settings. Upstream PostgreSQL instead documents `-1` as the default for temporary-file logging. A required value and a forbidden value have distinct behaviors on omission. The configuration models exact literals, so a policy that accepts a range of thresholds needs separate semantics. [Cloud SQL supported flags](https://cloud.google.com/sql/docs/postgres/flags) [PostgreSQL logging settings](https://www.postgresql.org/docs/current/runtime-config-logging.html)

## Signed HCL integer boundary

HashiCorp Google provider v8.6.0 uses the SDK `TypeString` for `settings.database_flags[].value`. Its expansion code consumes that field as a string and assigns it to the Cloud SQL API value. Terraform documents automatic number-to-string conversion when the target expects a string. The SDK maps `TypeString` to `cty.String`, and the cty primitive conversion prints the decimal number with its sign. These sources support conversion of a direct HCL integer `-1` into the provider-level string `"-1"`, and likewise `250` into `"250"`. The archived analyzer only reads quoted HCL strings here. Schema conversion establishes the argument representation. Cloud SQL separately determines the valid flag name, integer range, and version applicability. [Released Google provider](https://github.com/hashicorp/terraform-provider-google/releases/tag/v8.6.0) [Flag schema](https://github.com/hashicorp/terraform-provider-google/blob/v8.6.0/google/services/sql/resource_sql_database_instance.go#L60-L72) [API expansion](https://github.com/hashicorp/terraform-provider-google/blob/v8.6.0/google/services/sql/resource_sql_database_instance.go#L2138-L2151) [Terraform primitive conversion](https://developer.hashicorp.com/terraform/language/expressions/types#type-conversion) [SDK schema conversion](https://github.com/hashicorp/terraform-plugin-sdk/blob/main/helper/schema/core_schema.go#L224-L230) [cty numeric conversion](https://github.com/zclconf/go-cty/blob/main/cty/convert/conversion_primitive.go#L10-L16)

An optional first parity extension could compare direct, in-range signed integers on these two known flag names using provider string semantics. The raw pin anchors and exact-source absence semantics would remain separate from that extension. Dynamic expressions, conflicting blocks, and overridable values need additional resolution. This fixture packet makes no engine change and preserves the verified partial mappings.

Candidate replay expects the required-value case to add findings at strict lines 101, 106, and 200. The forbidden-only case adds findings at strict lines 106 and 200, where the numeric values are `-1` for temporary-file logging and `0` for statement-duration logging. Explicitly compliant numeric values at lines 205, 220, and 225 stay quiet. The raw anchors and duplicate, computed, and dynamic-inventory controls retain their archived expectations. The expanded packet still replays successfully with the archive.

```bash
python3 /workspace/audit-runtime/supervise.py --timeout 58 -- \
  python3 docs/semgrep-audit/gcp-postgres-thresholds/replay.py \
  /workspace/audit-runtime/verified-clis/c-openai-feeafc82 \
  /workspace/semgrep-rules --receipt "$RECEIPT"
```

Use the candidate CLI in place of the archive and append `--candidate-sha "$CLI_SHA256"` to check those numeric findings.
