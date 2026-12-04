"""AWS recovery and Athena data-protection controls used only for static replay."""

RDS = "terraform-aws-rds-instance-disables-automated-backups"
BACKUPS = "terraform-database-backup-policy"
VERSIONING = "terraform-aws-s3-bucket-versioning-not-enabled"
ATHENA_OVERRIDE = "terraform-aws-athena-result-encryption-can-be-overridden"
ATHENA_PROPOSED = "terraform-aws-athena-result-protection-requirements"

RAW = (
    ("best-practice/aws-elasticache-automatic-backup-not-enabled", BACKUPS, (15, 23), (), (15, 30)),
    ("best-practice/aws-s3-bucket-versioning-not-enabled", VERSIONING, (2, 12, 21, 33, 60), (), (65,)),
    ("security/aws-rds-backup-no-retention", RDS, (8, 19), (), (20,)),
    ("security/aws-athena-database-unencrypted", None, (2,), (8,), ()),
    ("security/aws-athena-workgroup-unencrypted", None, (18,), (), ()),
    ("security/missing-athena-workgroup-encryption", None, (2,), (16,), ()),
)

VARS = '''variable "database_password" {
  type      = string
  sensitive = true
}
variable "retention_days" { type = number }
variable "kms_key_arn" { type = string }
variable "connection_policy" { type = bool }
variable "bucket_name" { type = string }
'''


def baseline(native):
    return f" # baseline {native}"


def proposed(check):
    return f" # proposed {check}"


def body(kind, label, fields, header=""):
    return f'resource "{kind}" "{label}" {{{header}\n' + "\n".join(f"  {line}" for line in fields) + "\n}\n"


def rds(retention, *, cluster=False, label="fixture"):
    kind = "aws_rds_cluster" if cluster else "aws_db_instance"
    fields = ['engine = "aurora-postgresql"' if cluster else 'engine = "postgres"',
              'master_username = "fixtureadmin"' if cluster else 'username = "fixtureadmin"',
              'master_password = var.database_password' if cluster else 'password = var.database_password']
    if not cluster:
        fields.extend(['allocated_storage = 20', 'instance_class = "db.t4g.micro"'])
    fields.append('final_snapshot_identifier = "audit-fixture-final"')
    if retention:
        fields.append(f"backup_retention_period = {retention}")
    return body(kind, label, fields)


def cache(engine, retention, *, label="fixture"):
    node = "cache.t4g.small"
    version = "7.1" if engine == "redis" else "1.6.22"
    fields = ['cluster_id = "audit-fixture"', f'engine = "{engine}"', f'engine_version = "{version}"',
              f'node_type = "{node}"', 'num_cache_nodes = 1']
    if retention:
        fields.append(f"snapshot_retention_limit = {retention}")
    return body("aws_elasticache_cluster", label, fields,
                baseline(BACKUPS) if engine == "redis" and retention is None else "")


def replication_group(engine, retention, *, node="cache.t4g.small", version="7.1", extra=(), header=""):
    fields = [
        'replication_group_id = "audit-recovery"', 'description = "Fixture for snapshot ownership"',
        f'engine = "{engine}"', f'node_type = "{node}"', f'engine_version = "{version}"',
        'num_cache_clusters = 2', 'automatic_failover_enabled = true',
        *extra,
    ]
    if retention is not None:
        fields.append(f"snapshot_retention_limit = {retention}")
    return body("aws_elasticache_replication_group", "fixture", fields, header)


def bucket(*fields):
    return body("aws_s3_bucket", "fixture", ['bucket = "audit-durable-fixture"', *fields])


def bucket_version(status):
    return body("aws_s3_bucket_versioning", "fixture", ["bucket = aws_s3_bucket.fixture.id",
        "versioning_configuration {", f"  status = {status}", "}"])


def workgroup(*, output='"s3://audit-results-fixture/query/"', option=None, enforce=None, minimum=None,
              managed=None, state="ENABLED", tag="", field_override="", engine=None):
    fields = ['name = "audit_workgroup"', f'state = "{state}"', 'configuration {']
    if enforce is not None:
        fields.append(f"  enforce_workgroup_configuration = {enforce}{field_override}")
    if minimum is not None:
        fields.append(f"  enable_minimum_encryption_configuration = {minimum}")
    if engine is not None:
        fields.extend(["  engine_version {", f"    selected_engine_version = {engine}", "  }"])
    if managed is not None:
        fields.extend(["  managed_query_results_configuration {", f"    enabled = {str(managed).lower()}", "  }"])
    if output is not None:
        fields.append("  result_configuration {")
        fields.append(f"    output_location = {output}{tag}")
        if option:
            fields.extend(["    encryption_configuration {", f'      encryption_option = "{option}"'])
            if option in ("SSE_KMS", "CSE_KMS"):
                fields.append("      kms_key_arn = var.kms_key_arn")
            fields.append("    }")
        fields.append("  }")
    fields.append("}")
    return body("aws_athena_workgroup", "fixture", fields)


def database(*, option=None, tag=""):
    fields = ['name = "audit_database"', f'bucket = "audit-results-fixture"{tag}']
    if option:
        fields.extend(["encryption_configuration {", f'  encryption_option = "{option}"'])
        if option in ("SSE_KMS", "CSE_KMS"):
            fields.append("  kms_key = var.kms_key_arn")
        fields.append("}")
    return body("aws_athena_database", "fixture", fields)


ATHENA = "explicitResultEncryption"
CONTROLS = {
    "rds-instance-explicit-zero": {"db.tf": rds("0" + baseline(RDS))},
    "rds-instance-positive": {"db.tf": rds("7")},
    "rds-instance-default": {"db.tf": rds(None)},
    "rds-instance-unknown": {"db.tf": rds("var.retention_days")},
    "rds-aurora-valid-minimum": {"db.tf": rds("1", cluster=True)},
    "rds-aurora-provider-default": {"db.tf": rds(None, cluster=True)},
    "cache-redis-explicit-zero": {"cache.tf": cache("redis", "0" + baseline(BACKUPS))},
    "cache-redis-omitted": {"cache.tf": cache("redis", None)},
    "cache-redis-enabled": {"cache.tf": cache("redis", "7")},
    "cache-redis-dynamic": {"cache.tf": cache("redis", "var.retention_days")},
    "cache-node-memcached": {"cache.tf": cache("memcached", None)},
    "cache-redis-replication-group": {"cache.tf": replication_group("redis", "0" + proposed("replicationGroupRetention"))},
    "cache-valkey-replication-group": {"cache.tf": replication_group("valkey", "0" + proposed("replicationGroupRetention"), version="8.0")},
    "cache-redis-group-member": {"cache.tf": replication_group("redis", "7") + body(
        "aws_elasticache_cluster", "member", ['cluster_id = "audit-node"',
        'replication_group_id = aws_elasticache_replication_group.fixture.id'])},
    "cache-valkey-replication-group-enabled": {"cache.tf": replication_group("valkey", "7", version="8.0")},
    "cache-replication-group-omitted": {"cache.tf": replication_group(
        "redis", None, header=proposed("replicationGroupRetention"))},
    "cache-replication-group-computed": {"cache.tf": replication_group("redis", "var.retention_days")},
    "cache-replication-group-unsupported-node": {"cache.tf": replication_group(
        "redis", "0", node="cache.t1.micro")},
    "cache-replication-group-inherited": {"cache.tf": replication_group(
        "redis", "0", extra=('global_replication_group_id = "audit-global-replication-group"',))},
    "s3-split-enabled": {"bucket.tf": bucket(), "versioning.tf": bucket_version('"Enabled"')},
    "s3-split-suspended": {"bucket.tf": bucket(), "versioning.tf": bucket_version('"Suspended"' + baseline(VERSIONING))},
    "s3-no-versioning-declaration": {"bucket.tf": bucket()},
    "s3-split-computed": {"bucket.tf": bucket(), "versioning.tf": bucket_version("var.connection_policy ? \"Enabled\" : \"Suspended\"")},
    "s3-object-lock-service-versioning": {"bucket.tf": bucket("object_lock_enabled = true")},
    "athena-workgroup-explicit-enforced-missing": {"athena.tf": workgroup(enforce="true", tag=proposed(ATHENA))},
    "athena-workgroup-default-enforced-missing": {"athena.tf": workgroup(tag=proposed(ATHENA))},
    "athena-workgroup-explicit-sse": {"athena.tf": workgroup(option="SSE_S3")},
    "athena-workgroup-explicit-kms": {"athena.tf": workgroup(option="SSE_KMS")},
    "athena-workgroup-kms-can-override": {"athena.tf": workgroup(option="SSE_KMS", enforce="false", field_override=baseline(ATHENA_OVERRIDE))},
    "athena-workgroup-kms-minimum": {"athena.tf": workgroup(option="SSE_KMS", enforce="false", minimum="true")},
    "athena-workgroup-managed": {"athena.tf": workgroup(output=None, managed=True)},
    "athena-workgroup-managed-off": {"athena.tf": workgroup(managed=False, tag=proposed(ATHENA))},
    "athena-workgroup-client-selected": {"athena.tf": workgroup(output=None, enforce="false")},
    "athena-workgroup-computed-enforcement": {"athena.tf": workgroup(enforce="var.connection_policy")},
    "athena-workgroup-disabled": {"athena.tf": workgroup(state="DISABLED")},
    "athena-workgroup-computed-output": {"athena.tf": workgroup(output="var.bucket_name")},
    "athena-workgroup-spark": {"athena.tf": workgroup(engine='"PySpark engine version 3"')},
    "athena-workgroup-computed-engine": {"athena.tf": workgroup(engine="var.engine_version")},
    "athena-workgroup-sql-engine": {"athena.tf": workgroup(
        engine='"Athena engine version 3"', tag=proposed(ATHENA))},
    "athena-workgroup-invalid-bucket-path": {"athena.tf": workgroup(output='"s3://192.0.2.1/audit/"')},
    "athena-database-missing-explicit-result-encryption": {"athena.tf": database(tag=proposed(ATHENA))},
    "athena-database-explicit-kms": {"athena.tf": database(option="SSE_KMS")},
    "athena-database-explicit-sse": {"athena.tf": database(option="SSE_S3")},
}
