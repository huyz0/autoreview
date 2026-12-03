"""Replay the pinned Azure Defender, PostgreSQL flag, encryption key, and backup policies."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
AZURE_PLANS = {
    "azure-defenderon-appservices": "AppServices",
    "azure-defenderon-container-registry": "ContainerRegistry",
    "azure-defenderon-keyvaults": "KeyVaults",
    "azure-defenderon-kubernetes": "KubernetesService",
    "azure-defenderon-servers": "VirtualMachines",
    "azure-defenderon-sqlservers-vms": "SqlServerVirtualMachines",
    "azure-defenderon-sqlservers": "SqlServers",
    "azure-defenderon-storage": "StorageAccounts",
    "azure-securitycenter-standard-pricing": "VirtualMachines",
}
POSTGRES_FLAGS = {
    "checkpoints": ("log_checkpoints", "forbiddenValues", ["off"], 13),
    "connection": ("log_connections", "forbiddenValues", ["off"], 17),
    "disconnection": ("log_disconnections", "forbiddenValues", ["off"], 21),
    "lock-waits": ("log_lock_waits", "forbiddenValues", ["off"], 29),
    "min-duration": ("log_min_duration_statement", "requiredValues", "-1", 37),
    "temp": ("log_temp_files", "requiredValues", "0", 33),
}
KEY_REFERENCE_FIXTURES = {
    "aws/security/aws-backup-vault-unencrypted": ("aws_backup_vault", [2]),
    "aws/security/aws-cloudtrail-encrypted-with-cmk": ("aws_cloudtrail", [2]),
    "aws/security/aws-cloudwatch-log-group-unencrypted": ("aws_cloudwatch_log_group", [6]),
    "aws/security/aws-codebuild-project-unencrypted": ("aws_codebuild_project", [24, 44]),
    "aws/security/aws-docdb-encrypted-with-cmk": ("aws_docdb_cluster", [2]),
    "aws/security/aws-ebs-volume-encrypted-with-cmk": ("aws_ebs_volume", [12]),
    "aws/security/aws-efs-filesystem-encrypted-with-cmk": ("aws_efs_file_system", [6]),
    "aws/security/aws-kinesis-video-stream-encrypted-with-cmk": ("aws_kinesis_video_stream", [9]),
    "aws/security/aws-sagemaker-domain-encrypted-with-cmk": ("aws_sagemaker_domain", [17]),
    "aws/security/aws-secretsmanager-secret-unencrypted": ("aws_secretsmanager_secret", [17]),
    "aws/security/aws-timestream-database-encrypted-with-cmk": ("aws_timestreamwrite_database", [11]),
    "aws/best-practice/missing-cloudwatch-log-group-kms-key": ("aws_cloudwatch_log_group", [2]),
    "gcp/security/gcp-artifact-registry-encrypted-with-cmk": ("google_artifact_registry_repository", [3]),
    "gcp/security/gcp-pubsub-encrypted-with-cmk": ("google_pubsub_topic", [3]),
    "gcp/security/gcp-dataflow-job-encrypted-with-cmk": ("google_dataflow_job", [3]),
}

NESTED_KEY_REFERENCE_FIXTURES = {
    "aws/security/aws-dynamodb-table-unencrypted": ("aws_dynamodb_table", [24, 38, 57]),
    "gcp/security/gcp-bigquery-dataset-encrypted-with-cmk": ("google_bigquery_dataset", [3]),
    "gcp/security/gcp-bigquery-table-encrypted-with-cmk": ("google_bigquery_table", [3]),
    "gcp/security/gcp-bigtable-instance-encrypted-with-cmk": ("google_bigtable_instance", [3]),
    "gcp/security/gcp-dataproc-cluster-encrypted-with-cmk": ("google_dataproc_cluster", [3]),
    "gcp/security/gcp-spanner-database-encrypted-with-cmk": ("google_spanner_database", [3]),
    "gcp/security/gcp-vertexai-dataset-encrypted-with-cmk": ("google_vertex_ai_dataset", [3]),
    "gcp/security/gcp-vertexai-metadata-store-encrypted-with-cmk": ("google_vertex_ai_metadata_store", [3]),
}


BACKUP_FIXTURES = {
    "aws/best-practice/aws-elasticache-automatic-backup-not-enabled": ("aws_elasticache_cluster", [15, 30]),
    "azure/best-practice/azure-postgresql-flexi-server-geo-backup-enabled": ("azurerm_postgresql_flexible_server", [35, 44]),
    "gcp/best-practice/gcp-gke-sql-backup-configuration-enabled": ("google_sql_database_instance", [3]),
}


AWS_EXTRA_KEY_FIXTURES = {
    "aws/security/aws-ebs-snapshot-encrypted-with-cmk": ("aws_ebs_snapshot_copy", [12]),
    "aws/security/aws-fsx-lustre-filesystem-encrypted-with-cmk": ("aws_fsx_lustre_file_system", [9]),
    "aws/security/aws-fsx-ontapfs-encrypted-with-cmk": ("aws_fsx_ontap_file_system", [10]),
    "aws/security/aws-fsx-windows-encrypted-with-cmk": ("aws_fsx_windows_file_system", [10]),
    "aws/security/aws-imagebuilder-component-encrypted-with-cmk": ("aws_imagebuilder_component", [2]),
    "aws/security/aws-kinesis-stream-encrypted-with-cmk": ("aws_kinesis_stream", [8]),
    "aws/security/aws-redshift-cluster-encrypted-with-cmk": ("aws_redshift_cluster", [15]),
    "aws/security/aws-s3-bucket-object-encrypted-with-cmk": ("aws_s3_bucket_object", [10]),
    "aws/security/aws-s3-object-copy-encrypted-with-cmk": ("aws_s3_object_copy", [9]),
}


GCP_LOGGING_FIXTURES = {
    "gcp/security/gcp-cloud-storage-logging": ("google_storage_bucket", [3]),
    "gcp/security/gcp-datafusion-stack-driver-logging": ("google_data_fusion_instance", [24, 51]),
    "gcp/security/gcp-gke-enabled-vpc-flow-logs": ("google_container_cluster", [85]),
    "gcp/security/gcp-sub-network-logging-enabled": ("google_compute_subnetwork", [16]),
}


AZURE_PRIVATE_FIXTURES = {
    "azure/security/azure-cognitiveservices-disables-public-network": ("azurerm_cognitive_account", [8, 14]),
    "azure/security/azure-datafactory-no-public-network-access": ("azurerm_data_factory", [3, 15]),
    "azure/security/azure-redis-cache-public-network-access-enabled": ("azurerm_redis_cache", [12, 19]),
    "azure/security/azure-search-publicnetwork-access-disabled": ("azurerm_search_service", [8, 13]),
    "azure/security/azure-sqlserver-public-access-disabled": ("azurerm_mssql_server", [11, 20]),
}


APP_SERVICE_LOGGING_FIXTURES = {
    "azure/security/appservice/azure-appservice-detailed-errormessages-enabled": ("detailedErrors", [3, 60, 72]),
    "azure/security/appservice/azure-appservice-enabled-failed-request": ("failedRequests", [10, 17, 31]),
    "azure/security/appservice/azure-appservice-http-logging-enabled": ("httpAccess", [3, 37]),
}


APP_SERVICE_REQUIREMENT_FIXTURES = {
    "azure/security/appservice/appservice-enable-http2": ("azurerm_app_service", "http2", [18, 23]),
    "azure/security/functionapp/functionapp-enable-http2": ("azurerm_function_app", "http2", [19, 24]),
    "azure/best-practice/azure-appservice-https-20-enabled": ("azurerm_app_service", "http2", [3]),
    "azure/best-practice/azure-functionapp-http-version-latest": ("azurerm_function_app", "http2", [3, 24]),
    "azure/security/appservice/appservice-require-client-cert": ("azurerm_app_service", "clientCertificate", [19, 23]),
    "azure/security/appservice/azure-appservice-client-certificate": ("azurerm_app_service", "clientCertificate", [3]),
    "azure/security/appservice/appservice-account-identity-registered": ("azurerm_app_service", "managedIdentity", [48]),
    "azure/security/appservice/appservice-authentication-enabled": ("azurerm_app_service", "platformAuthentication", [13, 29]),
    "azure/security/functionapp/functionapp-authentication-enabled": ("azurerm_function_app", "platformAuthentication", [13, 29]),
}


APP_SERVICE_REQUIREMENT_CHECKS = ["http2", "clientCertificate", "managedIdentity", "platformAuthentication"]


def app_service_requirement_controls(repo):
    web_app = "prod/requirements-clean-web.tf"
    (repo / web_app).write_text('''resource "azurerm_windows_web_app" "private_portal" {
  name                = "example-private-portal"
  resource_group_name = "example-rg"
  location            = "West Europe"
  service_plan_id     = "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/example-rg/providers/Microsoft.Web/serverFarms/example-web"
  https_only          = true
  client_certificate_enabled = true
  client_certificate_mode    = "Required"

  site_config { http2_enabled = true }

  identity {
    type = "UserAssigned"
    identity_ids = [
      "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/example-rg/providers/Microsoft.ManagedIdentity/userAssignedIdentities/example-app"
    ]
  }

  auth_settings_v2 {
    auth_enabled           = true
    require_authentication = true
    unauthenticated_action = "Return401"

    active_directory_v2 {
      client_id            = "00000000-0000-0000-0000-000000000002"
      tenant_auth_endpoint = "https://login.microsoftonline.com/00000000-0000-0000-0000-000000000003/v2.0/"
    }

    login {}
  }
}
''')
    function_app = "prod/requirements-clean-function.tf.json"
    (repo / function_app).write_text(json.dumps({
        "variable": {"storage_key": {"type": "string", "sensitive": True}},
        "resource": {"azurerm_linux_function_app": {"private_worker": {
            "name": "example-private-worker",
            "resource_group_name": "example-rg",
            "location": "West Europe",
            "service_plan_id": "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/example-rg/providers/Microsoft.Web/serverFarms/example-functions",
            "storage_account_name": "examplefuncstore",
            "storage_account_access_key": "${var.storage_key}",
            "functions_extension_version": "~4",
            "https_only": True,
            "client_certificate_enabled": True,
            "client_certificate_mode": "Required",
            "site_config": {"http2_enabled": True},
            "identity": {"type": "SystemAssigned"},
            "auth_settings": {
                "enabled": True,
                "default_provider": "AzureActiveDirectory",
                "unauthenticated_client_action": "RedirectToLoginPage",
                "active_directory": {"client_id": "00000000-0000-0000-0000-000000000002"},
            },
        }}},
    }, indent=2) + "\n")
    return [
        {"paths": [web_app], "resourceTypes": ["azurerm_windows_web_app"], "checks": APP_SERVICE_REQUIREMENT_CHECKS},
        {"paths": [function_app], "resourceTypes": ["azurerm_linux_function_app"], "checks": APP_SERVICE_REQUIREMENT_CHECKS},
    ]



AWS_SERVICE_REQUIREMENT_FIXTURES = {
    "aws/security/aws-ecr-image-scanning-disabled": (["aws_ecr_repository"], "ecrScanOnPush", [2, 11]),
    "lang/security/ecr-image-scan-on-push": (["aws_ecr_repository"], "ecrScanOnPush", [14, 19]),
    "aws/security/aws-ecr-mutable-image-tags": (["aws_ecr_repository"], "ecrImmutableTags", [2, 9]),
    "aws/best-practice/aws-rds-iam-authentication-not-enabled": (["aws_db_instance"], "rdsIamAuthentication", [25, 33, 48, 58, 64]),
    "aws/best-practice/aws-rds-cluster-iam-authentication-not-enabled": (["aws_rds_cluster"], "rdsIamAuthentication", []),
    "aws/security/aws-elb-access-logs-not-enabled": (["aws_lb", "aws_alb"], "loadBalancerAccessLogs", [27, 33, 44, 54, 66, 77]),
    "aws/security/aws-config-aggregator-not-all-regions": (["aws_config_configuration_aggregator"], "configAllRegions", [25, 35]),
    "aws/security/aws-kms-no-rotation": (["aws_kms_key"], "kmsAutomaticRotation", [20, 28, 35, 38]),
}


def aws_service_requirement_controls(repo, expected, upstream_paths, scopes):
    cluster = "prod/aws-rds-cluster-iam-authentication-not-enabled.tf"
    eligible_cluster = "prod/aws-rds-cluster-iam-authentication-eligible.tf"
    # The pinned examples omit the required engine. Replay their original content
    # and an adaptation that establishes Aurora eligibility on all three resources.
    content = (repo / cluster).read_text()
    assert content.count("  master_username") == 3
    (repo / eligible_cluster).write_text(content.replace(
        "  master_username", '  engine = "aurora-postgresql"\n  master_username',
    ))
    expected[eligible_cluster] = [13, 24]
    upstream_paths[eligible_cluster] = upstream_paths[cluster]
    scopes.append({"paths": [eligible_cluster], "resourceTypes": ["aws_rds_cluster"],
                   "checks": ["rdsIamAuthentication"]})

    config = "prod/aws-config-aggregator-not-all-regions.tf"
    valid_config = "prod/aws-config-aggregator-valid-sources.tf"
    # Replace the two organization schemas without moving the finding anchors.
    lines = (repo / config).read_text().splitlines()
    for index in (15, 35):
        assert "account_ids" in lines[index]
        lines[index] = '    role_arn = "arn:aws:iam::123456789012:role/ConfigAggregator"'
    lines[31] = lines[31].replace('"fail_1"', '"fail_organization"')
    (repo / valid_config).write_text("\n".join(lines) + "\n")
    expected[valid_config] = [25, 35]
    upstream_paths[valid_config] = upstream_paths[config]
    scopes.append({"paths": [valid_config], "resourceTypes": ["aws_config_configuration_aggregator"],
                   "checks": ["configAllRegions"]})

    clean = "prod/aws-service-requirements-clean.tf"
    (repo / clean).write_text('''variable "subnet_ids" { type = list(string) }
variable "certificate_arn" { type = string }
variable "log_bucket" { type = string }
variable "scan_on_push" { type = bool }
variable "kms_store_id" { type = string }

resource "aws_ecr_repository" "release" {
  name = "example-release"

  image_tag_mutability = "IMMUTABLE"

  image_scanning_configuration {
    scan_on_push = true
  }
}

resource "aws_ecr_repository" "resolved_at_plan" {
  name = "example-template"

  image_tag_mutability = "IMMUTABLE"

  image_scanning_configuration {
    scan_on_push = var.scan_on_push
  }
}

resource "aws_db_instance" "mariadb" {
  identifier                      = "example-mariadb"
  allocated_storage               = 20
  engine                          = "mariadb"
  engine_version                  = "10.11"
  instance_class                  = "db.t3.small"
  username                        = "dbadmin"
  manage_master_user_password     = true
  iam_database_authentication_enabled = true
}

resource "aws_rds_cluster" "aurora" {
  cluster_identifier                  = "example-aurora"
  engine                              = "aurora-postgresql"
  master_username                     = "dbadmin"
  manage_master_user_password         = true
  iam_database_authentication_enabled = true
}

resource "aws_lb" "application" {
  name    = "example-web"
  subnets = var.subnet_ids

  access_logs {
    bucket  = var.log_bucket
    enabled = true
  }
}

resource "aws_lb" "network" {
  name               = "example-network"
  load_balancer_type = "network"
  subnets            = var.subnet_ids

  access_logs {
    bucket  = var.log_bucket
    enabled = true
  }
}

resource "aws_lb_target_group" "frontend" {
  name     = "example-frontend"
  port     = 8080
  protocol = "TCP"
  vpc_id   = var.vpc_id
}
variable "vpc_id" { type = string }

resource "aws_lb_listener" "tls" {
  load_balancer_arn = aws_lb.network.arn
  port              = 443
  protocol          = "TLS"
  certificate_arn   = var.certificate_arn
  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.frontend.arn
  }
}

resource "aws_lb" "gateway" {
  name               = "example-gateway"
  load_balancer_type = "gateway"

  subnet_mapping {
    subnet_id = var.subnet_ids[0]
  }
}

resource "aws_config_configuration_aggregator" "organization" {
  name = "example-organization"

  organization_aggregation_source {
    role_arn    = "arn:aws:iam::123456789012:role/ConfigAggregator"
    all_regions = true
  }
}

resource "aws_kms_key" "default" {
  description         = "Example encryption key"
  enable_key_rotation = true
}

resource "aws_kms_key" "signing" {
  description              = "Example signing key"
  customer_master_key_spec = "RSA_2048"
  key_usage                = "SIGN_VERIFY"
}

resource "aws_kms_key" "custom_store" {
  description         = "Example custom store key"
  custom_key_store_id = var.kms_store_id
}
''')
    scopes.append({"paths": [clean], "checks": sorted(
        {check for _, check, _ in AWS_SERVICE_REQUIREMENT_FIXTURES.values()},
    )})


def git(root, *args):
    return subprocess.check_output(
        ["git", "-C", root, "-c", "user.name=Fixture replay",
         "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
        stderr=subprocess.PIPE,
    )


def fixture_cases(family):
    if family == "azure-defender":
        for upstream_id, plan in AZURE_PLANS.items():
            yield f"azure/best-practice/{upstream_id}", {"resourceTypes": [plan]}, [4]
    elif family == "postgres-flags":
        for suffix, (flag, mode, value, line) in POSTGRES_FLAGS.items():
            yield f"gcp/best-practice/gcp-postgresql-log-{suffix}", {mode: {flag: value}}, [line]
    elif family == "azure-app-service-logging":
        for upstream, (channel, lines) in APP_SERVICE_LOGGING_FIXTURES.items():
            yield upstream, {"resourceTypes": ["azurerm_app_service"], "channels": [channel]}, lines
    elif family == "azure-app-service-requirements":
        for upstream, (kind, check, lines) in APP_SERVICE_REQUIREMENT_FIXTURES.items():
            yield upstream, {"resourceTypes": [kind], "checks": [check]}, lines
    elif family == "aws-service-requirements":
        for upstream, (kinds, check, lines) in AWS_SERVICE_REQUIREMENT_FIXTURES.items():
            yield upstream, {"resourceTypes": kinds, "checks": [check]}, lines
    else:
        fixtures = {
            "encryption-keys": KEY_REFERENCE_FIXTURES,
            "nested-encryption-keys": NESTED_KEY_REFERENCE_FIXTURES,
            "database-backups": BACKUP_FIXTURES,
            "aws-extra-encryption-keys": AWS_EXTRA_KEY_FIXTURES,
            "gcp-logging": GCP_LOGGING_FIXTURES,
            "azure-private-endpoints": AZURE_PRIVATE_FIXTURES,
        }[family]
        for upstream, (kind, lines) in fixtures.items():
            yield upstream, {"resourceTypes": [kind]}, lines


def replay(args, repo, cache, base, label, setting, rule, entries):
    (repo / ".autoreview" / "config.yaml").write_text(
        json.dumps({"artifactChecks": {"terraformPolicies": {setting: entries}}})
    )
    git(repo, "add", "--all")
    git(repo, "commit", "-qm", label)
    head = git(repo, "rev-parse", "HEAD").decode().strip()
    report = cache.parent / "report.json"
    subprocess.run(
        [args.cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--static-only", "--report-json", report],
        cwd=repo, capture_output=True, check=True,
        env=dict(os.environ, AUTOREVIEW_FIXTURE_RULE_IDS=rule, XDG_CACHE_HOME=str(cache)),
    )
    data = json.loads(report.read_bytes())
    assert data["target"]["commits"]["head"] == head
    assert not data.get("analysisCoverage"), (label, data.get("analysisCoverage"))
    observed = {}
    for finding in data["findings"]:
        if finding["source"].get("ruleId") == rule:
            location = finding["location"]
            observed.setdefault(location["path"], []).append(location["range"]["startLine"])
    for lines in observed.values():
        lines.sort()
    return {"case": label, "fixture_commit": head, "exact_native_hits": observed}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("family", choices=["azure-defender", "postgres-flags", "encryption-keys", "nested-encryption-keys", "database-backups", "aws-extra-encryption-keys", "gcp-logging", "azure-private-endpoints", "azure-app-service-logging", "azure-app-service-requirements", "aws-service-requirements"])
    parser.add_argument("cli", type=lambda arg: Path(arg).resolve(strict=True))
    parser.add_argument("upstream", type=lambda arg: Path(arg).resolve(strict=True))
    parser.add_argument("detector")
    args = parser.parse_args()
    rule, setting = {
        "azure-defender": (
            "terraform-azure-defender-standard-pricing-required", "azureDefenderStandardPricing"
        ),
        "postgres-flags": (
            "terraform-gcp-cloud-sql-postgres-flag-policy", "gcpPostgresDatabaseFlags"
        ),
        "encryption-keys": (
            "terraform-explicit-encryption-key-required", "explicitEncryptionKeys"
        ),
        "nested-encryption-keys": (
            "terraform-explicit-encryption-key-required", "explicitEncryptionKeys"
        ),
        "database-backups": ("terraform-database-backup-policy", "databaseBackups"),
        "gcp-logging": ("terraform-gcp-logging-policy", "gcpLogging"),
        "azure-private-endpoints": ("terraform-azure-private-endpoint-policy", "azurePrivateEndpoints"),
        "azure-app-service-logging": ("terraform-azure-app-service-logging-policy", "azureAppServiceLogging"),
        "azure-app-service-requirements": ("terraform-azure-app-service-requirements", "azureAppServiceRequirements"),
        "aws-service-requirements": ("terraform-aws-service-requirements", "awsServiceRequirements"),
        "aws-extra-encryption-keys": (
            "terraform-explicit-encryption-key-required", "explicitEncryptionKeys"
        ),
    }[args.family]
    with tempfile.TemporaryDirectory(prefix="autoreview-cloud-policy-parity-") as directory:
        output = Path(directory)
        repo = output / "repo"
        repo.mkdir()
        git(repo, "init", "-q")
        git(repo, "commit", "--allow-empty", "-qm", "Empty fixture base")
        base = git(repo, "rev-parse", "HEAD").decode().strip()
        (repo / ".autoreview").mkdir()
        expected, upstream_paths, scopes = {}, {}, []
        for upstream, policy, lines in fixture_cases(args.family):
            filename = Path(upstream).name + ".tf"
            upstream_path = f"terraform/{upstream}.tf"
            pinned = git(args.upstream, "show", f"{PIN}:{upstream_path}")
            for folder in ("prod", "dev"):
                path = repo / folder / filename
                path.parent.mkdir(exist_ok=True)
                path.write_bytes(pinned)
            selected = f"prod/{filename}"
            if lines:
                expected[selected] = lines
            upstream_paths[selected] = upstream_path
            scopes.append({"paths": [selected], **policy})

        if args.family == "azure-app-service-requirements":
            scopes.extend(app_service_requirement_controls(repo))
        if args.family == "aws-service-requirements":
            aws_service_requirement_controls(repo, expected, upstream_paths, scopes)

        cases = [
            ("policy off", [], {}),
            ("matching policy", scopes, expected),
            ("nonmatching path", [{**scope, "paths": ["staging/**/*.tf"]} for scope in scopes], {}),
        ]
        if args.family == "azure-defender":
            cases.extend([
                ("different plan", [{"paths": ["prod/**/*.tf"], "resourceTypes": ["CloudPosture"]}], {}),
                ("all plans", [{"paths": ["prod/**/*.tf"]}], expected),
            ])
        if args.family in {"encryption-keys", "nested-encryption-keys", "database-backups", "aws-extra-encryption-keys", "gcp-logging", "azure-private-endpoints"}:
            cases.extend([
                ("different resource", [{"paths": ["prod/**/*.tf"], "resourceTypes": ["aws_lb"]}], {}),
                ("all supported resources", [{"paths": ["prod/**/*.tf"]}], expected),
            ])
        if args.family == "azure-app-service-requirements":
            cases.extend([
                ("different resource", [{**scope, "resourceTypes": ["azurerm_resource_group"]} for scope in scopes], {}),
                ("resource type omitted", [{"paths": scope["paths"], "checks": scope["checks"]} for scope in scopes], expected),
            ])
        if args.family == "aws-service-requirements":
            cases.extend([
                ("different resource", [{**scope, "resourceTypes": ["aws_vpc"]} for scope in scopes], {}),
                ("resource type omitted", [{key: scope[key] for key in ("paths", "checks")} for scope in scopes], expected),
            ])
        receipts = []
        for label, entries, expected_hits in cases:
            receipt = replay(args, repo, output / "cache", base, label, setting, rule, entries)
            assert receipt["exact_native_hits"] == expected_hits, (receipt, expected_hits)
            receipts.append(receipt)
        print(json.dumps({
            "semgrep_pin": PIN,
            "detector_commit": args.detector,
            "cli_sha256": hashlib.file_digest(args.cli.open("rb"), "sha256").hexdigest(),
            "rule_id": rule,
            "upstream_paths": upstream_paths,
            "cases": receipts,
        }, indent=2))


if __name__ == "__main__":
    main()
