use assert_cmd::Command;
use autoreview_schema::ReviewReport;
use autoreview_test_support::init_repo_with_diff;

const RDS: &str = "terraform-aws-rds-multi-az-required";
const LOAD_BALANCER: &str = "terraform-aws-load-balancer-deletion-protection-required";
const GCS: &str = "terraform-gcp-storage-bucket-versioning-required";

#[test]
fn terraform_resource_policies_require_matching_repo_scope_and_typed_values() {
    let configuration = r#"artifactChecks:
  terraformPolicies:
    awsRdsMultiAz: ["prod/**/*.tf"]
    awsLoadBalancerDeletionProtection: ["prod/**/*.tf.json"]
    gcpStorageVersioning: ["prod/**/*.tf"]
"#;
    let hcl = r#"resource "aws_db_instance" "missing" {}
resource "aws_db_instance" "disabled" {
  multi_az = false
}
resource "aws_db_instance" "enabled" { multi_az = true }
resource "aws_db_instance" "unknown" { multi_az = var.multi_az }
resource "aws_rds_cluster" "unrelated" {}
resource "google_storage_bucket" "missing" {}
resource "google_storage_bucket" "disabled" {
  versioning { enabled = false }
}
resource "google_storage_bucket" "enabled" {
  versioning { enabled = true }
}
resource "google_storage_bucket" "dynamic" {
  dynamic "versioning" {
    for_each = var.versioning
    content { enabled = versioning.value }
  }
}
"#;
    let json = r#"{"resource":{"aws_lb":{
  "missing":{},
  "disabled":{"load_balancer_type":"network","enable_deletion_protection":false},
  "enabled":{"enable_deletion_protection":true},
  "unknown":{"load_balancer_type":"${var.load_balancer_type}"},
  "gateway":{"load_balancer_type":"gateway"}
}}}
"#;
    let report = review(
        configuration,
        &[
            ("prod/a.tf", hcl),
            ("prod/a.tf.json", json),
            ("dev/a.tf", hcl),
        ],
    );
    assert!(report.analysis_coverage.is_empty());
    let mut lines: Vec<_> = report
        .findings
        .iter()
        .filter_map(|finding| {
            let rule = finding.source.rule_id.as_deref()?;
            matches!(rule, RDS | LOAD_BALANCER | GCS).then_some((
                rule,
                finding.location.path.as_str(),
                finding.location.range.start_line,
            ))
        })
        .collect();
    lines.sort_unstable();
    assert_eq!(
        lines,
        [
            (LOAD_BALANCER, "prod/a.tf.json", 2),
            (LOAD_BALANCER, "prod/a.tf.json", 3),
            (RDS, "prod/a.tf", 1),
            (RDS, "prod/a.tf", 3),
            (GCS, "prod/a.tf", 8),
            (GCS, "prod/a.tf", 10),
        ]
    );
}

#[test]
fn an_invalid_policy_glob_reports_incomplete_coverage_for_that_rule_only() {
    let configuration = r#"artifactChecks:
  terraformPolicies:
    awsRdsMultiAz: ["["]
    awsLoadBalancerDeletionProtection: ["**/*.tf"]
"#;
    let report = review(
        configuration,
        &[(
            "main.tf",
            "resource \"aws_db_instance\" \"db\" {}\nresource \"aws_lb\" \"app\" {}\n",
        )],
    );
    assert!(report.analysis_coverage.iter().any(|issue| {
        issue.reason == "invalid_policy_glob" && issue.rule.as_deref() == Some(RDS)
    }));
    assert!(!report
        .findings
        .iter()
        .any(|hit| hit.source.rule_id.as_deref() == Some(RDS)));
    assert!(report
        .findings
        .iter()
        .any(|hit| hit.source.rule_id.as_deref() == Some(LOAD_BALANCER)));
}

#[test]
fn defender_pricing_matches_only_selected_paths_and_plans() {
    let configuration = r#"artifactChecks:
  terraformPolicies:
    azureDefenderStandardPricing:
      - paths: ["prod/**/*.tf", "prod/**/*.tf.json"]
        resourceTypes: ["VirtualMachines", "StorageAccounts"]
      - paths: ["prod/a.tf"]
        resourceTypes: ["VirtualMachines"]
      - paths: ["regulated/**/*.tf"]
"#;
    let hcl = r#"resource "azurerm_security_center_subscription_pricing" "default_plan" {
  tier = "Free"
}
resource "azurerm_security_center_subscription_pricing" "unselected_plan" {
  resource_type = "AppServices"
  tier = "Free"
}
resource "azurerm_security_center_subscription_pricing" "unknown_plan" {
  resource_type = var.plan
  tier = "Free"
}
resource "azurerm_security_center_subscription_pricing" "compliant" {
  resource_type = "StorageAccounts"
  tier = "Standard"
}
resource "azurerm_security_center_subscription_pricing" "unknown_tier" {
  resource_type = "StorageAccounts"
  tier = var.tier
}
"#;
    let json = r#"{"resource":{"azurerm_security_center_subscription_pricing":{
  "selected":{"resource_type":"StorageAccounts","tier":"Free"},
  "unselected":{"resource_type":"AppServices","tier":"Free"},
  "compliant":{"resource_type":"StorageAccounts","tier":"Standard"}
}}}"#;
    let inputs = &[
        ("prod/a.tf", hcl),
        ("prod/a.tf.json", json),
        ("regulated/a.tf", hcl),
        ("dev/a.tf", hcl),
    ];
    let defender_hits = |config| {
        let report = review(config, inputs);
        assert!(report.analysis_coverage.is_empty());
        let mut hits: Vec<_> = report
            .findings
            .into_iter()
            .filter(|finding| {
                finding.source.rule_id.as_deref()
                    == Some("terraform-azure-defender-standard-pricing-required")
            })
            .map(|finding| (finding.location.path, finding.location.range.start_line))
            .collect();
        hits.sort_unstable();
        hits
    };
    assert!(defender_hits("{}").is_empty());
    assert_eq!(
        defender_hits(configuration),
        [
            ("prod/a.tf".into(), 2),
            ("prod/a.tf.json".into(), 2),
            ("regulated/a.tf".into(), 2),
            ("regulated/a.tf".into(), 6),
            ("regulated/a.tf".into(), 10),
        ]
    );
}

#[test]
fn cloud_sql_flag_policies_distinguish_missing_values_from_unresolved_flags() {
    let config = r#"artifactChecks:
  terraformPolicies:
    gcpPostgresDatabaseFlags:
      - paths: ["prod/**/*.tf", "prod/**/*.tf.json"]
        requiredValues: {log_min_duration_statement: "-1"}
        forbiddenValues: {log_connections: ["off"]}
"#;
    let hcl = r#"resource "google_sql_database_instance" "pg" {
  database_version = "POSTGRES_15"
  settings {
    database_flags {
      name = "log_connections"
      value = "off"
    }
  }
}
resource "google_sql_database_instance" "unknown" {
  database_version = "POSTGRES_15"
  settings {
    database_flags {
      name = "log_min_duration_statement"
      value = var.duration
    }
  }
}
resource "google_sql_database_instance" "duplicate" {
  database_version = "POSTGRES_15"
  settings {
    database_flags {
      name = "log_min_duration_statement"
      value = "-1"
    }
    database_flags {
      name = "log_min_duration_statement"
      value = "1"
    }
  }
}
resource "google_sql_database_instance" "mysql" {
  database_version = "MYSQL_8_0"
  settings {
    database_flags {
      name = "log_connections"
      value = "off"
    }
  }
}
"#;
    let json = r#"{"resource":{"google_sql_database_instance":{
  "pg":{"database_version":"POSTGRES_15","settings":{"database_flags":[{"name":"log_min_duration_statement","value":"10"}]}},
  "clean":{"database_version":"POSTGRES_15","settings":{"database_flags":[{"name":"log_min_duration_statement","value":"-1"}]}}
}}}"#;
    let files = [
        ("prod/a.tf", hcl),
        ("prod/a.tf.json", json),
        ("dev/a.tf", hcl),
    ];
    let hits = |config| {
        let report = review(config, &files);
        assert!(report.analysis_coverage.is_empty());
        let mut hits: Vec<_> = report
            .findings
            .into_iter()
            .filter(|finding| {
                finding.source.rule_id.as_deref()
                    == Some("terraform-gcp-cloud-sql-postgres-flag-policy")
            })
            .map(|finding| (finding.location.path, finding.location.range.start_line))
            .collect();
        hits.sort_unstable();
        hits
    };
    assert!(hits("{}").is_empty());
    assert_eq!(
        hits(config),
        [
            ("prod/a.tf".into(), 1),
            ("prod/a.tf".into(), 6),
            ("prod/a.tf.json".into(), 2),
        ]
    );
}

#[test]
fn explicit_encryption_key_policy_targets_supported_resources_and_paths() {
    let config = r#"artifactChecks:
  terraformPolicies:
    explicitEncryptionKeys:
      - paths: ["prod/**/*.tf", "prod/**/*.tf.json"]
        resourceTypes: ["aws_cloudwatch_log_group", "google_pubsub_topic"]
"#;
    let hcl = r#"resource "aws_cloudwatch_log_group" "omitted" {}
resource "aws_cloudwatch_log_group" "indirect" { kms_key_id = var.key }
resource "aws_cloudwatch_log_group" "literal" { kms_key_id = "policy-key" }
resource "aws_cloudwatch_log_group" "null_key" { kms_key_id = null }
resource "aws_secretsmanager_secret" "different_resource" {}
data "aws_cloudwatch_log_group" "existing" {}
"#;
    let json = r#"{"resource":{"google_pubsub_topic":{
  "missing":{},
  "supplied":{"kms_key_name":"${var.topic_key}"}
}}}"#;
    let files = [
        ("prod/logs.tf", hcl),
        ("prod/topics.tf.json", json),
        ("dev/logs.tf", hcl),
    ];
    let hits = |config| {
        let report = review(config, &files);
        assert!(report.analysis_coverage.is_empty());
        let mut hits: Vec<_> = report
            .findings
            .into_iter()
            .filter(|finding| {
                finding.source.rule_id.as_deref()
                    == Some("terraform-explicit-encryption-key-required")
            })
            .map(|finding| (finding.location.path, finding.location.range.start_line))
            .collect();
        hits.sort_unstable();
        hits
    };
    assert!(hits("{}").is_empty());
    assert_eq!(
        hits(config),
        [
            ("prod/logs.tf".into(), 1),
            ("prod/logs.tf".into(), 4),
            ("prod/topics.tf.json".into(), 2),
        ]
    );
}

#[test]
fn encryption_key_policy_traverses_only_complete_nested_provider_blocks() {
    let config = r#"artifactChecks:
  terraformPolicies:
    explicitEncryptionKeys:
      - paths: ["prod/**/*.tf", "prod/**/*.tf.json"]
"#;
    let hcl = r#"resource "google_dataproc_cluster" "no_encryption" {
  cluster_config {}
}
resource "google_dataproc_cluster" "complete" {
  cluster_config {
    encryption_config { kms_key_name = var.key }
  }
}
resource "google_dataproc_cluster" "unknown" {
  dynamic "cluster_config" {
    for_each = var.clusters
    content {}
  }
}
resource "google_bigtable_instance" "multiple" {
  cluster { cluster_id = "one" }
  cluster { cluster_id = "two" }
}
"#;
    let json = r#"{"resource":{"aws_dynamodb_table":{
  "missing":{"server_side_encryption":[{"enabled":true}]},
  "clean":{"server_side_encryption":[{"kms_key_arn":"${var.key}"}]},
  "invalid":{"server_side_encryption":[{"enabled":true},null]}
}}}"#;
    let report = review(
        config,
        &[("prod/data.tf", hcl), ("prod/tables.tf.json", json)],
    );
    assert!(report.analysis_coverage.is_empty());
    let mut hits: Vec<_> = report
        .findings
        .into_iter()
        .filter(|finding| {
            finding.source.rule_id.as_deref() == Some("terraform-explicit-encryption-key-required")
        })
        .map(|finding| (finding.location.path, finding.location.range.start_line))
        .collect();
    hits.sort_unstable();
    assert_eq!(
        hits,
        [
            ("prod/data.tf".into(), 1),
            ("prod/tables.tf.json".into(), 2)
        ]
    );
}

#[test]
fn database_backup_policy_prints_only_resolved_supported_resources() {
    let config = r#"artifactChecks:
  terraformPolicies:
    databaseBackups:
      - paths: ["prod/**/*.tf"]
        resourceTypes: ["aws_elasticache_cluster", "azurerm_postgresql_flexible_server", "google_sql_database_instance"]
      - paths: ["prod/**/*.tf.json"]
        resourceTypes: ["google_sql_database_instance"]
"#;
    let hcl = r#"resource "aws_elasticache_cluster" "no_snapshots" { engine = "redis" }
resource "aws_elasticache_cluster" "memcached" { engine = "memcached" }
resource "aws_elasticache_cluster" "resolved" {
  engine = "redis"
  snapshot_retention_limit = 3
}
resource "azurerm_postgresql_flexible_server" "needs_geo" { geo_redundant_backup_enabled = false }
resource "azurerm_postgresql_flexible_server" "replica" { create_mode = "Replica" }
resource "azurerm_postgresql_flexible_server" "unknown_mode" { create_mode = var.mode }
resource "google_sql_database_instance" "replica" { master_instance_name = var.primary }
resource "google_sql_database_instance" "unknown" {
  settings {
    dynamic "backup_configuration" {
      for_each = var.backups
      content { enabled = true }
    }
  }
}
"#;
    let json = r#"{"resource":{"google_sql_database_instance":{
  "missing":{"settings":[{}]},
  "good":{"settings":[{"backup_configuration":[{"enabled":true}]}]},
  "opaque":{"settings":[{"backup_configuration":[{"enabled":"${var.backups}"}]}]}
}}}"#;
    let files = [
        ("prod/db.tf", hcl),
        ("prod/db.tf.json", json),
        ("dev/db.tf", hcl),
        (
            "prod/other.tf.json",
            r#"{"resource":{"aws_elasticache_cluster":{"excluded":{"engine":"redis"}}}}"#,
        ),
    ];
    let hits = |config| {
        let report = review(config, &files);
        assert!(report.analysis_coverage.is_empty());
        let mut hits: Vec<_> = report
            .findings
            .into_iter()
            .filter(|finding| {
                finding.source.rule_id.as_deref() == Some("terraform-database-backup-policy")
            })
            .map(|finding| (finding.location.path, finding.location.range.start_line))
            .collect();
        hits.sort_unstable();
        hits
    };
    assert!(hits("{}").is_empty());
    assert_eq!(
        hits(config),
        [
            ("prod/db.tf".into(), 1),
            ("prod/db.tf".into(), 7),
            ("prod/db.tf.json".into(), 2),
        ]
    );
}

#[test]
fn explicit_encryption_key_policy_limits_lustre_to_persistent_deployments() {
    let report = review(
        r#"artifactChecks:
  terraformPolicies:
    explicitEncryptionKeys:
      - paths: ["prod/**/*.tf"]
        resourceTypes: ["aws_fsx_lustre_file_system", "aws_s3_object"]
"#,
        &[(
            "prod/storage.tf",
            r#"resource "aws_fsx_lustre_file_system" "persistent" { deployment_type = "PERSISTENT_2" }
resource "aws_fsx_lustre_file_system" "scratch" { deployment_type = "SCRATCH_2" }
resource "aws_fsx_lustre_file_system" "unknown" { deployment_type = var.mode }
resource "aws_fsx_lustre_file_system" "supplied" {
  deployment_type = "PERSISTENT_1"
  kms_key_id = var.key_arn
}
resource "aws_s3_object" "inherited" {}
"#,
        )],
    );
    assert!(report.analysis_coverage.is_empty());
    let mut matches: Vec<_> = report
        .findings
        .into_iter()
        .filter(|finding| {
            finding.source.rule_id.as_deref() == Some("terraform-explicit-encryption-key-required")
        })
        .map(|finding| finding.location.range.start_line)
        .collect();
    matches.sort_unstable();
    assert_eq!(matches, [1, 8]);
}

#[test]
fn gcp_logging_policy_honors_supported_modes_and_coexists_with_bucket_versioning() {
    let config = r#"artifactChecks:
  terraformPolicies:
    gcpStorageVersioning: ["prod/**/*.tf"]
    gcpLogging:
      - paths: ["prod/**/*.tf", "prod/**/*.tf.json"]
"#;
    let hcl = r#"resource "google_storage_bucket" "no_logs_or_versioning" {}
resource "google_storage_bucket" "logging_with_reference" {
  versioning { enabled = true }
  logging { log_bucket = google_storage_bucket.logs.name }
}
resource "google_container_cluster" "managed_visibility" { enable_autopilot = true }
resource "google_container_cluster" "unknown_mode" { enable_autopilot = var.mode }
resource "google_container_cluster" "standard" { enable_autopilot = false }
resource "google_compute_subnetwork" "proxy" { purpose = "REGIONAL_MANAGED_PROXY" }
resource "google_compute_subnetwork" "default" {}
"#;
    let json = r#"{"resource":{"google_data_fusion_instance":{
  "enabled":{"enable_stackdriver_logging":true},
  "disabled":{"enable_stackdriver_logging":false}
}}}"#;
    let report = review(
        config,
        &[
            ("prod/logging.tf", hcl),
            ("dev/logging.tf", hcl),
            ("prod/data.tf.json", json),
        ],
    );
    assert!(report.analysis_coverage.is_empty());
    let mut logging = Vec::new();
    let mut versioning = Vec::new();
    for finding in report.findings {
        let location = (finding.location.path, finding.location.range.start_line);
        match finding.source.rule_id.as_deref() {
            Some("terraform-gcp-logging-policy") => logging.push(location),
            Some("terraform-gcp-storage-bucket-versioning-required") => versioning.push(location),
            _ => {}
        }
    }
    logging.sort_unstable();
    assert_eq!(
        logging,
        [
            ("prod/data.tf.json".into(), 3),
            ("prod/logging.tf".into(), 1),
            ("prod/logging.tf".into(), 8),
            ("prod/logging.tf".into(), 10),
        ]
    );
    assert_eq!(versioning, [("prod/logging.tf".into(), 1)]);
}

#[test]
fn azure_tls_distinguishes_obsolete_literals_from_a_required_explicit_minimum() {
    let config = r#"artifactChecks:
  terraformPolicies:
    azureExplicitMinimumTls:
      - paths: ["prod/**/*.tf"]
        resourceTypes: ["azurerm_storage_account"]
"#;
    let source = r#"resource "azurerm_mssql_server" "legacy" { minimum_tls_version = "1.0" }
resource "azurerm_mssql_server" "provider_default" {}
resource "azurerm_storage_account" "legacy" { min_tls_version = "TLS1_1" }
resource "azurerm_storage_account" "provider_default" {}
resource "azurerm_storage_account" "uses_policy" { min_tls_version = "TLS1_2" }
resource "azurerm_storage_account" "computed" { min_tls_version = var.minimum_tls_version }
"#;
    let files = [("prod/storage.tf", source), ("dev/storage.tf", source)];
    let hits = |config| {
        let report = review(config, &files);
        assert!(report.analysis_coverage.is_empty());
        let mut hits: Vec<_> = report
            .findings
            .into_iter()
            .filter_map(|finding| {
                let id = finding.source.rule_id?;
                matches!(
                    id.as_str(),
                    "terraform-azure-obsolete-tls-minimum"
                        | "terraform-azure-explicit-tls-minimum-required"
                )
                .then_some((
                    finding.location.path,
                    finding.location.range.start_line,
                    id,
                ))
            })
            .collect();
        hits.sort_unstable();
        hits
    };
    let obsolete = [
        (
            "dev/storage.tf".into(),
            1,
            "terraform-azure-obsolete-tls-minimum".into(),
        ),
        (
            "dev/storage.tf".into(),
            3,
            "terraform-azure-obsolete-tls-minimum".into(),
        ),
        (
            "prod/storage.tf".into(),
            1,
            "terraform-azure-obsolete-tls-minimum".into(),
        ),
        (
            "prod/storage.tf".into(),
            3,
            "terraform-azure-obsolete-tls-minimum".into(),
        ),
    ];
    assert_eq!(hits("{}"), obsolete);
    let explicit = (
        "prod/storage.tf".into(),
        4,
        "terraform-azure-explicit-tls-minimum-required".into(),
    );
    assert_eq!(
        hits(config),
        obsolete.into_iter().chain([explicit]).collect::<Vec<_>>()
    );
}

#[test]
fn azure_private_endpoint_policy_applies_to_configured_resource_types() {
    let config = r#"artifactChecks:
  terraformPolicies:
    azurePrivateEndpoints:
      - paths: ["prod/**/*.tf", "prod/**/*.tf.json"]
        resourceTypes: ["azurerm_data_factory"]
"#;
    let hcl = r#"resource "azurerm_data_factory" "omitted" {}
resource "azurerm_data_factory" "enabled" { public_network_enabled = true }
resource "azurerm_data_factory" "disabled" { public_network_enabled = false }
resource "azurerm_data_factory" "computed" { public_network_enabled = var.public }
resource "azurerm_mssql_server" "excluded_kind" { public_network_access_enabled = true }
"#;
    let json = r#"{"resource":{"azurerm_data_factory":{
  "uses_default":{"public_network_enabled":null},
  "private":{"public_network_enabled":false}
}}}"#;
    let files = [
        ("prod/factories.tf", hcl),
        ("prod/factories.tf.json", json),
        ("dev/factories.tf", hcl),
    ];
    let report = review(config, &files);
    assert!(report.analysis_coverage.is_empty());
    let mut hits: Vec<_> = report
        .findings
        .into_iter()
        .filter(|finding| {
            finding.source.rule_id.as_deref() == Some("terraform-azure-private-endpoint-policy")
        })
        .map(|finding| (finding.location.path, finding.location.range.start_line))
        .collect();
    hits.sort_unstable();
    assert_eq!(
        hits,
        [
            ("prod/factories.tf".into(), 1),
            ("prod/factories.tf".into(), 2),
            ("prod/factories.tf.json".into(), 2),
        ]
    );
}

#[test]
fn app_service_logging_policy_combines_channels_and_checks_http_destinations() {
    let config = r#"artifactChecks:
  terraformPolicies:
    azureAppServiceLogging:
      - paths: ["prod/**/*.tf"]
        channels: [detailedErrors, failedRequests]
      - paths: ["prod/**/*.tf"]
        channels: [httpAccess, failedRequests]
"#;
    let hcl = r#"resource "azurerm_app_service_slot" "legacy" {
  logs {
    detailed_error_messages_enabled = false
    failed_request_tracing_enabled = true
    http_logs { file_system {} }
  }
}
resource "azurerm_windows_web_app" "disabled" {
  logs {
    detailed_error_messages = true
    failed_request_tracing = false
    http_logs {}
  }
}
resource "azurerm_windows_web_app_slot" "dynamic" {
  dynamic "logs" {
    for_each = var.logging
    content {}
  }
}
resource "azurerm_linux_web_app" "unsupported" {}
"#;
    let report = review(config, &[("prod/app.tf", hcl), ("dev/app.tf", hcl)]);
    assert!(report.analysis_coverage.is_empty());
    let mut hits: Vec<_> = report
        .findings
        .into_iter()
        .filter(|finding| {
            finding.source.rule_id.as_deref() == Some("terraform-azure-app-service-logging-policy")
        })
        .map(|finding| (finding.location.path, finding.location.range.start_line))
        .collect();
    hits.sort_unstable();
    assert_eq!(
        hits,
        [
            ("prod/app.tf".into(), 3),
            ("prod/app.tf".into(), 8),
            ("prod/app.tf".into(), 11)
        ]
    );
}

fn review(configuration: &str, files: &[(&str, &str)]) -> ReviewReport {
    let mut head = vec![(".autoreview/config.yaml", configuration)];
    head.extend_from_slice(files);
    let repo = init_repo_with_diff(
        &[("README.md", "# Terraform fixture\n")],
        &head,
        "Add Terraform resources and policy configuration",
    );
    let output = tempfile::tempdir().unwrap();
    let report = output.path().join("report.json");
    Command::cargo_bin("autoreview")
        .unwrap()
        .current_dir(repo.path())
        .env("XDG_CACHE_HOME", output.path())
        .args(["diff", "--base", "HEAD~1", "--static-only", "--report-json"])
        .arg(&report)
        .assert()
        .success();
    serde_json::from_slice(&std::fs::read(report).unwrap()).unwrap()
}
