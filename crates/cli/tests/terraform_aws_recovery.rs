use assert_cmd::Command;
use autoreview_schema::ReviewReport;
use autoreview_test_support::init_repo_with_diff;

const LOG_RETENTION: &str = "terraform-aws-cloudwatch-log-group-retention-unbounded";
const POINT_IN_TIME_RECOVERY: &str = "terraform-aws-dynamodb-point-in-time-recovery-disabled";

fn exact_rule_hits(files: &[(&str, &str)], rule: &str) -> Vec<(String, u32)> {
    let repo = init_repo_with_diff(
        &[("README.md", "# AWS Terraform fixtures\n")],
        files,
        "Add Terraform configuration",
    );
    let output = tempfile::tempdir().unwrap();
    let report_file = output.path().join("report.json");
    Command::cargo_bin("autoreview")
        .unwrap()
        .current_dir(repo.path())
        .env("XDG_CACHE_HOME", output.path())
        .args([
            "diff",
            "--base",
            "HEAD~1",
            "--static-only",
            "--changed-lines",
            "--aspects",
            "security",
            "--report-json",
        ])
        .arg(&report_file)
        .assert()
        .success();
    let report: ReviewReport =
        serde_json::from_slice(&std::fs::read(report_file).unwrap()).unwrap();
    assert!(report.analysis_coverage.is_empty());
    let mut hits: Vec<_> = report
        .findings
        .into_iter()
        .filter(|hit| hit.source.rule_id.as_deref() == Some(rule))
        .map(|hit| (hit.location.path, hit.location.range.start_line))
        .collect();
    hits.sort_unstable();
    hits
}

#[test]
fn terraform_cloudwatch_log_retention_checks_only_proven_unbounded_settings() {
    let hcl = r#"resource "aws_cloudwatch_log_group" "omitted" {
  name = "/app/omitted"
}
resource "aws_cloudwatch_log_group" "forever" {
  name = "/app/forever"
  retention_in_days = 0
}
resource "aws_cloudwatch_log_group" "monthly" {
  name = "/app/monthly"
  retention_in_days = 30
}
resource "aws_cloudwatch_log_group" "configured" {
  name = "/app/configured"
  retention_in_days = var.retention_window
}
resource "aws_cloudwatch_log_group" "ambiguous" {
  name = "/app/ambiguous"
  retention_in_days = 0
  retention_in_days = 30
}
"#;
    let classes = r#"resource "aws_cloudwatch_log_group" "standard" {
  name = "/app/standard"
  log_group_class = "STANDARD"
}
resource "aws_cloudwatch_log_group" "infrequent" {
  name = "/app/infrequent"
  log_group_class = "INFREQUENT_ACCESS"
  retention_in_days = 0
}
resource "aws_cloudwatch_log_group" "delivery" {
  name = "/app/delivery"
  log_group_class = "DELIVERY"
}
resource "aws_cloudwatch_log_group" "delivery_zero" {
  name = "/app/delivery-zero"
  log_group_class = "DELIVERY"
  retention_in_days = 0
}
resource "aws_cloudwatch_log_group" "configured_class" {
  name = "/app/configured-class"
  log_group_class = var.group_class
}
resource "aws_cloudwatch_log_group" "ambiguous_class" {
  log_group_class = "STANDARD"
  log_group_class = "DELIVERY"
}
"#;
    let json = r#"{
  "resource": {
    "aws_cloudwatch_log_group": {
      "omitted": {"name": "/json/omitted"},
      "forever": {
        "name": "/json/forever",
        "retention_in_days": 0
      },
      "monthly": {"name": "/json/monthly", "retention_in_days": 30},
      "configured": {"name": "/json/configured", "retention_in_days": "${var.log_retention_days}"},
      "ambiguous": {"name": "/json/ambiguous", "retention_in_days": 0, "retention_in_days": 30},
      "delivery": {"name": "/json/delivery", "log_group_class": "DELIVERY", "retention_in_days": 0},
      "configured_class": {"name": "/json/configured-class", "log_group_class": "${var.group_class}"},
      "ambiguous_class": {"name": "/json/ambiguous-class", "log_group_class": "STANDARD", "log_group_class": "DELIVERY"}
    }
  }
}
"#;
    assert_eq!(
        exact_rule_hits(
            &[
                ("hcl/logs.tf", hcl),
                ("hcl/classes.tf", classes),
                ("json/logs.tf.json", json)
            ],
            LOG_RETENTION
        ),
        [
            ("hcl/classes.tf".to_owned(), 1),
            ("hcl/classes.tf".to_owned(), 8),
            ("hcl/logs.tf".to_owned(), 1),
            ("hcl/logs.tf".to_owned(), 6),
            ("json/logs.tf.json".to_owned(), 4),
            ("json/logs.tf.json".to_owned(), 7),
        ]
    );
}

#[test]
fn terraform_dynamodb_pitr_checks_only_proven_disabled_settings() {
    let hcl = r#"resource "aws_dynamodb_table" "omitted" {
  name = "omitted"
  billing_mode = "PAY_PER_REQUEST"
}
resource "aws_dynamodb_table" "disabled" {
  name = "disabled"
  point_in_time_recovery {
    enabled = false
  }
}
resource "aws_dynamodb_table" "enabled" {
  name = "enabled"
  point_in_time_recovery {
    enabled = true
  }
}
resource "aws_dynamodb_table" "configured" {
  point_in_time_recovery {
    enabled = var.enable_recovery
  }
}
resource "aws_dynamodb_table" "dynamic" {
  dynamic "point_in_time_recovery" {
    for_each = var.recovery_settings
    content {
      enabled = point_in_time_recovery.value.enabled
    }
  }
}
resource "aws_dynamodb_table" "ambiguous" {
  point_in_time_recovery {
    enabled = false
  }
  point_in_time_recovery {
    enabled = true
  }
}
resource "aws_dynamodb_table" "duplicate_attribute" {
  point_in_time_recovery {
    enabled = false
    enabled = true
  }
}
"#;
    let json = r#"{
  "resource": {
    "aws_dynamodb_table": {
      "omitted": {"name": "json-omitted"},
      "disabled": {
        "name": "json-disabled",
        "point_in_time_recovery": [{"enabled": false}]
      },
      "enabled": {"point_in_time_recovery": {"enabled": true}},
      "configured": {"point_in_time_recovery": [{"enabled": "${var.enable_recovery}"}]},
      "empty_block": {"point_in_time_recovery": [{}]},
      "ambiguous": {"point_in_time_recovery": [{"enabled": false}, {"enabled": true}]},
      "duplicate_block": {"point_in_time_recovery": [{"enabled": false}], "point_in_time_recovery": [{"enabled": true}]}
    }
  }
}
"#;
    assert_eq!(
        exact_rule_hits(
            &[("hcl/table.tf", hcl), ("json/table.tf.json", json)],
            POINT_IN_TIME_RECOVERY,
        ),
        [
            ("hcl/table.tf".to_owned(), 1),
            ("hcl/table.tf".to_owned(), 8),
            ("json/table.tf.json".to_owned(), 4),
            ("json/table.tf.json".to_owned(), 7),
        ]
    );
}
