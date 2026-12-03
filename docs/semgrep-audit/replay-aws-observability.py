"""Verify four pinned AWS observability definitions against scoped static review."""

import argparse
import hashlib
import json
from pathlib import Path
import runpy
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
RULE = "terraform-aws-service-requirements"
POLICY = "awsServiceRequirements"
RDS = "aws_db_instance"
EKS = "aws_eks_cluster"
LAMBDA = "aws_lambda_function"
SSM = "aws_ssm_document"
REPLAY = runpy.run_path(str(Path(__file__).with_name("replay-gke-operations-policy.py")))
git, commit, write, replay = (REPLAY[name] for name in ("git", "commit", "write", "replay"))

# Namespace, Semgrep rule, Terraform resource, configured check, upstream
# positives, upstream clean controls, AWS YAML TODOs, exact native positions.
RAW = (
    ("aws", "aws-db-instance-no-logging", RDS, "rdsLogExports",
     (25, 33), (3, 13), (), (25, 40)),
    ("lang", "eks-insufficient-control-plane-logging", EKS, "eksControlPlaneLogs",
     (3, 8), (15, 21, 27, 34), (), (1, 9)),
    ("aws", "aws-lambda-x-ray-tracing-not-active", LAMBDA, "lambdaActiveTracing",
     (2, 9), (19,), (), (2, 14)),
    ("aws", "aws-ssm-document-logging-issues", SSM, "ssmSessionLogProtection",
     (121, 178, 236), (7, 38, 63, 94), (152, 210, 268), (121, 152, 178, 210, 236, 268)),
)

CONTROLS = {
    "rds-logging.tf": (RDS, "rdsLogExports", '''variable "exports" {
  type = set(string)
}

resource "aws_db_instance" "mysql_default" { # hit
  allocated_storage           = 20
  engine                      = "mysql"
  instance_class              = "db.t3.micro"
  manage_master_user_password = true
  username                    = "databaseadmin"
}

resource "aws_db_instance" "postgres_export" {
  allocated_storage               = 20
  engine                          = "postgres"
  instance_class                  = "db.t3.micro"
  manage_master_user_password    = true
  username                        = "databaseadmin"
  enabled_cloudwatch_logs_exports = toset(["postgresql"])
}

resource "aws_db_instance" "mysql_computed" {
  allocated_storage               = 20
  engine                          = "mysql"
  instance_class                  = "db.t3.micro"
  manage_master_user_password    = true
  username                        = "databaseadmin"
  enabled_cloudwatch_logs_exports = var.exports
}

resource "aws_db_instance" "restored" {
  engine              = "mysql"
  instance_class      = "db.t3.micro"
  snapshot_identifier = "application-database-backup"
}

resource "aws_rds_cluster_instance" "aurora_member" {
  cluster_identifier = "application-cluster"
  engine             = "aurora-postgresql"
  instance_class     = "db.r6g.large"
}
'''),
    "eks-control-plane.tf": (EKS, "eksControlPlaneLogs", '''variable "cluster_role_arn" {
  type = string
}
variable "subnet_ids" {
  type = list(string)
}
variable "log_kind" {
  type = string
}

resource "aws_eks_cluster" "missing_audit" {
  name                      = "missing-audit"
  role_arn                  = var.cluster_role_arn
  enabled_cluster_log_types = toset(["api", "authenticator"]) # hit
  vpc_config {
    subnet_ids              = var.subnet_ids
    endpoint_private_access = true
    endpoint_public_access  = false
  }
}

resource "aws_eks_cluster" "complete" {
  name                      = "complete"
  role_arn                  = var.cluster_role_arn
  enabled_cluster_log_types = ["audit", "api", "scheduler"]
  vpc_config {
    subnet_ids              = var.subnet_ids
    endpoint_private_access = true
    endpoint_public_access  = false
  }
}

resource "aws_eks_cluster" "computed" {
  name                      = "computed"
  role_arn                  = var.cluster_role_arn
  enabled_cluster_log_types = ["api", var.log_kind]
  vpc_config {
    subnet_ids              = var.subnet_ids
    endpoint_private_access = true
    endpoint_public_access  = false
  }
}
'''),
    "lambda-tracing.tf": (LAMBDA, "lambdaActiveTracing", '''variable "lambda_role_arn" {
  type = string
}
variable "trace_mode" {
  type = string
}

resource "aws_lambda_function" "passive" {
  function_name = "passive"
  filename      = "example.zip"
  handler       = "index.handler"
  role          = var.lambda_role_arn
  runtime       = "nodejs22.x"
  tracing_config {
    mode = "PassThrough" # hit
  }
}

resource "aws_lambda_function" "active" {
  function_name = "active"
  filename      = "example.zip"
  handler       = "index.handler"
  role          = var.lambda_role_arn
  runtime       = "nodejs22.x"
  tracing_config {
    mode = "Active"
  }
}

resource "aws_lambda_function" "computed" {
  function_name = "computed"
  filename      = "example.zip"
  handler       = "index.handler"
  role          = var.lambda_role_arn
  runtime       = "nodejs22.x"
  tracing_config {
    mode = var.trace_mode
  }
}

data "aws_lambda_function" "external" {
  function_name = "external"
}
'''),
    "session-manager.tf": (SSM, "ssmSessionLogProtection", '''variable "session_document" {
  type = string
}

resource "aws_ssm_document" "no_log_destination" {
  name          = "Audit-NoLogs"
  document_type = "Session"
  # hit next
  content = <<DOC
{
  "schemaVersion": "1.0",
  "sessionType": "Standard_Stream",
  "inputs": {"s3BucketName": "", "s3EncryptionEnabled": true, "cloudWatchLogGroupName": "", "cloudWatchEncryptionEnabled": true}
}
DOC
}

resource "aws_ssm_document" "unencrypted_log_destination" {
  name            = "Audit-Unencrypted"
  document_type   = "Session"
  document_format = "YAML"
  # hit next
  content = <<DOC
schemaVersion: '1.0'
sessionType: Standard_Stream
inputs:
  s3BucketName: session-log-bucket
  s3EncryptionEnabled: true
  cloudWatchLogGroupName: /audit/sessions
  cloudWatchEncryptionEnabled: false
DOC
}

resource "aws_ssm_document" "encrypted_log_destination" {
  name          = "Audit-Encrypted"
  document_type = "Session"
  content = <<DOC
{
  "schemaVersion": "1.0",
  "sessionType": "Standard_Stream",
  "inputs": {"s3BucketName": "", "s3EncryptionEnabled": false, "cloudWatchLogGroupName": "/audit/sessions", "cloudWatchEncryptionEnabled": true}
}
DOC
}

resource "aws_ssm_document" "computed" {
  name          = "Audit-Computed"
  document_type = "Session"
  content       = var.session_document
}

resource "aws_ssm_document" "port" {
  name          = "Audit-Port"
  document_type = "Session"
  content = <<DOC
{
  "schemaVersion": "1.0",
  "sessionType": "Port",
  "parameters": {"portNumber": {"type": "String", "default": "80"}},
  "properties": {"portNumber": "{{ portNumber }}", "type": "LocalPortForwarding"}
}
DOC
}
'''),
}

def stage(repo, upstream):
    fixtures, scopes, expected, controls = [], [], {}, {}
    for namespace, upstream_id, resource, check, positives, clean, todo, hits in RAW:
        stem = f"terraform/{namespace}/security/{upstream_id}"
        definition = git(upstream, "show", f"{PIN}:{stem}.yaml")
        source = git(upstream, "show", f"{PIN}:{stem}.tf")
        assert f"id: {upstream_id}".encode() in definition, stem
        lines = source.decode().splitlines()
        markers = [
            (name, number + 1)
            for number, line in enumerate(lines, 1)
            for name in ("ruleid", "ok", "todoruleid")
            if line.strip() == f"# {name}: {upstream_id}"
        ]
        assert tuple(line for name, line in markers if name == "ruleid") == positives, stem
        if any(name == "ok" for name, _ in markers):
            assert tuple(line for name, line in markers if name == "ok") == clean, stem
        assert tuple(line for name, line in markers if name == "todoruleid") == todo, stem
        path = f"prod/{upstream_id}.tf"
        write(repo, path, source)
        write(repo, f"dev/{upstream_id}.tf", source)
        scopes.append({"paths": [path], "resourceTypes": [resource], "checks": [check]})
        expected[path] = list(hits)
        fixtures.append({
            "upstream_definition": stem + ".yaml",
            "upstream_fixture": stem + ".tf",
            "upstream_id": upstream_id,
            "fixture_sha256": hashlib.sha256(source).hexdigest(),
            "definition_sha256": hashlib.sha256(definition).hexdigest(),
            "upstream_positives": positives,
            "upstream_clean_controls": clean,
            "upstream_todos": todo,
        })
    for name, (resource, check, source) in CONTROLS.items():
        path = f"prod/controls/{name}"
        write(repo, path, source.encode())
        expected[path] = [
            number + int(line.endswith("# hit next"))
            for number, line in enumerate(source.splitlines(), 1)
            if line.endswith(("# hit", "# hit next"))
        ]
        controls[path] = expected[path]
        scopes.append({"paths": [path], "resourceTypes": [resource], "checks": [check]})
    return fixtures, scopes, expected, controls


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("upstream", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("detector_commit")
    parser.add_argument("--baseline", action="store_true", help="Run policy-off evidence only.")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="autoreview-aws-observability-") as directory:
        output = Path(directory)
        repo = output / "repo"
        repo.mkdir()
        git(repo, "init", "-q")
        base = commit(repo, "Empty base")
        fixtures, scopes, expected, controls = stage(repo, args.upstream)
        configured = [("policy off", [], {})]
        if not args.baseline:
            configured.extend((
                ("matching path and resource", scopes, expected),
                ("nonmatching paths", [{**scope, "paths": ["stage/**"]} for scope in scopes], {}),
                ("nonmatching resource", [{**scope, "resourceTypes": ["aws_ec2_transit_gateway"]}
                                         for scope in scopes], {}),
                ("inferred resource type", [{key: value for key, value in scope.items()
                                             if key != "resourceTypes"} for scope in scopes], expected),
            ))
        cases = []
        for label, selected, hits in configured:
            case = replay(args.cli, repo, output, base, label, selected, policy=POLICY, rule=RULE)
            assert case["exact_native_hits"] == hits, (case, hits)
            cases.append(case)
    print(json.dumps({
        "semgrep_pin": PIN,
        "detector_commit": args.detector_commit,
        "cli_sha256": hashlib.sha256(args.cli.read_bytes()).hexdigest(),
        "native_rule_id": RULE,
        "pinned_fixtures": fixtures,
        "supplementary_controls": controls,
        "fixture_semantics": [
            "RDS checks omit/empty exports for supported standalone engines. Restore, replica, "
            "Aurora, and RDS Custom declarations are outside this check. Actual log production "
            "depends on engine settings and deployment.",
            "EKS requires the literal API and audit types. Provider 6.38.0 sends an explicit "
            "logging configuration even for empty sets. The upstream matcher also accepts "
            "the invalid literal somethingelse as an additional list item.",
            "Lambda defaults to PassThrough. Active tracing requires separate evidence for "
            "IAM trace upload permission or event-source support for X-Ray.",
            "SSM checks declared destinations for static JSON and YAML Standard_Stream sessions. "
            "Unused destinations' encryption booleans have no effect. A true encryption flag "
            "expresses a requirement for destination encryption, without establishing deployed "
            "bucket or log group encryption. Computed document content and other session types "
            "remain unresolved or inapplicable.",
        ],
        "cases": cases,
    }, indent=2))


if __name__ == "__main__":
    main()
