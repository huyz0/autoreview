use std::net::IpAddr;

use autoreview_schema::AgentFinding;

use super::syntax::{Resource, Source};
use super::{location, range, resource_finding, Review, Rule, TOOL};

pub(in crate::analyzers) const EKS_UNRESTRICTED_PUBLIC_ENDPOINT: Rule = Rule {
    id: "terraform-aws-eks-unrestricted-public-endpoint",
    category: "security",
    subcategory: "access-control.network",
    tool: TOOL,
    title: "EKS public endpoint accepts an unrestricted address range",
    reference: "https://docs.aws.amazon.com/eks/latest/userguide/cluster-endpoint.html",
    enabled_by: "Terraform AWS EKS cluster resources",
};

pub(in crate::analyzers) const SEARCH_ENCRYPTION_DISABLED: Rule = Rule {
    id: "terraform-aws-search-encryption-at-rest-disabled",
    subcategory: "data-protection.encryption-at-rest",
    title: "Search domain explicitly disables encryption at rest",
    reference: "https://docs.aws.amazon.com/opensearch-service/latest/developerguide/encryption-at-rest.html",
    enabled_by: "Terraform AWS OpenSearch and Elasticsearch domain resources",
    ..EKS_UNRESTRICTED_PUBLIC_ENDPOINT
};

pub(in crate::analyzers) const RDS_PUBLIC_ACCESS: Rule = Rule {
    id: "terraform-aws-rds-public-access",
    title: "RDS resource explicitly enables public accessibility",
    reference: "https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_VPC.WorkingWithRDSInstanceinaVPC.html",
    enabled_by: "Terraform AWS RDS instance and cluster resources",
    ..EKS_UNRESTRICTED_PUBLIC_ENDPOINT
};

pub(in crate::analyzers) const RDS_LITERAL_PASSWORD: Rule = Rule {
    id: "terraform-aws-rds-literal-password",
    subcategory: "secrets.hardcoded-credentials",
    title: "RDS master password is written as a source literal",
    reference: "https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/rds-secrets-manager.html",
    enabled_by: "Terraform AWS RDS resources with master password arguments",
    ..EKS_UNRESTRICTED_PUBLIC_ENDPOINT
};

pub(in crate::analyzers) const RDS_INSTANCE_AUTOMATED_BACKUPS_DISABLED: Rule = Rule {
    id: "terraform-aws-rds-instance-disables-automated-backups",
    subcategory: "data-protection.backups",
    title: "RDS DB instance declares zero automated backup retention",
    reference: "https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_WorkingWithAutomatedBackups.BackupRetention.html",
    enabled_by: "Terraform AWS RDS DB instances",
    ..EKS_UNRESTRICTED_PUBLIC_ENDPOINT
};

pub(in crate::analyzers) const DOCDB_AUDIT_LOGS_NOT_EXPORTED: Rule = Rule {
    id: "terraform-aws-documentdb-audit-logs-not-exported",
    subcategory: "logging.audit",
    title: "DocumentDB cluster configuration omits CloudWatch audit log export",
    reference: "https://docs.aws.amazon.com/documentdb/latest/devguide/event-auditing.html",
    enabled_by: "Terraform AWS DocumentDB clusters",
    ..EKS_UNRESTRICTED_PUBLIC_ENDPOINT
};

pub(in crate::analyzers) const ALB_INVALID_HEADER_FILTER_DISABLED: Rule = Rule {
    id: "terraform-aws-alb-retains-invalid-http-headers",
    subcategory: "access-control.network",
    title: "Application Load Balancer leaves invalid HTTP header filtering disabled",
    reference: "https://docs.aws.amazon.com/elasticloadbalancing/latest/application/application-load-balancers.html#load-balancer-attributes",
    enabled_by: "Terraform AWS Application Load Balancers",
    ..EKS_UNRESTRICTED_PUBLIC_ENDPOINT
};

pub(in crate::analyzers) const REDSHIFT_REQUIRES_TLS_DISABLED: Rule = Rule {
    id: "terraform-aws-redshift-parameter-group-disables-required-tls",
    subcategory: "transport.tls",
    title: "Redshift parameter group leaves TLS optional",
    reference:
        "https://docs.aws.amazon.com/redshift/latest/mgmt/working-with-parameter-groups.html",
    enabled_by: "Terraform AWS Redshift cluster parameter groups",
    ..EKS_UNRESTRICTED_PUBLIC_ENDPOINT
};

pub(super) fn alb_header_filter(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
) -> Option<AgentFinding> {
    let kind = "load_balancer_type";
    let application = match source.field(resource.body, kind) {
        Some(field) => {
            source.is_null(field.value)
                || source.string(field.value).as_deref() == Some("application")
        }
        None => !source.has_field(resource.body, kind),
    };
    if !application {
        return None;
    }
    let key = "drop_invalid_header_fields";
    let site = match source.field(resource.body, key) {
        Some(field)
            if source.is_null(field.value)
                || source.coerced_boolean(field.value) == Some(false) =>
        {
            field.site
        }
        None if !source.has_field(resource.body, key) => resource.site,
        _ => return None,
    };
    Some(resource_finding(
        &ALB_INVALID_HEADER_FILTER_DISABLED, path, resource, site, key,
        "Enable drop_invalid_header_fields so the load balancer drops header names outside its allowed character set.",
    ))
}

pub(super) fn redshift_required_tls(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
) -> Option<AgentFinding> {
    let family = source.field(resource.body, "family")?;
    let family_name = source.string(family.value)?;
    if !matches!(family_name.as_str(), "redshift-1.0" | "redshift-2.0")
        || !source.dynamic_blocks(resource.body, "parameter").is_empty()
    {
        return None;
    }

    let parameters = source.blocks(resource.body, "parameter");
    if let Some(field) = source.field(resource.body, "parameter") {
        let resolved = source.sequence(field.value).map_or_else(
            || !parameters.is_empty() || source.is_null(field.value),
            |items| items.len() == parameters.len(),
        );
        if !resolved {
            return None;
        }
    } else if source.has_field(resource.body, "parameter")
        || (parameters.is_empty() && source.has_block(resource.body, "parameter"))
    {
        return None;
    }

    let mut require_ssl = None;
    for parameter in parameters {
        let name = source.string(source.field(parameter, "name")?.value)?;
        if name.eq_ignore_ascii_case("require_ssl") && require_ssl.replace(parameter).is_some() {
            return None;
        }
    }
    let (site, evidence) = match require_ssl {
        Some(parameter) => {
            let value = source.field(parameter, "value")?;
            (source.coerced_boolean(value.value) == Some(false))
                .then_some((value.site, "require_ssl = false"))?
        }
        None if family_name == "redshift-1.0" => {
            (family.site, "redshift-1.0 defaults require_ssl to false")
        }
        None => return None,
    };
    Some(resource_finding(
        &REDSHIFT_REQUIRES_TLS_DISABLED, path, resource, site, evidence,
        "Set require_ssl to true and confirm that clients can connect over TLS before applying the associated parameter group.",
    ))
}

pub(super) fn docdb_audit_export(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
) -> Option<AgentFinding> {
    let key = "enabled_cloudwatch_logs_exports";
    let site = match source.field(resource.body, key) {
        Some(field) if source.is_null(field.value) => field.site,
        Some(field) => {
            let exports = source.literal_sequence(field.value)?;
            if !exports
                .iter()
                .all(|value| source.string(*value).as_deref() == Some("profiler"))
            {
                return None;
            }
            field.site
        }
        None if !source.has_field(resource.body, key) => resource.site,
        None => return None,
    };
    Some(resource_finding(
        &DOCDB_AUDIT_LOGS_NOT_EXPORTED, path, resource, site, key,
        "Include audit in the CloudWatch log exports and verify event auditing in the cluster parameter group.",
    ))
}

pub(super) fn rds_backup_retention(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
) -> Option<AgentFinding> {
    let field = source.field(resource.body, "backup_retention_period")?;
    if source.unsigned_integer(field.value) != Some(0)
        && source.string(field.value).as_deref() != Some("0")
    {
        return None;
    }
    let engine = "engine";
    if source.has_field(resource.body, engine)
        && !source
            .field(resource.body, engine)
            .and_then(|field| source.string(field.value))
            .is_some_and(|name| !name.starts_with("aurora") && !name.starts_with("custom-oracle"))
    {
        return None;
    }
    Some(resource_finding(
        &RDS_INSTANCE_AUTOMATED_BACKUPS_DISABLED, path, resource, field.site, "backup_retention_period = 0",
        "Set a nonzero retention period where the database requires automated backups. Plan for an outage when changing an existing instance from zero retention.",
    ))
}

pub(super) fn eks_endpoint(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
) -> Option<AgentFinding> {
    let vpc = source.block(resource.body, "vpc_config")?;
    let public = source.field(vpc, "endpoint_public_access");
    if !match public {
        Some(field) => source.boolean(field.value) == Some(true) || source.is_null(field.value),
        None => !source.has_field(vpc, "endpoint_public_access"),
    } {
        return None;
    }

    let cidrs = source.field(vpc, "public_access_cidrs");
    let unrestricted = match cidrs {
        Some(field) if !source.is_null(field.value) => {
            let entries = source.sequence(field.value)?;
            entries.is_empty()
                || entries.iter().any(|entry| {
                    source.string(*entry).is_some_and(|cidr| {
                        cidr.split_once('/').is_some_and(|(address, prefix)| {
                            address.parse::<IpAddr>().is_ok() && prefix.parse::<u8>() == Ok(0)
                        })
                    })
                })
        }
        Some(_) => true,
        None => !source.has_field(vpc, "public_access_cidrs"),
    };
    if !unrestricted {
        return None;
    }

    let mut finding = resource_finding(
        &EKS_UNRESTRICTED_PUBLIC_ENDPOINT, path, resource,
        cidrs.or(public).map_or(resource.site, |field| field.site),
        "EKS vpc_config grants unrestricted public endpoint access",
        "This configuration allows public endpoint access from any address in at least one IP family. Use private access or specify trusted public CIDR ranges.",
    );
    if let (Some(public), Some(_)) = (public, cidrs) {
        finding
            .related_locations
            .get_or_insert_default()
            .push(location(path, public.site, "endpoint_public_access"));
    }
    Some(finding)
}

pub(super) fn search_encryption(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
) -> Option<AgentFinding> {
    let block = source.block(resource.body, "encrypt_at_rest")?;
    let field = source
        .field(block, "enabled")
        .filter(|field| source.boolean(field.value) == Some(false))?;
    Some(resource_finding(
        &SEARCH_ENCRYPTION_DISABLED, path, resource, field.site, "encrypt_at_rest.enabled = false",
        "Enable at-rest encryption on a supported engine version. Check the domain's migration and KMS key requirements before applying the change.",
    ))
}

pub(super) fn rds_public_access(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
) -> Option<AgentFinding> {
    let field = source
        .field(resource.body, "publicly_accessible")
        .filter(|field| source.boolean(field.value) == Some(true))?;
    Some(resource_finding(
        &RDS_PUBLIC_ACCESS, path, resource, field.site, "publicly_accessible = true",
        "This resource requests a publicly accessible database endpoint. Use private access unless the deployment requires a public endpoint and constrains it with network controls.",
    ))
}

pub(super) fn rds_passwords(
    path: &str,
    source: &Source<'_>,
    kind: &str,
    resource: &Resource<'_>,
    security: bool,
    review: &mut Review,
) {
    let names = match kind {
        "aws_db_instance" => ["password", "password_wo"],
        "aws_rds_cluster" => ["master_password", "master_password_wo"],
        _ => return,
    };
    for field in source.fields(resource.body) {
        let Some(name) = source
            .key_name(field.key)
            .filter(|key| names.contains(&key.as_str()))
        else {
            continue;
        };
        if source.is_null(field.value) {
            continue;
        }
        review.sensitive.add(path, range(field.site));
        if security && source.nonempty_literal_string(field.value) {
            review.findings.push(resource_finding(
                &RDS_LITERAL_PASSWORD, path, resource, field.site, &name,
                "Source control exposes this master password literal. Use RDS-managed credentials or supply the password at runtime.",
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzers::terraform::{aws_security::EC2_OPTIONAL_IMDS_TOKEN, run};

    fn review(path: &str, source: &str) -> Review {
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(directory.path().join(path), source).unwrap();
        run(directory.path(), &[path.into()], |_| true).unwrap()
    }

    fn ids(result: &Review) -> Vec<&str> {
        result
            .findings
            .iter()
            .map(|item| item.source.rule_id.as_deref().unwrap())
            .collect()
    }

    #[test]
    fn eks_defaults_world_ranges_and_private_controls() {
        let result = review(
            "clusters.tf",
            r#"resource "aws_eks_cluster" "default" {
  vpc_config {
    subnet_ids = var.subnets
  }
}
resource "aws_eks_cluster" "world" {
  vpc_config {
    endpoint_public_access = (true)
    public_access_cidrs = ["0:0:0:0:0:0:0:0/0"]
  }
}
resource "aws_eks_cluster" "empty" {
  vpc_config {
    public_access_cidrs = []
  }
}
resource "aws_eks_cluster" "restricted" {
  vpc_config {
    endpoint_public_access = true
    public_access_cidrs = ["192.0.2.0/24"]
  }
}
resource "aws_eks_cluster" "private" {
  vpc_config {
    endpoint_public_access = false
    public_access_cidrs = ["0.0.0.0/0"]
  }
}
resource "aws_eks_cluster" "unknown" {
  vpc_config {
    endpoint_public_access = var.is_public
    public_access_cidrs = ["0.0.0.0/0"]
  }
}
resource "aws_eks_cluster" "dynamic" {
  vpc_config {
    public_access_cidrs = var.approved_ranges
  }
}
resource "aws_eks_cluster" "incomplete" {
  name = "no-vpc"
}
"#,
        );
        assert!(result.coverage.is_empty(), "{:?}", result.coverage);
        assert_eq!(ids(&result), [EKS_UNRESTRICTED_PUBLIC_ENDPOINT.id; 3]);
        assert_eq!(
            result
                .findings
                .iter()
                .map(|f| f.location.range.start_line)
                .collect::<Vec<_>>(),
            [1, 9, 14]
        );
    }

    #[test]
    fn rds_passwords_exclude_computed_values_and_redact_overlapping_excerpts() {
        let source = r#"resource "aws_db_instance" "literal" {
  password = "example-only-literal"
  publicly_accessible = true
}
resource "aws_rds_cluster" "write_only" {
  master_password_wo = <<-PASSWORD
    example-only-heredoc
  PASSWORD
  master_password_wo_version = 2
}
resource "aws_rds_cluster" "computed" {
  master_password_wo = <<-PASSWORD
    ${var.credential}
  PASSWORD
}
resource "aws_db_instance" "managed" {
  manage_master_user_password = true
  password = null
}
"#;
        let result = review("db.tf", source);
        assert!(result.coverage.is_empty(), "{:?}", result.coverage);
        assert_eq!(
            ids(&result),
            [
                RDS_LITERAL_PASSWORD.id,
                RDS_PUBLIC_ACCESS.id,
                RDS_LITERAL_PASSWORD.id
            ]
        );
        let mut other = RDS_PUBLIC_ACCESS.finding(
            "db.tf",
            super::super::LocationRange {
                start_line: 6,
                end_line: Some(9),
                ..Default::default()
            },
            "example-only-heredoc",
            "Independent analyzer".into(),
        );
        other.suggested_patch = Some("example-only-heredoc".into());
        result.redact_excerpts(std::slice::from_mut(&mut other));
        assert!(other.location.snippet.contains("omitted"));
        assert!(other.suggested_patch.is_none());
        assert!(!serde_json::to_string(&result.findings)
            .unwrap()
            .contains("example-only-"));
    }

    #[test]
    fn handles_terraform_json_and_respects_explicit_controls() {
        let result = review(
            "aws.tf.json",
            r#"{
  "resource": {
    "aws_instance": {
      "optional": {"metadata_options":[{"http_tokens":"optional"}]},
      "disabled": {"metadata_options":[{"http_tokens":"optional","http_endpoint":"disabled"}]},
      "default": {"ami":"auto"}
    },
    "aws_eks_cluster": {
      "public": {"vpc_config":[{"endpoint_public_access":null,"public_access_cidrs":["0.0.0.0/0"]}]},
      "restricted": {"vpc_config":[{"public_access_cidrs":["192.0.2.0/24"]}]}
    },
    "aws_opensearch_domain": {
      "opt_out": {"encrypt_at_rest":[{"enabled":false}]},
      "secured": {"encrypt_at_rest":[{"enabled":true}]},
      "unresolved": {"encrypt_at_rest":[{"enabled":"${var.encrypt}"}]},
      "omitted": {"domain_name":"example"}
    },
    "aws_rds_cluster_instance": {
      "public": {"publicly_accessible":true},
      "computed": {"publicly_accessible":"${var.is_public}"}
    },
    "aws_db_instance": {
      "literal": {"password_wo":"example-only-json"},
      "computed": {"password":"${var.master_password}"}
    }
  }
}"#,
        );
        assert!(result.coverage.is_empty(), "{:?}", result.coverage);
        assert_eq!(
            ids(&result),
            [
                EC2_OPTIONAL_IMDS_TOKEN.id,
                EKS_UNRESTRICTED_PUBLIC_ENDPOINT.id,
                SEARCH_ENCRYPTION_DISABLED.id,
                RDS_PUBLIC_ACCESS.id,
                RDS_LITERAL_PASSWORD.id,
            ]
        );
    }
}
