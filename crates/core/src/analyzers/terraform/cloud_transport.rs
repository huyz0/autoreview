use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::syntax::{Resource, Source};
use super::{location, resource_finding, TOOL};
use crate::analyzers::artifact_policy::Rule;

pub(in crate::analyzers) const AZURE_STORAGE_HTTP: Rule = Rule {
    id: "terraform-azure-storage-allows-http",
    category: "security",
    subcategory: "transport.tls",
    tool: TOOL,
    title: "Azure Storage account allows HTTP requests",
    reference:
        "https://learn.microsoft.com/en-us/azure/storage/common/storage-require-secure-transfer",
    enabled_by: "Terraform Azure Storage account resources",
};

pub(in crate::analyzers) const GCP_CLOUD_SQL_CLEARTEXT: Rule = Rule {
    id: "terraform-gcp-cloud-sql-allows-cleartext",
    category: "security",
    subcategory: "transport.tls",
    tool: TOOL,
    title: "Cloud SQL allows unencrypted direct connections",
    reference: "https://docs.cloud.google.com/sql/docs/mysql/admin-api/rest/v1/instances#sslmode",
    enabled_by: "Terraform Google Cloud SQL database instance resources",
};

pub(in crate::analyzers) const AWS_OPENSEARCH_LEGACY_TLS: Rule = Rule {
    id: "terraform-aws-opensearch-legacy-tls",
    category: "security",
    subcategory: "transport.tls",
    tool: TOOL,
    title: "OpenSearch domain accepts TLS 1.0 or 1.1",
    reference: "https://docs.aws.amazon.com/opensearch-service/latest/APIReference/API_DomainEndpointOptions.html",
    enabled_by: "Terraform AWS OpenSearch and Elasticsearch domain resources",
};

pub(in crate::analyzers) const AWS_OPENSEARCH_NODE_TRANSPORT_UNENCRYPTED: Rule = Rule {
    id: "terraform-aws-opensearch-unencrypted-node-transport",
    title: "OpenSearch domain has node-to-node encryption disabled",
    reference: "https://docs.aws.amazon.com/opensearch-service/latest/developerguide/ntn.html",
    ..AWS_OPENSEARCH_LEGACY_TLS
};

pub(super) fn opensearch(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
    findings: &mut Vec<AgentFinding>,
) {
    if let Some(field) = source
        .block(resource.body, "domain_endpoint_options")
        .and_then(|endpoint| source.field(endpoint, "tls_security_policy"))
        .filter(|field| source.string(field.value).as_deref() == Some("Policy-Min-TLS-1-0-2019-07"))
    {
        findings.push(resource_finding(
            &AWS_OPENSEARCH_LEGACY_TLS, path, resource, field.site,
            "tls_security_policy permits TLS 1.0",
            "This domain endpoint accepts TLS 1.0 and 1.1. Select a supported policy with a minimum of TLS 1.2.",
        ));
    }

    let key = "node_to_node_encryption";
    if !source.dynamic_blocks(resource.body, key).is_empty() {
        return;
    }
    let (site, snippet) = match source.block(resource.body, key) {
        Some(block) => (
            source
                .field(block, "enabled")
                .filter(|field| source.coerced_boolean(field.value) == Some(false))
                .map(|field| field.site),
            "node_to_node_encryption.enabled = false",
        ),
        None if !source.has_block(resource.body, key) && !source.has_field(resource.body, key) => {
            let site = source
                .block(resource.body, "cluster_config")
                .and_then(|cluster| {
                    source
                        .field(cluster, "instance_count")
                        .filter(|field| {
                            source
                                .unsigned_integer(field.value)
                                .is_some_and(|count| count > 1)
                        })
                        .or_else(|| {
                            ["dedicated_master_enabled", "warm_enabled"]
                                .into_iter()
                                .filter_map(|setting| source.field(cluster, setting))
                                .find(|field| source.coerced_boolean(field.value) == Some(true))
                        })
                        .map(|field| field.site)
                });
            (site, "Multi-node domain omits node-to-node encryption")
        }
        _ => return,
    };
    if let Some(site) = site {
        findings.push(resource_finding(
            &AWS_OPENSEARCH_NODE_TRANSPORT_UNENCRYPTED, path, resource, site,
            snippet,
            "Enable node-to-node encryption to protect inter-node traffic. Check the engine version and provider plan before changing an existing domain because older versions can require replacement.",
        ));
    }
}

pub(super) fn azure_storage(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
) -> Option<AgentFinding> {
    let current = "https_traffic_only_enabled";
    let key = if source.has_field(resource.body, current) {
        current
    } else {
        "enable_https_traffic_only"
    };
    let secure = source
        .field(resource.body, key)
        .filter(|field| source.boolean(field.value) == Some(false))?;
    Some(resource_finding(
        &AZURE_STORAGE_HTTP,
        path,
        resource,
        secure.site,
        key,
        "This account disables secure transfer, so its Storage REST endpoints can accept HTTP. Set the HTTPS-only flag to true.",
    ))
}

pub(super) fn cloud_sql(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
    ip: Node<'_>,
) -> Option<AgentFinding> {
    let mode = source.field(ip, "ssl_mode");
    let (site, key) = match mode {
        Some(field)
            if source.string(field.value).as_deref() == Some("ALLOW_UNENCRYPTED_AND_ENCRYPTED") =>
        {
            (field.site, "ssl_mode")
        }
        Some(field) if !source.is_null(field.value) => return None,
        None if source.has_field(ip, "ssl_mode") => return None,
        _ => {
            let legacy = source
                .field(ip, "require_ssl")
                .filter(|field| source.boolean(field.value) == Some(false))?;
            (legacy.site, "require_ssl")
        }
    };
    let mut finding = resource_finding(
        &GCP_CLOUD_SQL_CLEARTEXT,
        path,
        resource,
        site,
        key,
        "This SSL setting allows unencrypted direct connections to the database. Require TLS with ssl_mode = ENCRYPTED_ONLY or a supported mode that also requires client certificates.",
    );
    if key == "require_ssl" {
        finding
            .related_locations
            .get_or_insert_default()
            .push(location(path, ip, "ip_configuration"));
    }
    Some(finding)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzers::terraform::{run, KINESIS_UNENCRYPTED_STREAM};

    #[test]
    fn distinguishes_endpoint_and_inter_node_encryption_on_aws_search_domains() {
        let dir = tempfile::tempdir().unwrap();
        let source = r#"resource "aws_opensearch_domain" "legacy" {
  domain_endpoint_options {
    tls_security_policy = "Policy-Min-TLS-1-0-2019-07"
  }
  node_to_node_encryption { enabled = false }
}
resource "aws_opensearch_domain" "configured_multi" {
  cluster_config { instance_count = (2) }
}
resource "aws_opensearch_domain" "dedicated" {
  cluster_config { dedicated_master_enabled = true }
}
resource "aws_elasticsearch_domain" "single" {
  cluster_config { instance_count = 1 }
}
resource "aws_opensearch_domain" "modern" {
  domain_endpoint_options {
    tls_security_policy = "Policy-Min-TLS-1-2-PFS-2023-10"
  }
  cluster_config { instance_count = 2 }
  node_to_node_encryption { enabled = true }
}
resource "aws_opensearch_domain" "computed" {
  cluster_config { instance_count = var.node_count }
}
resource "aws_opensearch_domain" "computed_encryption" {
  cluster_config { instance_count = 2 }
  node_to_node_encryption { enabled = var.enabled }
}
"#;
        std::fs::write(dir.path().join("search.tf"), source).unwrap();
        let report = run(dir.path(), &["search.tf".into()], |_| true).unwrap();
        assert!(report.coverage.is_empty());
        let findings: Vec<_> = report
            .findings
            .iter()
            .map(|item| {
                (
                    item.source.rule_id.as_deref().unwrap(),
                    item.location.range.start_line,
                )
            })
            .collect();
        assert_eq!(
            findings,
            [
                (AWS_OPENSEARCH_LEGACY_TLS.id, 3),
                (AWS_OPENSEARCH_NODE_TRANSPORT_UNENCRYPTED.id, 5),
                (AWS_OPENSEARCH_NODE_TRANSPORT_UNENCRYPTED.id, 8),
                (AWS_OPENSEARCH_NODE_TRANSPORT_UNENCRYPTED.id, 11),
            ]
        );
    }

    #[test]
    fn reports_workspaces_volume_encryption_independently() {
        let dir = tempfile::tempdir().unwrap();
        let source = r#"{"resource": {
  "aws_workspaces_workspace": {
    "root_only": {"root_volume_encryption_enabled": true, "user_volume_encryption_enabled": false},
    "user_only": {"user_volume_encryption_enabled": true},
    "defaults": {"user_volume_encryption_enabled": null, "root_volume_encryption_enabled": "${var.enable_root}"},
    "protected": {"root_volume_encryption_enabled": true, "user_volume_encryption_enabled": true}
  }
}}"#;
        std::fs::write(dir.path().join("workspaces.tf.json"), source).unwrap();
        let report = run(dir.path(), &["workspaces.tf.json".into()], |_| true).unwrap();
        assert!(report.coverage.is_empty());
        let ids: Vec<_> = report
            .findings
            .iter()
            .filter_map(|item| item.source.rule_id.as_deref())
            .collect();
        assert_eq!(
            ids,
            [
                crate::analyzers::terraform::WORKSPACES_UNENCRYPTED_USER_VOLUME.id,
                crate::analyzers::terraform::WORKSPACES_UNENCRYPTED_ROOT_VOLUME.id,
                crate::analyzers::terraform::WORKSPACES_UNENCRYPTED_USER_VOLUME.id,
            ]
        );
    }

    #[test]
    fn storage_and_cloud_sql_distinguish_default_legacy_and_current_fields() {
        let source = r#"resource "azurerm_storage_account" "legacy" {
  enable_https_traffic_only = false # finding enable_https_traffic_only
}
resource "azurerm_storage_account" "current" {
  https_traffic_only_enabled = (false) # finding https_traffic_only_enabled
}
resource "azurerm_storage_account" "secure" { https_traffic_only_enabled = true }
resource "azurerm_storage_account" "default" { name = "default" }
resource "azurerm_storage_account" "unknown" { https_traffic_only_enabled = var.https }
resource "google_sql_database_instance" "legacy" {
  settings {
    ip_configuration {
      require_ssl = false # finding require_ssl
    }
  }
}
resource "google_sql_database_instance" "current" {
  settings {
    ip_configuration {
      ssl_mode = "ALLOW_UNENCRYPTED_AND_ENCRYPTED" # finding ssl_mode
      require_ssl = false
    }
  }
}
resource "google_sql_database_instance" "modern" {
  settings {
    ip_configuration {
      ssl_mode = "ENCRYPTED_ONLY"
      require_ssl = false
    }
  }
}
resource "google_sql_database_instance" "unknown" {
  settings {
    ip_configuration {
      ssl_mode = var.mode
      require_ssl = false
    }
  }
}
resource "google_sql_database_instance" "unset" {
  settings {
    ip_configuration {
      ssl_mode = (null)
      require_ssl = false # finding require_ssl
    }
  }
}
resource "google_sql_database_instance" "default" {
  settings {
    ip_configuration { ipv4_enabled = true }
  }
}"#;
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(directory.path().join("security.tf"), source).unwrap();
        let review = run(directory.path(), &["security.tf".into()], |_| true).unwrap();
        assert!(review.coverage.is_empty(), "{:?}", review.coverage);
        let expected: Vec<_> = source
            .lines()
            .enumerate()
            .filter_map(|(line, text)| Some((line as u32 + 1, text.split_once("# finding ")?.1)))
            .collect();
        let found: Vec<_> = review
            .findings
            .iter()
            .map(|finding| {
                (
                    finding.location.range.start_line,
                    finding.location.snippet.as_str(),
                )
            })
            .collect();
        assert_eq!(found, expected);
    }

    #[test]
    fn json_kinesis_defaults_attach_to_the_individual_stream() {
        let source = r#"{
  "resource": {
    "aws_kinesis_stream": {
      "unset": {"name": "first"},
      "null_value": {"encryption_type": null},
      "off": {"encryption_type": "NONE"},
      "secure": {"encryption_type": "KMS"},
      "dynamic": {"encryption_type": "${var.type}"},
      "another_unset": {"name": "second"}
    },
    "google_sql_database_instance": {
      "cleartext": {"settings": [{"ip_configuration": [{"ssl_mode": "ALLOW_UNENCRYPTED_AND_ENCRYPTED"}]}]},
      "both": {"settings": {"ip_configuration": {"require_ssl": false, "ssl_mode": "ENCRYPTED_ONLY"}}}
    },
    "azurerm_storage_account": {
      "http": {"https_traffic_only_enabled": false},
      "default": {"min_tls_version": "TLS1_2"}
    }
  }
}"#;
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(directory.path().join("security.tf.json"), source).unwrap();
        let review = run(directory.path(), &["security.tf.json".into()], |_| true).unwrap();
        assert!(review.coverage.is_empty(), "{:?}", review.coverage);
        let found: Vec<_> = review
            .findings
            .iter()
            .map(|finding| {
                (
                    finding.location.range.start_line,
                    finding.source.rule_id.as_deref().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            found,
            [
                (4, KINESIS_UNENCRYPTED_STREAM.id),
                (5, KINESIS_UNENCRYPTED_STREAM.id),
                (6, KINESIS_UNENCRYPTED_STREAM.id),
                (9, KINESIS_UNENCRYPTED_STREAM.id),
                (12, GCP_CLOUD_SQL_CLEARTEXT.id),
                (16, AZURE_STORAGE_HTTP.id),
            ]
        );
    }
}
