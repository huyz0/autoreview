use std::{collections::BTreeMap, net::Ipv4Addr};

use autoreview_schema::{AgentFinding, AnalysisCoverageIssue};
use tree_sitter::Node;

use super::syntax::{Field, Resource, Source};
use super::{cloud_transport, location, resource_finding, Review, Rule, TOOL};

pub(in crate::analyzers) const GCP_CLOUD_SQL_UNRESTRICTED_IPV4: Rule = Rule {
    id: "terraform-gcp-cloud-sql-unrestricted-ipv4",
    category: "security",
    subcategory: "access-control.network",
    tool: TOOL,
    title: "Cloud SQL allows an unrestricted authorized IPv4 range",
    reference: "https://docs.cloud.google.com/sql/docs/security-best-practices",
    enabled_by: "Terraform Google Cloud SQL database instance resources",
};

pub(in crate::analyzers) const GCP_CLOUD_SQL_MYSQL_LOCAL_INFILE_ENABLED: Rule = Rule {
    id: "terraform-gcp-cloud-sql-mysql-local-infile-enabled",
    subcategory: "data-protection.file-access",
    title: "Cloud SQL MySQL configuration enables local file loading",
    reference: "https://docs.cloud.google.com/sql/docs/mysql/flags#list-flags",
    ..GCP_CLOUD_SQL_UNRESTRICTED_IPV4
};

pub(in crate::analyzers) const GCP_POSTGRES_LOG_LEVEL_INVALID: Rule = Rule {
    id: "terraform-gcp-cloud-sql-postgres-log-min-messages-invalid",
    category: "correctness",
    subcategory: "configuration.validation",
    title: "Cloud SQL PostgreSQL sets an invalid log_min_messages level",
    reference: "https://cloud.google.com/sql/docs/postgres/flags#list-flags",
    enabled_by: "Terraform Google Cloud SQL PostgreSQL instance database flags",
    ..GCP_CLOUD_SQL_UNRESTRICTED_IPV4
};

pub(super) fn postgres_log_level(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
) -> Option<AgentFinding> {
    let settings = postgres_settings(source, resource)?;
    let value = DatabaseFlags::read(source, settings)?.value("log_min_messages")??;
    let level = source.string(value.value)?;
    if matches!(
        level.to_ascii_uppercase().as_str(),
        "DEBUG5" | "DEBUG4" | "DEBUG3" | "DEBUG2" | "DEBUG1" | "INFO" | "NOTICE" | "WARNING"
            | "ERROR" | "LOG" | "FATAL" | "PANIC"
    ) {
        return None;
    }
    Some(resource_finding(
        &GCP_POSTGRES_LOG_LEVEL_INVALID,
        path,
        resource,
        value.site,
        "log_min_messages sets an unknown level",
        "Choose a log_min_messages level supported by Cloud SQL PostgreSQL.",
    ))
}

pub(super) fn postgres_settings<'tree>(
    source: &Source<'_>,
    resource: &Resource<'tree>,
) -> Option<Node<'tree>> {
    let version = source.string(source.field(resource.body, "database_version")?.value)?;
    let major = version.strip_prefix("POSTGRES_")?;
    if major.is_empty() || !major.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let blocks = source.complete_blocks(resource.body, "settings")?;
    match blocks.as_slice() {
        [settings] => Some(*settings),
        _ => None,
    }
}

pub(super) fn cloud_sql(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
    review: &mut Review,
) {
    let Some(settings) = source.block(resource.body, "settings") else {
        return;
    };
    review
        .findings
        .extend(mysql_local_infile(path, source, resource, settings));
    let ip = source.block(settings, "ip_configuration");
    let Some(ip) = ip else { return };
    review
        .findings
        .extend(cloud_transport::cloud_sql(path, source, resource, ip));

    let ipv4 = source.field(ip, "ipv4_enabled");
    let public = match ipv4 {
        Some(flag) if !source.is_null(flag.value) => source.boolean(flag.value),
        None if source.has_field(ip, "ipv4_enabled") => None,
        _ => Some(true),
    };
    if public == Some(false) {
        return;
    }
    for network in source.blocks(ip, "authorized_networks") {
        let Some(value) = unrestricted(source, network) else {
            continue;
        };
        match public {
            Some(true) => review.findings.push(sql_finding(path, resource, value, ipv4, None)),
            _ => review.coverage.push(unresolved(path, ipv4.map_or(ip, |field| field.site),
                "The authorized network is unrestricted but Terraform does not provide a literal public IPv4 setting.")),
        }
    }
    for block in source.dynamic_blocks(ip, "authorized_networks") {
        let Some(value) = source
            .block(block, "content")
            .and_then(|network| unrestricted(source, network))
        else {
            continue;
        };
        let iteration = source.field(block, "for_each");
        match iteration.and_then(|field| source.literal_collection_nonempty(field.value)) {
            Some(false) => {}
            Some(true) if public == Some(true) => {
                review.findings.push(sql_finding(path, resource, value, ipv4, iteration));
            }
            _ => review.coverage.push(unresolved(path, iteration.map_or(block, |field| field.site),
                "The dynamic authorized network contains an unrestricted range, but its expansion or public IPv4 setting could not be resolved.")),
        }
    }
}

fn mysql_local_infile(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
    settings: Node<'_>,
) -> Option<AgentFinding> {
    let version = source.field(resource.body, "database_version")?;
    let version = source.string(version.value)?;
    let version = version.strip_prefix("MYSQL_")?;
    if !version.contains('_')
        || version
            .split('_')
            .any(|part| part.is_empty() || !part.bytes().all(|digit| digit.is_ascii_digit()))
        || !source.dynamic_blocks(resource.body, "settings").is_empty()
    {
        return None;
    }
    let value = DatabaseFlags::read(source, settings)?.value("local_infile")??;
    if source.string(value.value).as_deref() != Some("on") {
        return None;
    }
    Some(resource_finding(
        &GCP_CLOUD_SQL_MYSQL_LOCAL_INFILE_ENABLED,
        path,
        resource,
        value.site,
        "local_infile = on",
        "Turn off local_infile unless the application requires loading files from clients.",
    ))
}

pub(super) struct DatabaseFlags<'tree>(BTreeMap<String, Option<Field<'tree>>>);

impl<'tree> DatabaseFlags<'tree> {
    pub(super) fn read(source: &Source<'_>, settings: Node<'tree>) -> Option<Self> {
        let mut flags = BTreeMap::new();
        for block in source.complete_blocks(settings, "database_flags")? {
            let name = source.string(source.field(block, "name")?.value)?;
            flags
                .entry(name)
                .and_modify(|value| *value = None)
                .or_insert_with(|| source.field(block, "value"));
        }
        Some(Self(flags))
    }

    pub(super) fn value(&self, name: &str) -> Option<Option<Field<'tree>>> {
        // A missing flag can be distinguished from a competing or incomplete declaration.
        match self.0.get(name) {
            Some(value) => value.map(Some),
            None => Some(None),
        }
    }
}

fn unrestricted<'tree>(source: &Source<'_>, body: Node<'tree>) -> Option<Field<'tree>> {
    source.field(body, "value").filter(|field| {
        source.string(field.value).is_some_and(|cidr| {
            cidr.split_once('/')
                .is_some_and(|(ip, prefix)| ip.parse::<Ipv4Addr>().is_ok() && prefix == "0")
        })
    })
}

fn sql_finding(
    path: &str,
    resource: &Resource<'_>,
    value: Field<'_>,
    ipv4: Option<Field<'_>>,
    iteration: Option<Field<'_>>,
) -> AgentFinding {
    let mut finding = resource_finding(
        &GCP_CLOUD_SQL_UNRESTRICTED_IPV4, path, resource, value.site, "authorized_networks.value permits all IPv4 addresses",
        "The public Cloud SQL endpoint admits any IPv4 source in its authorized networks. Use private connectivity or restrict the network to approved client CIDRs.",
    );
    let related = finding.related_locations.get_or_insert_default();
    related.extend(ipv4.map(|field| location(path, field.site, "ipv4_enabled")));
    related.extend(iteration.map(|field| location(path, field.site, "for_each")));
    finding
}

fn unresolved(path: &str, site: Node<'_>, detail: &str) -> AnalysisCoverageIssue {
    AnalysisCoverageIssue {
        analyzer: TOOL.into(),
        reason: "unresolved_configuration".into(),
        scope: "file".into(),
        path: Some(path.into()),
        line: Some(site.start_position().row as u32 + 1),
        rule: Some(GCP_CLOUD_SQL_UNRESTRICTED_IPV4.id.into()),
        detail: format!("{detail} Check {path}."),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzers::terraform::{run, GCP_STORAGE_PUBLIC_IAM};

    fn review(path: &str, source: &str) -> Review {
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(directory.path().join(path), source).unwrap();
        run(directory.path(), &[path.into()], |_| true).unwrap()
    }

    #[test]
    fn recognizes_both_public_principals_in_both_iam_resource_forms() {
        let result = review(
            "iam.tf",
            r#"resource "google_storage_bucket_iam_member" "anonymous" {
  bucket = google_storage_bucket.main.name
  role = "roles/storage.objectViewer"
  member = "allUsers"
}
resource "google_storage_bucket_iam_member" "authenticated" {
  bucket = var.bucket
  role = var.role
  member = ("allAuthenticatedUsers")
}
resource "google_storage_bucket_iam_binding" "mixed" {
  bucket = var.bucket
  role = "roles/storage.objectViewer"
  members = [var.scoped_member, "allUsers", "allAuthenticatedUsers"]
}
resource "google_storage_bucket_iam_binding" "scoped" {
  bucket = var.bucket
  role = "roles/storage.objectViewer"
  members = ["user:owner@example.invalid", "domain:example.invalid", var.external]
}
resource "google_project_iam_member" "separate_kind" {
  project = var.project
  role = "roles/storage.objectViewer"
  member = "allUsers"
}
"#,
        );
        assert!(result.coverage.is_empty(), "{:?}", result.coverage);
        assert_eq!(result.findings.len(), 3);
        assert!(result.findings.iter().all(|finding| {
            finding.source.rule_id.as_deref() == Some(GCP_STORAGE_PUBLIC_IAM.id)
        }));
        assert_eq!(result.findings[2].location.range.start_line, 14);
        assert!(result.findings[2]
            .related_locations
            .as_ref()
            .unwrap()
            .iter()
            .any(|item| item.snippet == "allAuthenticatedUsers"));
    }

    #[test]
    fn checks_static_cidrs_and_resolves_literal_dynamic_expansions() {
        let result = review(
            "sql.tf",
            r#"resource "google_sql_database_instance" "literal" {
  settings {
    ip_configuration {
      authorized_networks { value = "0.0.0.0/0" }
    }
  }
}
resource "google_sql_database_instance" "literal_dynamic" {
  settings {
    ip_configuration {
      dynamic "authorized_networks" {
        for_each = toset(["one"])
        content { value = "0.0.0.0/0" }
      }
    }
  }
}
resource "google_sql_database_instance" "empty_dynamic" {
  settings {
    ip_configuration {
      dynamic "authorized_networks" {
        for_each = {}
        content { value = "0.0.0.0/0" }
      }
      dynamic "authorized_networks" {
        for_each = toset([])
        content { value = "0.0.0.0/0" }
      }
      authorized_networks { value = "192.0.2.0/24" }
    }
  }
}
resource "google_sql_database_instance" "private" {
  settings {
    ip_configuration {
      ipv4_enabled = false
      authorized_networks { value = "0.0.0.0/0" }
    }
  }
}
"#,
        );
        assert!(result.coverage.is_empty(), "{:?}", result.coverage);
        assert_eq!(
            result
                .findings
                .iter()
                .map(|f| f.location.range.start_line)
                .collect::<Vec<_>>(),
            [4, 13]
        );
        assert!(result.findings[1]
            .related_locations
            .as_ref()
            .unwrap()
            .iter()
            .any(|item| item.range.start_line == 12 && item.snippet == "for_each"));
    }

    #[test]
    fn unresolved_ipv4_and_unsafe_dynamic_branches_are_incomplete() {
        let result = review(
            "sql.tf.json",
            r#"{"resource": {
    "google_sql_database_instance": {
        "unknown_ipv4": {"settings": {"ip_configuration": {
            "ipv4_enabled": "${var.public}",
            "authorized_networks": [{"value":"0.0.0.0/0"}]
        }}},
        "unknown_count": {"settings": {"ip_configuration": {
            "dynamic": {"authorized_networks": {"for_each":"${var.networks}", "content": {"value":"0.0.0.0/0"}}}
        }}},
        "known_count": {"settings": {"ip_configuration": {
            "dynamic": {"authorized_networks": {"for_each":{"a":"b"}, "content": {"value":"0.0.0.0/0"}}}
        }}},
        "no_signal": {"settings": {"ip_configuration": {
            "dynamic": {"authorized_networks": {"for_each":"${var.networks}", "content": {"value":"192.0.2.0/24"}}}
        }}}
    },
    "google_storage_bucket_iam_binding": {
        "public": {"bucket":"example", "role":"roles/storage.objectViewer", "members":["allUsers"]}
    }
}}"#,
        );
        assert_eq!(
            result
                .findings
                .iter()
                .map(|f| f.location.range.start_line)
                .collect::<Vec<_>>(),
            [11, 18]
        );
        assert_eq!(result.coverage.len(), 2);
        assert!(result.coverage.iter().all(|issue| {
            issue.reason == "unresolved_configuration"
                && issue.rule.as_deref() == Some(GCP_CLOUD_SQL_UNRESTRICTED_IPV4.id)
        }));
    }
}
