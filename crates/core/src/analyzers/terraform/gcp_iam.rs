use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::syntax::{Resource, Source};
use super::{location, resource_finding, Rule, TOOL};

pub(in crate::analyzers) const GCP_STORAGE_PUBLIC_IAM: Rule = Rule {
    id: "terraform-gcp-storage-bucket-public-iam",
    category: "security",
    subcategory: "access-control.authorization",
    tool: TOOL,
    title: "Cloud Storage bucket IAM grants a public principal",
    reference: "https://docs.cloud.google.com/storage/docs/public-access-prevention",
    enabled_by: "Terraform Google Cloud Storage bucket IAM member and binding resources",
};

pub(in crate::analyzers) const GCP_RESOURCE_PUBLIC_IAM: Rule = Rule {
    id: "terraform-gcp-resource-public-iam",
    title: "Google Cloud resource IAM grants a public principal",
    reference: "https://docs.cloud.google.com/iam/docs/principal-identifiers",
    enabled_by: "Terraform Artifact Registry, BigQuery, Dataproc, and Pub/Sub IAM grants",
    ..GCP_STORAGE_PUBLIC_IAM
};

pub(in crate::analyzers) const GCP_PARENT_BASIC_ROLE: Rule = Rule {
    id: "terraform-gcp-iam-broad-parent-basic-role",
    title: "Google Cloud folder or organization IAM grants a broad basic role",
    reference: "https://docs.cloud.google.com/iam/docs/roles-overview",
    enabled_by: "Terraform Google Cloud folder and organization IAM member and binding resources",
    ..GCP_STORAGE_PUBLIC_IAM
};

pub(in crate::analyzers) const GCP_PROJECT_SERVICE_ACCOUNT_ROLE: Rule = Rule {
    id: "terraform-gcp-iam-project-wide-service-account-role",
    title: "Google Cloud project IAM grants a service-account role",
    reference: "https://docs.cloud.google.com/iam/docs/service-account-permissions",
    enabled_by: "Terraform Google Cloud project IAM member and binding resources",
    ..GCP_STORAGE_PUBLIC_IAM
};

pub(super) fn inspect(
    path: &str,
    source: &Source<'_>,
    kind: &str,
    resource: &Resource<'_>,
) -> Option<AgentFinding> {
    let (scope, variant) = kind.rsplit_once("_iam_")?;
    let (rule, scope_fields): (&Rule, &[&str]) = match scope {
        "google_storage_bucket" => (&GCP_STORAGE_PUBLIC_IAM, &["bucket"]),
        "google_artifact_registry_repository" => (&GCP_RESOURCE_PUBLIC_IAM, &["repository"]),
        "google_bigquery_table" => (&GCP_RESOURCE_PUBLIC_IAM, &["dataset_id", "table_id"]),
        "google_dataproc_cluster" => (&GCP_RESOURCE_PUBLIC_IAM, &["cluster"]),
        "google_pubsub_topic" => (&GCP_RESOURCE_PUBLIC_IAM, &["topic"]),
        "google_folder" => (&GCP_PARENT_BASIC_ROLE, &["folder"]),
        "google_organization" => (&GCP_PARENT_BASIC_ROLE, &["org_id"]),
        "google_project" => (&GCP_PROJECT_SERVICE_ACCOUNT_ROLE, &["project"]),
        _ => return None,
    };
    let role = source
        .field(resource.body, "role")
        .filter(|field| !source.is_null(field.value))?;
    let mut targets = Vec::new();
    for key in scope_fields {
        let field = source
            .field(resource.body, key)
            .filter(|field| !source.is_null(field.value))?;
        targets.push(location(path, field.site, key));
    }
    let member_key = match variant {
        "member" => "member",
        "binding" => "members",
        _ => return None,
    };
    let member = source
        .field(resource.body, member_key)
        .filter(|field| !source.is_null(field.value))?;
    let public = rule.id == GCP_STORAGE_PUBLIC_IAM.id || rule.id == GCP_RESOURCE_PUBLIC_IAM.id;
    let mut finding = if public {
        let members = match variant {
            "member" => vec![member.value],
            _ => source.literal_sequence(member.value)?,
        };
        public_grant(path, source, resource, rule, members)?
    } else {
        let role_name = source.string(role.value)?;
        let message = match (scope, role_name.as_str()) {
            ("google_organization" | "google_folder", "roles/editor" | "roles/owner") =>
                "This basic role grants broad permissions over resources inherited from the folder or organization. Grant the predefined or custom roles needed at the narrowest applicable scope.",
            ("google_project", "roles/iam.serviceAccountTokenCreator") =>
                "This project-level role lets the principal create short-lived credentials for service accounts in the project subject to IAM conditions. Grant Token Creator on the particular service accounts it needs.",
            ("google_project", "roles/iam.serviceAccountUser") =>
                "This project-level role lets the principal act as service accounts when attaching them to resources, subject to IAM conditions. Grant Service Account User on only the service accounts it needs.",
            _ => return None,
        };
        if variant == "binding"
            && source
                .literal_sequence(member.value)
                .is_some_and(|members| members.is_empty())
        {
            return None;
        }
        let mut finding = resource_finding(rule, path, resource, role.site, &role_name, message);
        finding
            .related_locations
            .get_or_insert_default()
            .push(location(path, member.site, member_key));
        finding
    };
    let evidence = finding.related_locations.get_or_insert_default();
    if public {
        evidence.push(location(path, role.site, "role"));
    }
    evidence.extend(targets);
    if let Some(condition) = source.block(resource.body, "condition") {
        evidence.push(location(path, condition, "IAM condition"));
    }
    Some(finding)
}

fn public_grant(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
    rule: &Rule,
    members: Vec<Node<'_>>,
) -> Option<AgentFinding> {
    let mut principals = members.into_iter().filter_map(|node| {
        let principal = source.string(node)?;
        matches!(principal.as_str(), "allUsers" | "allAuthenticatedUsers")
            .then_some((node, principal))
    });
    let (first, principal) = principals.next()?;
    let message = if rule.id == GCP_STORAGE_PUBLIC_IAM.id {
        "This IAM resource declares a grant to a public principal. Replace it with the intended identities unless the bucket is meant to be public. Public access prevention can override the grant."
    } else {
        "This IAM resource declares a role grant to a public principal. Grant the role to specific identities unless the resource intentionally needs public access. IAM conditions and organization policies can constrain the grant."
    };
    let mut finding = resource_finding(rule, path, resource, first, &principal, message);
    finding
        .related_locations
        .get_or_insert_default()
        .extend(principals.map(|(node, principal)| location(path, node, &principal)));
    Some(finding)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzers::terraform::run;

    #[test]
    fn matches_public_members_only_when_the_grant_names_a_supported_resource() {
        let dir = tempfile::tempdir().unwrap();
        let config = r#"resource "google_bigquery_table_iam_binding" "mixed" {
  dataset_id = "dataset"
  table_id = "table"
  role = "roles/bigquery.dataViewer"
  members = toset(["group:data@example.com", "allUsers", "allAuthenticatedUsers"])
}
resource "google_pubsub_topic_iam_member" "malformed" {
  cluster = "wrong-target"
  role = "roles/pubsub.publisher"
  member = "allUsers"
}
resource "google_pubsub_topic_iam_member" "restricted" {
  topic = google_pubsub_topic.jobs.name
  role = "roles/pubsub.publisher"
  member = "group:users@example.com"
}
resource "google_cloud_run_service_iam_member" "public_web" {
  service = "website"
  role = "roles/run.invoker"
  member = "allUsers"
}
"#;
        std::fs::write(dir.path().join("iam.tf"), config).unwrap();
        let report = run(dir.path(), &["iam.tf".into()], |_| true).unwrap();
        assert!(report.coverage.is_empty());
        let [finding] = report.findings.as_slice() else {
            panic!("expected exactly one grant: {:?}", report.findings);
        };
        assert_eq!(
            finding.source.rule_id.as_deref(),
            Some(GCP_RESOURCE_PUBLIC_IAM.id)
        );
        assert_eq!(finding.location.range.start_line, 5);
        let evidence = finding.related_locations.as_ref().unwrap();
        for name in ["role", "dataset_id", "table_id", "allAuthenticatedUsers"] {
            assert!(evidence.iter().any(|item| item.snippet == name), "{name}");
        }
    }

    #[test]
    fn distinguishes_parent_basic_roles_and_project_service_account_capabilities() {
        let dir = tempfile::tempdir().unwrap();
        let config = r#"{"resource": {
  "google_folder_iam_binding": {
    "broad": {"folder":"folders/1234567","role":"roles/editor","members":["group:developers@example.com"]},
    "empty": {"folder":"folders/1234567","role":"roles/editor","members":[]},
    "narrow": {"folder":"folders/1234567","role":"roles/viewer","members":["group:developers@example.com"]}
  },
  "google_organization_iam_member": {
    "owner": {"org_id":"1234567","role":"roles/owner","member":"user:admin@example.com"}
  },
  "google_project_iam_member": {
    "attach": {"project":"example","role":"roles/iam.serviceAccountUser","member":"group:developers@example.com"},
    "mint": {"project":"example","role":"roles/iam.serviceAccountTokenCreator","member":"group:developers@example.com",
      "condition":{"title":"bounded","expression":"request.time < timestamp('2027-01-01T00:00:00Z')"}}
  },
  "google_service_account_iam_member": {
    "narrow": {"service_account_id":"projects/example/serviceAccounts/deploy@example.iam.gserviceaccount.com",
      "role":"roles/iam.serviceAccountTokenCreator","member":"group:developers@example.com"}
  }
}}"#;
        std::fs::write(dir.path().join("iam.tf.json"), config).unwrap();
        let report = run(dir.path(), &["iam.tf.json".into()], |_| true).unwrap();
        assert!(report.coverage.is_empty());
        let ids: Vec<_> = report
            .findings
            .iter()
            .map(|item| item.source.rule_id.as_deref().unwrap())
            .collect();
        assert_eq!(
            ids,
            [
                GCP_PARENT_BASIC_ROLE.id,
                GCP_PARENT_BASIC_ROLE.id,
                GCP_PROJECT_SERVICE_ACCOUNT_ROLE.id,
                GCP_PROJECT_SERVICE_ACCOUNT_ROLE.id
            ]
        );
        assert!(report.findings[2].message.contains("attaching"));
        assert!(report.findings[3]
            .message
            .contains("short-lived credentials"));
        assert!(report.findings[3]
            .related_locations
            .as_ref()
            .unwrap()
            .iter()
            .any(|loc| { loc.snippet == "IAM condition" && loc.range.start_line == 13 }));
    }
}
