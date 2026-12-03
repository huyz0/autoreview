use autoreview_schema::{artifact_config::GcpIamCheck, AgentFinding};
use tree_sitter::Node;

use super::syntax::{Field, Resource, Source};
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

pub(in crate::analyzers) const GCP_IAM_POLICY: Rule = Rule {
    id: "terraform-gcp-iam-repository-policy",
    title: "Google Cloud IAM grant violates repository policy",
    enabled_by: "artifactChecks.terraformPolicies.gcpIam",
    ..GCP_STORAGE_PUBLIC_IAM
};

struct GrantFields<'tree> {
    role: Field<'tree>,
    member: Field<'tree>,
    member_key: &'static str,
    targets: Vec<(&'static str, Node<'tree>)>,
}

impl<'tree> GrantFields<'tree> {
    fn read(
        source: &Source<'_>,
        resource: &Resource<'tree>,
        variant: &str,
        scope_fields: &[&'static str],
    ) -> Option<Self> {
        let role = required_field(source, resource.body, "role")?;
        let targets = scope_fields
            .iter()
            .map(|&key| Some((key, required_field(source, resource.body, key)?.site)))
            .collect::<Option<_>>()?;
        let member_key = match variant {
            "member" => "member",
            "binding" => "members",
            _ => return None,
        };
        let member = required_field(source, resource.body, member_key)?;
        Some(Self {
            role,
            member,
            member_key,
            targets,
        })
    }

    fn members(&self, source: &Source<'_>) -> Option<Vec<Node<'tree>>> {
        if self.member_key == "member" {
            Some(vec![self.member.value])
        } else {
            source.literal_sequence(self.member.value)
        }
    }

    fn add_scope_evidence(
        &self,
        path: &str,
        source: &Source<'_>,
        resource: &Resource<'tree>,
        finding: &mut AgentFinding,
    ) {
        let evidence = finding.related_locations.get_or_insert_default();
        evidence.extend(
            self.targets
                .iter()
                .map(|(key, site)| location(path, *site, key)),
        );
        if let Some(condition) = source.block(resource.body, "condition") {
            evidence.push(location(path, condition, "IAM condition"));
        }
    }
}

fn required_field<'tree>(
    source: &Source<'_>,
    body: Node<'tree>,
    key: &str,
) -> Option<Field<'tree>> {
    source
        .field(body, key)
        .filter(|field| !source.is_null(field.value))
}

pub(super) fn supports_policy(kind: &str) -> bool {
    kind.rsplit_once("_iam_").is_some_and(|(scope, variant)| {
        matches!(variant, "member" | "binding")
            && matches!(
                scope,
                "google_folder"
                    | "google_organization"
                    | "google_project"
                    | "google_cloud_run_service"
                    | "google_cloud_run_v2_service"
            )
    })
}

pub(super) fn inspect_policy<'tree>(
    path: &str,
    source: &Source<'_>,
    kind: &str,
    resource: &Resource<'tree>,
    check: GcpIamCheck,
) -> Option<AgentFinding> {
    let (scope, variant) = kind.rsplit_once("_iam_")?;
    let key = match (check, scope) {
        (GcpIamCheck::DefaultServiceAccount, "google_folder") => "folder",
        (GcpIamCheck::DefaultServiceAccount, "google_organization") => "org_id",
        (GcpIamCheck::DefaultServiceAccount, "google_project") => "project",
        (GcpIamCheck::PublicCloudRunInvoker, "google_cloud_run_service") => "service",
        (GcpIamCheck::PublicCloudRunInvoker, "google_cloud_run_v2_service") => "name",
        _ => return None,
    };
    let grant = GrantFields::read(source, resource, variant, &[key])?;
    let role = source.string(grant.role.value)?;
    let (message, predicate): (&str, fn(&str) -> bool) = match check {
        GcpIamCheck::DefaultServiceAccount => (
            "Grant this role to an explicitly managed identity instead of the default service account.",
            is_default_service_account,
        ),
        GcpIamCheck::PublicCloudRunInvoker if role == "roles/run.invoker" => (
            "Restrict the declared Cloud Run invoker grant to intended identities. IAM conditions and organization policy can constrain effective access.",
            is_public,
        ),
        GcpIamCheck::PublicCloudRunInvoker => return None,
    };
    let mut finding = restricted_principal_finding(
        path,
        source,
        resource,
        &GCP_IAM_POLICY,
        grant.members(source)?,
        predicate,
        message,
    )?;
    finding
        .related_locations
        .get_or_insert_default()
        .push(location(path, grant.role.site, "role"));
    grant.add_scope_evidence(path, source, resource, &mut finding);
    Some(finding)
}

fn is_public(principal: &str) -> bool {
    matches!(principal, "allUsers" | "allAuthenticatedUsers")
}

fn is_default_service_account(principal: &str) -> bool {
    let Some(account) = principal.strip_prefix("serviceAccount:") else {
        return false;
    };
    if let Some(number) = account.strip_suffix("-compute@developer.gserviceaccount.com") {
        return !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit());
    }
    account
        .strip_suffix("@appspot.gserviceaccount.com")
        .is_some_and(|project| {
            (6..=30).contains(&project.len())
                && project.starts_with(|ch: char| ch.is_ascii_lowercase())
                && !project.ends_with('-')
                && project
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        })
}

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
    let grant = GrantFields::read(source, resource, variant, scope_fields)?;
    let public = rule.id == GCP_STORAGE_PUBLIC_IAM.id || rule.id == GCP_RESOURCE_PUBLIC_IAM.id;
    let mut finding = if public {
        public_grant(path, source, resource, rule, grant.members(source)?)?
    } else {
        let role_name = source.string(grant.role.value)?;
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
                .literal_sequence(grant.member.value)
                .is_some_and(|members| members.is_empty())
        {
            return None;
        }
        let mut finding =
            resource_finding(rule, path, resource, grant.role.site, &role_name, message);
        finding
            .related_locations
            .get_or_insert_default()
            .push(location(path, grant.member.site, grant.member_key));
        finding
    };
    if public {
        finding
            .related_locations
            .get_or_insert_default()
            .push(location(path, grant.role.site, "role"));
    }
    grant.add_scope_evidence(path, source, resource, &mut finding);
    Some(finding)
}

fn public_grant(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
    rule: &Rule,
    members: Vec<Node<'_>>,
) -> Option<AgentFinding> {
    let message = if rule.id == GCP_STORAGE_PUBLIC_IAM.id {
        "This IAM resource declares a grant to a public principal. Replace it with the intended identities unless the bucket is meant to be public. Public access prevention can override the grant."
    } else {
        "This IAM resource declares a role grant to a public principal. Grant the role to specific identities unless the resource intentionally needs public access. IAM conditions and organization policies can constrain the grant."
    };
    restricted_principal_finding(path, source, resource, rule, members, is_public, message)
}

fn restricted_principal_finding(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
    rule: &Rule,
    members: Vec<Node<'_>>,
    predicate: fn(&str) -> bool,
    message: &str,
) -> Option<AgentFinding> {
    let mut principals = members.into_iter().filter_map(|node| {
        let principal = source.string(node)?;
        predicate(&principal).then_some((node, principal))
    });
    let (first, principal) = principals.next()?;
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
