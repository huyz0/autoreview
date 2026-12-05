use std::{
    io::Read,
    ops::Range,
    path::{Component, Path},
};

use autoreview_schema::{
    AgentFinding, AnalysisCoverageIssue, FindingSource, FindingSourceKind, Location, LocationRange,
    Severity, Side,
};

use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use serde::Deserialize;

use super::ast_grep::{RuleCatalogEntry, RuleDefinition};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct EvidenceSpan {
    pub path: String,
    pub line: u32,
}

impl EvidenceSpan {
    pub fn valid(&self) -> bool {
        self.line > 0 && relative_artifact_path(&self.path)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct EvidenceSite {
    pub id: String,
    pub at: EvidenceSpan,
    #[serde(default)]
    pub related: Vec<EvidenceSpan>,
}

pub(super) fn relative_artifact_path(path: &str) -> bool {
    !path.is_empty()
        && !path.contains(['\\', ':', '\0', '\n', '\r'])
        && path.split('/').all(|part| !matches!(part, "" | "." | ".."))
        && Path::new(path)
            .components()
            .all(|part| matches!(part, Component::Normal(_)))
}

pub(super) fn read_revision_artifact(
    repo: &Path,
    path: &str,
    label: &str,
) -> anyhow::Result<Vec<u8>> {
    use anyhow::Context;

    const MAX_BYTES: u64 = 8 * 1024 * 1024;
    anyhow::ensure!(
        relative_artifact_path(path),
        "{label} must be a repository-relative path"
    );
    let full = repo
        .join(path)
        .canonicalize()
        .with_context(|| format!("{label} is unavailable"))?;
    anyhow::ensure!(
        full.starts_with(repo.canonicalize()?),
        "{label} resolves outside the repository"
    );
    anyhow::ensure!(full.is_file(), "{label} must be a regular file");
    let mut contents = Vec::new();
    std::fs::File::open(full)?
        .take(MAX_BYTES + 1)
        .read_to_end(&mut contents)?;
    anyhow::ensure!(
        contents.len() as u64 <= MAX_BYTES,
        "{label} exceeds the byte budget"
    );
    Ok(contents)
}

pub(super) struct Rule {
    pub id: &'static str,
    pub category: &'static str,
    pub subcategory: &'static str,
    pub tool: &'static str,
    pub title: &'static str,
    pub reference: &'static str,
    pub enabled_by: &'static str,
}

impl Rule {
    pub fn entry(&self) -> RuleCatalogEntry {
        RuleCatalogEntry {
            id: self.id.into(),
            kind: "artifact".into(),
            category: self.category.into(),
            subcategories: vec![self.subcategory.into()],
        }
    }

    pub fn definition(&self) -> Option<RuleDefinition> {
        let entry = self.entry();
        let details = serde_json::json!({
            "id": self.id, "kind": entry.kind, "category": entry.category,
            "enabledBy": self.enabled_by, "title": self.title,
            "metadata": self.metadata(),
        });
        Some(RuleDefinition {
            id: entry.id,
            source_label: "builtin".into(),
            kind: entry.kind,
            category: entry.category,
            semantic: false,
            yaml: serde_yaml::to_string(&details).ok()?,
        })
    }

    fn metadata(&self) -> std::collections::HashMap<String, serde_json::Value> {
        rule_metadata(self.reference, &[self.subcategory])
    }

    pub fn finding(
        &self,
        path: &str,
        range: LocationRange,
        snippet: &str,
        message: String,
    ) -> AgentFinding {
        AgentFinding {
            source: FindingSource {
                kind: FindingSourceKind::Analyzer,
                tool: self.tool.into(),
                rule_id: Some(self.id.into()),
                aspect: None,
                backend: None,
            },
            category: self.category.into(),
            severity: Severity::Medium,
            confidence: 1.0,
            title: self.title.into(),
            message,
            location: Location {
                path: path.into(),
                range,
                snippet: snippet.trim().into(),
                side: Side::New,
            },
            related_locations: None,
            suggestion: None,
            tags: None,
            meta: Some(self.metadata()),
            suggested_patch: None,
        }
    }
}

pub(super) fn match_policy_paths(
    patterns: &[String],
    rule: &Rule,
    coverage: &mut Vec<AnalysisCoverageIssue>,
) -> GlobSet {
    match compile_policy_paths(patterns) {
        Ok(globs) => globs,
        Err(error) => {
            coverage.push(AnalysisCoverageIssue {
                analyzer: rule.tool.into(),
                reason: "invalid_policy_glob".into(),
                scope: "rule".into(),
                path: Some(".autoreview/config.yaml".into()),
                line: None,
                rule: Some(rule.id.into()),
                detail: format!("Could not apply {}: {error}", rule.enabled_by),
            });
            GlobSet::empty()
        }
    }
}

pub(super) fn compile_policy_paths(patterns: &[String]) -> Result<GlobSet, globset::Error> {
    let mut globs = GlobSetBuilder::new();
    for pattern in patterns {
        globs.add(GlobBuilder::new(pattern).literal_separator(true).build()?);
    }
    globs.build()
}

pub(super) fn rule_metadata(
    reference: &str,
    subcategories: &[&str],
) -> std::collections::HashMap<String, serde_json::Value> {
    std::collections::HashMap::from([
        ("references".into(), serde_json::json!([reference])),
        ("subcategory".into(), serde_json::json!(subcategories)),
    ])
}

pub(super) fn rules() -> impl Iterator<Item = &'static Rule> {
    [
        &super::agent_instruction_unicode::RULE,
        &super::bicep::SECURE_PARAMETER,
        &super::semgrep_ignore::RULE,
        &super::workflow_policy::RULE,
        &super::workflow_policy::DOCKER_IMAGE,
        &super::workflow_contracts::RULE,
        &super::gitlab_ci::RULE,
        &super::workflow_security::SCRIPT_INPUT,
        &super::workflow_security::WRITE_ALL,
        &super::workflow_security::INSECURE_COMMANDS,
        &super::workflow_security::DOWNLOAD_EXECUTION,
        &super::workflow_security::PR_TARGET,
        &super::workflow_security::WORKFLOW_RUN,
        &super::workflow_security::ROOT_SECRET_ENV,
        &super::workflow_security::INHERITED_SECRETS,
        &super::workflow_security::PUSH_BRANCHES,
        &super::workflow_security::DEPENDABOT_COOLDOWN,
        &super::openapi_security::QUERY_API_KEY,
        &super::openapi_security::BASIC_AUTH_IN_USE,
        &super::openapi_security::ACTIONS_CONFIRMATION,
        &super::spring_session_policy::SECURE,
        &super::spring_session_policy::HTTP_ONLY,
        &super::spring_actuator::RULE,
        &super::spring::REACTOR_REPLAY,
        &super::spring::GRADLE_ORIGIN,
        &super::spring::ARCHIVE_BUDGET,
        &super::spring::JDBC_BATCH_SENTINEL,
        &super::rust_performance_evidence::RETAINED_BYTES,
        &super::rust_performance_evidence::SEQUENTIAL_REQUESTS,
        &super::postgres_migrations::RULE,
        &super::postgres_migrations::REQUIRED_COLUMN,
        &super::locale_catalogs::MISSING_PLACEHOLDER,
        &super::locale_catalogs::MISSING_OTHER,
        &super::mybatis_mapper::RULE,
        &super::npm_package::RULE,
        &super::openapi_contract::RULE,
        &super::protobuf_schema::REUSED_TAG,
        &super::protobuf_schema::UNRESERVED_TAG,
        &super::protobuf_schema::INCOMPATIBLE_FIELD,
        &super::framework_checks::outbox::RULE,
        &super::framework_checks::COOKIE_POLICY,
        &super::framework_checks::CSRF_POLICY,
        &super::framework_checks::react_localization::KEY,
        &super::framework_checks::react_localization::TEXT,
        &super::archgraph_check::react_projects::RULE,
        &super::framework_checks::route_policy::AUTHORIZATION,
        &super::framework_checks::route_policy::LIMIT,
        &super::framework_checks::route_policy::RACE,
        &super::framework_checks::GO_TLS_MINIMUM_POLICY,
        &super::dockerfile::IMPLICIT_LATEST,
        &super::dockerfile::EXPLICIT_LATEST,
        &super::dockerfile::DIGEST,
        &super::dockerfile::RUNTIME_ROOT,
        &super::dockerfile::DUPLICATE_STAGE_INSTRUCTION,
        &super::dockerfile::DUPLICATE_STAGE_NAME,
        &super::dockerfile::COPY_FROM_SELF,
        &super::dockerfile::RELATIVE_WORKDIR,
        &super::dockerfile::INVALID_EXPOSE_PORT,
        &super::dockerfile::DUPLICATE_EXPOSE_PORT,
        &super::dockerfile::MAINTAINER_DEPRECATED,
        &super::dockerfile::JSON_ARGS_RECOMMENDED,
        &super::dockerfile::CONSTANT_FROM_PLATFORM,
        &super::dockerfile::run_commands::APT_CONFIRMATION,
        &super::dockerfile::run_commands::DNF_CONFIRMATION,
        &super::dockerfile::run_commands::YUM_CONFIRMATION,
        &super::dockerfile::run_commands::ZYPPER_CONFIRMATION,
        &super::dockerfile::run_commands::PACKAGE_UPGRADE,
        &super::dockerfile::run_commands::APT_SCRIPT_CLI,
        &super::dockerfile::run_commands::APT_RECOMMENDATIONS,
        &super::dockerfile::run_commands::APT_LISTS_RETAINED,
        &super::dockerfile::run_commands::APT_ARCHIVES_RETAINED,
        &super::dockerfile::run_commands::DNF_CACHE_RETAINED,
        &super::dockerfile::run_commands::YUM_CACHE_RETAINED,
        &super::dockerfile::run_commands::APK_CACHE_RETAINED,
        &super::dockerfile::run_commands::ZYPPER_CACHE_RETAINED,
        &super::dockerfile::run_commands::ZYPPER_ARCHIVES_RETAINED,
        &super::dockerfile::run_commands::RUN_CD_USE_WORKDIR,
        &super::dockerfile::run_commands::RUN_PIPELINE_WITHOUT_PIPEFAIL,
        &super::dockerfile::run_commands::RUN_RELINKS_DEFAULT_SHELL,
        &super::dockerfile::run_commands::RUN_SUDO,
        &super::dockerfile::run_commands::PIP_CACHE_RETAINED,
        &super::dockerfile::run_commands::PIP_EXTRA_INDEX,
        &super::dockerfile::add::REMOTE_ADD_WITHOUT_CHECKSUM,
        &super::dockerfile::local_archives::RULE,
        &super::dockerfile::BUILD_SECRET,
        &super::gitleaks::RULE,
        &super::aspnet_web_config::DEBUG,
        &super::aspnet_web_config::TRACE,
        &super::aspnet_web_config::COOKIE_SSL,
        &super::android_xml::MANIFEST_CLEARTEXT,
        &super::android_xml::MANIFEST_CLEARTEXT_IGNORED,
        &super::android_xml::NSC_CLEARTEXT,
        &super::android_xml::NSC_BASE_USER_CA,
        &super::android_xml::NSC_DOMAIN_USER_CA,
        &super::android_xml::NSC_SINGLE_PIN,
        &super::android_xml::NSC_PIN_EXPIRATION,
        &super::docker_compose::OBSOLETE_VERSION,
        &super::docker_compose::DUPLICATE_ENVIRONMENT,
        &super::docker_compose::HOST_DOCKER_SOCKET,
        &super::docker_compose::PRIVILEGED_SERVICE,
        &super::docker_compose::SECCOMP_UNCONFINED,
        &super::docker_compose::SELINUX_DISABLED,
        &super::docker_compose::NO_NEW_PRIVILEGES,
        &super::docker_compose::READ_ONLY_ROOT,
        &super::terraform::LAMBDA_IMAGE_FIELDS,
        &super::terraform::LAMBDA_RESERVED_ENV,
        &super::terraform::LAMBDA_LOGS_SOURCE_MISSING_STREAM_WILDCARD,
        &super::terraform::LOG_SUBSCRIPTION_PERMISSION_ORDER,
        &super::terraform::LAMBDA_SERVICE_INVOKE_SOURCE_UNRESTRICTED,
        &super::terraform::EC2_OPTIONAL_IMDS_TOKEN,
        &super::terraform::EKS_UNRESTRICTED_PUBLIC_ENDPOINT,
        &super::terraform::SEARCH_ENCRYPTION_DISABLED,
        &super::terraform::RDS_PUBLIC_ACCESS,
        &super::terraform::RDS_LITERAL_PASSWORD,
        &super::terraform::AWS_IAM_UNRESTRICTED_ALLOW,
        &super::terraform::AWS_IAM_WILDCARD_ACTION,
        &super::terraform::AWS_IAM_PASSROLE_WILDCARD_RESOURCE,
        &super::terraform::AWS_SQS_WILDCARD_ACTION,
        &super::terraform::AWS_SECURITY_GROUP_WORLD_INGRESS,
        &super::terraform::AWS_ACL_ALL_PROTOCOLS,
        &super::terraform::AWS_ACL_WORLD_INGRESS,
        &super::terraform::AZURE_FLEXIBLE_DATABASE_SETTINGS,
        &super::terraform::AWS_LAMBDA_LITERAL_SECRET,
        &super::terraform::AWS_PROVIDER_LITERAL_SECRET,
        &super::terraform::AWS_SQS_WILDCARD_PRINCIPAL,
        &super::terraform::AWS_ECR_WILDCARD_PRINCIPAL,
        &super::terraform::AWS_GLACIER_WILDCARD_PRINCIPAL,
        &super::terraform::AWS_KMS_WILDCARD_PRINCIPAL,
        &super::terraform::AWS_TRUST_WILDCARD_PRINCIPAL,
        &super::terraform::AWS_GITHUB_OIDC_UNRESTRICTED_SUBJECT,
        &super::terraform::AWS_AUTO_SCALING_REQUIRED_TAGS,
        &super::terraform::EXEC_PROVISIONER_DISALLOWED,
        &super::terraform::API_GATEWAY_LEGACY_TLS,
        &super::terraform::CLOUDFRONT_LEGACY_TLS,
        &super::terraform::S3_BUCKET_PUBLIC_ACL,
        &super::terraform::CODEBUILD_S3_ENCRYPTION_DISABLED,
        &super::terraform::ATHENA_RESULT_ENCRYPTION_OVERRIDE,
        &super::terraform::EBS_DEFAULT_ENCRYPTION_DISABLED,
        &super::terraform::EBS_EXPLICIT_FALSE,
        &super::terraform::KINESIS_UNENCRYPTED_STREAM,
        &super::terraform::SQS_QUEUE_ENCRYPTION_DISABLED,
        &super::terraform::SNS_TOPIC_ENCRYPTION_OMITTED,
        &super::terraform::AWS_OPENSEARCH_LEGACY_TLS,
        &super::terraform::AWS_OPENSEARCH_NODE_TRANSPORT_UNENCRYPTED,
        &super::terraform::WORKSPACES_UNENCRYPTED_ROOT_VOLUME,
        &super::terraform::WORKSPACES_UNENCRYPTED_USER_VOLUME,
        &super::terraform::AZURE_STORAGE_HTTP,
        &super::terraform::AZURE_APP_SERVICE_HTTP,
        &super::terraform::AZURE_APP_SERVICE_LEGACY_TLS,
        &super::terraform::AZURE_APP_SERVICE_PLAINTEXT_FTP,
        &super::terraform::AZURE_APP_SERVICE_REMOTE_DEBUGGING,
        &super::terraform::AZURE_STORAGE_ACCOUNT_ANONYMOUS_ACCESS,
        &super::terraform::AZURE_STORAGE_CONTAINER_ANONYMOUS_ACCESS,
        &super::terraform::AZURE_STORAGE_FIREWALL_DEFAULT_ALLOW,
        &super::terraform::AZURE_FILE_SYNC_PUBLIC_INGRESS,
        &super::terraform::AZURE_KEY_VAULT_OPEN_FIREWALL,
        &super::terraform::AZURE_KEY_VAULT_PURGE_UNPROTECTED,
        &super::terraform::AZURE_WAF_POLICY_DISABLED,
        &super::terraform::AZURE_SERVICE_FABRIC_TRANSPORT,
        &super::terraform::AZURE_STORAGE_TRUSTED_SERVICE_BYPASS,
        &super::terraform::AZURE_STORAGE_QUEUE_LOGGING,
        &super::terraform::AZURE_COSMOSDB_UNRESTRICTED_PUBLIC_ACCESS,
        &super::terraform::AZURE_COSMOSDB_KEY_METADATA_WRITES,
        &super::terraform::AZURE_REDIS_CLEARTEXT,
        &super::terraform::AZURE_AKS_UNRESTRICTED_API,
        &super::terraform::AZURE_ROLE_ALL_MANAGEMENT_ACTIONS,
        &super::terraform::AZURE_VMSS_PASSWORD_AUTH,
        &super::terraform::AZURE_IOT_HUB_OPEN_FIREWALL,
        &super::terraform::GCP_CLOUD_SQL_CLEARTEXT,
        &super::terraform::GCP_COMPUTE_SSL_LEGACY_TLS,
        &super::terraform::GCP_COMPUTE_SSL_STATIC_RSA,
        &super::terraform::GCP_CLOUD_SQL_UNRESTRICTED_IPV4,
        &super::terraform::GCP_CLOUD_SQL_MYSQL_LOCAL_INFILE_ENABLED,
        &super::terraform::GCP_POSTGRES_LOG_LEVEL_INVALID,
        &super::terraform::GCP_POSTGRES_FLAG_POLICY,
        &super::terraform::RDS_INSTANCE_AUTOMATED_BACKUPS_DISABLED,
        &super::terraform::CLOUDWATCH_RETENTION_UNBOUNDED,
        &super::terraform::DYNAMODB_PITR_DISABLED,
        &super::terraform::DOCDB_AUDIT_LOGS_NOT_EXPORTED,
        &super::terraform::DOCDB_STORAGE_ENCRYPTION_DISABLED,
        &super::terraform::S3_VERSIONING_NOT_ENABLED,
        &super::terraform::AWS_S3_OBJECT_LOCK_REQUIRED,
        &super::terraform::AWS_RDS_MULTI_AZ,
        &super::terraform::AWS_LOAD_BALANCER_DELETION_PROTECTION,
        &super::terraform::GCP_BUCKET_VERSIONING,
        &super::terraform::AZURE_DEFENDER_STANDARD_PRICING,
        &super::terraform::EXPLICIT_ENCRYPTION_KEY,
        &super::terraform::DATABASE_BACKUPS,
        &super::terraform::GCP_LOGGING,
        &super::terraform::AZURE_OBSOLETE_TLS_MINIMUM,
        &super::terraform::AZURE_EXPLICIT_TLS_MINIMUM,
        &super::terraform::AZURE_PRIVATE_ENDPOINTS,
        &super::terraform::AZURE_APP_SERVICE_LOGGING,
        &super::terraform::AZURE_APP_SERVICE_REQUIREMENTS,
        &super::terraform::GCP_GKE_OPERATIONS,
        &super::terraform::GCP_IAM_POLICY,
        &super::terraform::AWS_SERVICE_REQUIREMENTS,
        &super::terraform::ATHENA_RESULT_REQUIREMENTS,
        &super::terraform::AWS_NETWORK_REQUIREMENTS,
        &super::terraform::GCP_COMPUTE_REQUIREMENTS,
        &super::terraform::GCP_SERVICE_CONFIGURATION,
        &super::terraform::GCP_STORAGE_PROTECTION,
        &super::terraform::AZURE_DEPLOYMENT_REQUIREMENTS,
        &super::terraform::AZURE_PERIMETER_REQUIREMENTS,
        &super::terraform::AZURE_FRONT_DOOR_WAF_ASSOCIATION,
        &super::terraform::AZURE_SECURITY_NOTIFICATIONS,
        &super::terraform::AZURE_KEY_VAULT_REQUIREMENTS,
        &super::terraform::ALB_INVALID_HEADER_FILTER_DISABLED,
        &super::terraform::LB_LISTENER_LEGACY_TLS,
        &super::terraform::LB_LISTENER_HTTP_FORWARD,
        &super::terraform::REDSHIFT_REQUIRES_TLS_DISABLED,
        &super::terraform::GCP_STORAGE_PUBLIC_IAM,
        &super::terraform::GCP_RESOURCE_PUBLIC_IAM,
        &super::terraform::GCP_PARENT_BASIC_ROLE,
        &super::terraform::GCP_PROJECT_SERVICE_ACCOUNT_ROLE,
        &super::terraform::GCP_FIREWALL_WORLD_SENSITIVE_PORTS,
        &super::terraform::GCP_GKE_UNRESTRICTED_IP_CONTROL_PLANE,
        &super::terraform::GCP_PROJECT_DEFAULT_NETWORK,
        &super::terraform::GCP_GKE_LEGACY_ABAC,
        &super::terraform::GCP_GKE_LEGACY_CLIENT_CERTIFICATES,
        &super::terraform::GCP_GKE_NETWORK_POLICY_DISABLED,
        &super::terraform::GCP_GKE_SHIELDED_NODES_DISABLED,
        &super::terraform::GCP_GKE_VM_METADATA_TO_PODS,
        &super::terraform::GCP_SHIELDED_INTEGRITY_MONITORING_DISABLED,
        &super::terraform::GCP_INSTANCE_OS_LOGIN_DISABLED,
        &super::terraform::GCP_INSTANCE_SERIAL_CONSOLE_ENABLED,
        &super::terraform::GCP_DNSSEC_CONFIGURES_RSASHA1,
        &super::terraform::GCP_PUBLIC_DNS_ZONE_DISABLES_DNSSEC,
        &super::terraform::GCP_REDIS_AUTH_DISABLED,
        &super::terraform::GCP_REDIS_CLIENT_TLS_DISABLED,
        &super::templates::EJS_UNESCAPED,
        &super::templates::META_HTTP_EQUIV,
        &super::templates::ROBOTS_NOINDEX,
        &super::templates::MISSING_INTEGRITY,
        &super::templates::VISUALFORCE_API_VERSION,
        &super::templates::VISUALFORCE_CSP_HEADER,
        &super::templates::PLAINTEXT_LINK,
        &super::templates::MUSTACHE_UNESCAPED,
        &super::templates::EJS_SCRIPT_OUTPUT,
        &super::templates::MUSTACHE_SCRIPT_OUTPUT,
        &super::templates::VUE_HTML,
        &super::templates::ERB_UNESCAPED,
        &super::templates::ERB_SCRIPT_OUTPUT,
        &super::servlet_descriptor::UNCOVERED_METHODS,
    ]
    .into_iter()
    .chain(super::go_project::RULES.iter().copied())
    .chain(super::kubernetes::RULES.iter().copied())
    .chain(super::kubernetes_release::RULES.iter().copied())
    .chain(super::ecosystem_contracts::RULES.iter().copied())
    .chain(super::ocaml::RULES)
    .chain(super::bash::RULES)
    .chain(super::templates::DJANGO_RULES)
    .chain([
        &super::templates::FLASK_AUTOESCAPE_DISABLED,
        &super::templates::FLASK_UNESCAPED_SUFFIX,
    ])
    .chain([
        &super::templates::FLASK_REQUEST_SAFE,
        &super::templates::FLASK_REQUEST_UNQUOTED,
    ])
    .chain(super::templates::JVM_TEMPLATE_RULES)
    .chain(super::templates::ATTRIBUTE_RULES)
    .chain(super::aws_json::RULES)
    .chain(super::semgrep_config_checks::RULES)
    .chain(super::nginx::RULES)
    .chain([&super::hugo::BASE_URL, &super::hugo::PRODUCTION_LOOPBACK])
    .chain(super::pnpm_workspace::RULES)
    .chain(std::iter::once(&super::renovate::RELEASE_AGE))
    .chain(super::yarn::RULES)
    .chain(super::package_release_age::RULES)
}

pub(super) fn read_snapshot_file(root: &Path, path: &Path) -> Option<String> {
    std::fs::read_to_string(snapshot_file_path(root, path)?).ok()
}

pub(super) fn read_xml_snapshot(root: &Path, path: &Path) -> Option<String> {
    let bytes = std::fs::read(snapshot_file_path(root, path)?).ok()?;
    let (body, decode_unit) = match bytes.as_slice() {
        [0xff, 0xfe, body @ ..] => (body, u16::from_le_bytes as fn([u8; 2]) -> u16),
        [0xfe, 0xff, body @ ..] => (body, u16::from_be_bytes as fn([u8; 2]) -> u16),
        _ => return String::from_utf8(bytes).ok(),
    };
    let (pairs, remainder) = body.as_chunks::<2>();
    if !remainder.is_empty() {
        return None;
    }
    String::from_utf16(&pairs.iter().copied().map(decode_unit).collect::<Vec<_>>()).ok()
}

pub(super) fn snapshot_file_path(root: &Path, path: &Path) -> Option<std::path::PathBuf> {
    let requested = root.join(path);
    let resolved = requested
        .canonicalize()
        .ok()
        .filter(|file| file.starts_with(root))?;
    requested
        .symlink_metadata()
        .is_ok_and(|meta| meta.is_file())
        .then_some(resolved)
}

pub(super) fn source_lines(source: &str, bytes: &Range<usize>) -> LocationRange {
    let start_line = source[..bytes.start]
        .bytes()
        .filter(|byte| *byte == b'\n')
        .count() as u32
        + 1;
    let extra_lines = source[bytes.clone()]
        .bytes()
        .filter(|byte| *byte == b'\n')
        .count() as u32;
    LocationRange {
        start_line,
        end_line: Some(start_line + extra_lines),
        ..Default::default()
    }
}
