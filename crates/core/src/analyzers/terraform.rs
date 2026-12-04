mod app_service_policy;
mod aws_auto_scaling_tags;
mod aws_configuration;
mod aws_bucket_owner;
mod aws_credentials;
mod aws_data_protection;
mod aws_encryption;
mod aws_github_oidc;
mod aws_iam;
mod aws_lb_listener;
mod aws_listener_rules;
mod aws_network;
mod aws_network_acl;
mod aws_s3_versioning;
mod aws_s3_object_lock;
mod aws_security;
mod aws_network_policy;
mod aws_service_policy;
mod aws_service_keys;
mod azure_access;
mod azure_app_service;
mod azure_batch_key;
mod azure_data;
mod azure_deployment_policy;
mod azure_key_vault_policy;
mod azure_security_notifications;
mod azure_service_fabric;
mod azure_storage_bypass;
mod azure_queue_logging;
mod azure_exposure;
mod azure_flexible_database;
mod azure_flexible_backups;
mod azure_frontdoor_waf;
mod azure_gateway_waf;
mod azure_waf;
mod cloud_sql_flag_policy;
mod cloud_transport;
mod exec_provisioners;
mod gcp_exposure;
mod gcp_guest_policy;
mod gcp_hardening;
mod gcp_compute_policy;
mod gcp_service_configuration;
mod gcp_storage_protection;
mod gcp_iam;
mod gcp_network;
mod gke_operations_policy;
mod gcp_ssl_policy;
mod lambda;
mod lambda_permissions;
mod log_subscriptions;
mod module_context;
mod resource_dependencies;
mod resource_policy;
mod syntax;

use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    path::Path,
};

use anyhow::Result;
use autoreview_schema::artifact_config::{ArtifactChecksConfig, AzurePerimeterCheck};
use autoreview_schema::{AgentFinding, AnalysisCoverageIssue, Location, LocationRange, Side};
use tree_sitter::{Node, Tree};

use super::artifact_policy::{read_snapshot_file, Rule};
use super::sensitive_excerpts::SensitiveExcerpts;

pub(super) use aws_credentials::{AWS_LAMBDA_LITERAL_SECRET, AWS_PROVIDER_LITERAL_SECRET};
use syntax::{Format, Resource, Source};

pub(super) use aws_configuration::{
    ALB_INVALID_HEADER_FILTER_DISABLED, DOCDB_AUDIT_LOGS_NOT_EXPORTED,
    EKS_UNRESTRICTED_PUBLIC_ENDPOINT, RDS_INSTANCE_AUTOMATED_BACKUPS_DISABLED,
    RDS_LITERAL_PASSWORD, RDS_PUBLIC_ACCESS, REDSHIFT_REQUIRES_TLS_DISABLED,
    SEARCH_ENCRYPTION_DISABLED,
};
pub(super) use aws_data_protection::{CLOUDWATCH_RETENTION_UNBOUNDED, DYNAMODB_PITR_DISABLED};
pub(super) use aws_encryption::{
    ATHENA_RESULT_ENCRYPTION_OVERRIDE, CODEBUILD_S3_ENCRYPTION_DISABLED,
    DOCDB_STORAGE_ENCRYPTION_DISABLED, EBS_DEFAULT_ENCRYPTION_DISABLED, EBS_EXPLICIT_FALSE,
    KINESIS_UNENCRYPTED_STREAM, SNS_TOPIC_ENCRYPTION_OMITTED, SQS_QUEUE_ENCRYPTION_DISABLED,
    WORKSPACES_UNENCRYPTED_ROOT_VOLUME, WORKSPACES_UNENCRYPTED_USER_VOLUME,
};
pub(super) use aws_auto_scaling_tags::RULE as AWS_AUTO_SCALING_REQUIRED_TAGS;
pub(super) use exec_provisioners::RULE as EXEC_PROVISIONER_DISALLOWED;
pub(super) use aws_github_oidc::RULE as AWS_GITHUB_OIDC_UNRESTRICTED_SUBJECT;
pub(super) use aws_iam::sensitive_actions::RULE as IAM_SENSITIVE_ACTION_UNRESTRICTED;
pub(super) use aws_iam::{
    AWS_ECR_WILDCARD_PRINCIPAL, AWS_GLACIER_WILDCARD_PRINCIPAL, AWS_IAM_PASSROLE_WILDCARD_RESOURCE,
    AWS_IAM_UNRESTRICTED_ALLOW, AWS_IAM_WILDCARD_ACTION, AWS_KMS_WILDCARD_PRINCIPAL,
    AWS_SQS_WILDCARD_ACTION, AWS_SQS_WILDCARD_PRINCIPAL, AWS_TRUST_WILDCARD_PRINCIPAL,
};
pub(super) use aws_lb_listener::{LB_LISTENER_HTTP_FORWARD, LB_LISTENER_LEGACY_TLS};
pub(super) use aws_network::AWS_SECURITY_GROUP_WORLD_INGRESS;
pub(super) use aws_network_acl::{ALL_PROTOCOLS as AWS_ACL_ALL_PROTOCOLS, WORLD_INGRESS as AWS_ACL_WORLD_INGRESS};
pub(super) use azure_flexible_database::RULE as AZURE_FLEXIBLE_DATABASE_SETTINGS;
pub(super) use aws_encryption::ATHENA_RESULT_REQUIREMENTS;
pub(super) use aws_service_policy::RULE as AWS_SERVICE_REQUIREMENTS;
pub(super) use azure_gateway_waf::RULE as AZURE_PERIMETER_REQUIREMENTS;
pub(super) use azure_frontdoor_waf::RULE as AZURE_FRONT_DOOR_WAF_ASSOCIATION;
pub(super) use aws_network_policy::RULE as AWS_NETWORK_REQUIREMENTS;
pub(super) use gcp_compute_policy::RULE as GCP_COMPUTE_REQUIREMENTS;
pub(super) use gcp_service_configuration::RULE as GCP_SERVICE_CONFIGURATION;
pub(super) use gcp_storage_protection::RULE as GCP_STORAGE_PROTECTION;
pub(super) use aws_s3_versioning::S3_VERSIONING_NOT_ENABLED;
pub(super) use aws_s3_object_lock::RULE as AWS_S3_OBJECT_LOCK_REQUIRED;
pub(super) use aws_security::{
    API_GATEWAY_LEGACY_TLS, CLOUDFRONT_LEGACY_TLS, EC2_OPTIONAL_IMDS_TOKEN, S3_BUCKET_PUBLIC_ACL,
};
pub(super) use azure_access::{
    AZURE_AKS_UNRESTRICTED_API, AZURE_ROLE_ALL_MANAGEMENT_ACTIONS, AZURE_VMSS_PASSWORD_AUTH,
};
pub(super) use azure_app_service::{
    AZURE_APP_SERVICE_HTTP, AZURE_APP_SERVICE_LEGACY_TLS, AZURE_APP_SERVICE_PLAINTEXT_FTP,
    AZURE_APP_SERVICE_REMOTE_DEBUGGING,
};
pub(super) use azure_data::{
    AZURE_COSMOSDB_KEY_METADATA_WRITES, AZURE_COSMOSDB_UNRESTRICTED_PUBLIC_ACCESS,
    AZURE_REDIS_CLEARTEXT,
};
pub(super) use azure_deployment_policy::RULE as AZURE_DEPLOYMENT_REQUIREMENTS;
pub(super) use azure_key_vault_policy::RULE as AZURE_KEY_VAULT_REQUIREMENTS;
pub(super) use azure_security_notifications::RULE as AZURE_SECURITY_NOTIFICATIONS;
pub(super) use azure_service_fabric::TRANSPORT_RULE as AZURE_SERVICE_FABRIC_TRANSPORT;
pub(super) use azure_storage_bypass::RULE as AZURE_STORAGE_TRUSTED_SERVICE_BYPASS;
pub(super) use azure_queue_logging::RULE as AZURE_STORAGE_QUEUE_LOGGING;
pub(super) use azure_exposure::{
    AZURE_FILE_SYNC_PUBLIC_INGRESS, AZURE_IOT_HUB_OPEN_FIREWALL, AZURE_KEY_VAULT_OPEN_FIREWALL,
    AZURE_KEY_VAULT_PURGE_UNPROTECTED, AZURE_STORAGE_ACCOUNT_ANONYMOUS_ACCESS,
    AZURE_STORAGE_CONTAINER_ANONYMOUS_ACCESS, AZURE_STORAGE_FIREWALL_DEFAULT_ALLOW,
};
pub(super) use azure_waf::AZURE_WAF_POLICY_DISABLED;
pub(super) use cloud_sql_flag_policy::GCP_POSTGRES_FLAG_POLICY;
pub(super) use cloud_transport::{
    AWS_OPENSEARCH_LEGACY_TLS, AWS_OPENSEARCH_NODE_TRANSPORT_UNENCRYPTED, AZURE_STORAGE_HTTP,
    GCP_CLOUD_SQL_CLEARTEXT,
};
pub(super) use gcp_exposure::{
    GCP_CLOUD_SQL_MYSQL_LOCAL_INFILE_ENABLED, GCP_CLOUD_SQL_UNRESTRICTED_IPV4,
    GCP_POSTGRES_LOG_LEVEL_INVALID,
};
pub(super) use gcp_hardening::{
    GCP_DNSSEC_CONFIGURES_RSASHA1, GCP_GKE_LEGACY_ABAC, GCP_GKE_LEGACY_CLIENT_CERTIFICATES,
    GCP_GKE_NETWORK_POLICY_DISABLED, GCP_GKE_SHIELDED_NODES_DISABLED, GCP_GKE_VM_METADATA_TO_PODS,
    GCP_INSTANCE_OS_LOGIN_DISABLED, GCP_INSTANCE_SERIAL_CONSOLE_ENABLED,
    GCP_PUBLIC_DNS_ZONE_DISABLES_DNSSEC, GCP_REDIS_AUTH_DISABLED, GCP_REDIS_CLIENT_TLS_DISABLED,
    GCP_SHIELDED_INTEGRITY_MONITORING_DISABLED,
};
pub(super) use gcp_iam::{
    GCP_PARENT_BASIC_ROLE, GCP_PROJECT_SERVICE_ACCOUNT_ROLE, GCP_RESOURCE_PUBLIC_IAM,
    GCP_STORAGE_PUBLIC_IAM,
    GCP_IAM_POLICY,
};
pub(super) use gcp_network::{
    GCP_FIREWALL_WORLD_SENSITIVE_PORTS, GCP_GKE_UNRESTRICTED_IP_CONTROL_PLANE,
    GCP_PROJECT_DEFAULT_NETWORK,
};
pub(super) use gcp_ssl_policy::{GCP_COMPUTE_SSL_LEGACY_TLS, GCP_COMPUTE_SSL_STATIC_RSA};
pub(super) use lambda::{LAMBDA_IMAGE_FIELDS, LAMBDA_RESERVED_ENV};
pub(super) use lambda_permissions::{
    LAMBDA_LOGS_SOURCE_MISSING_STREAM_WILDCARD, LAMBDA_SERVICE_INVOKE_SOURCE_UNRESTRICTED,
};
pub(super) use log_subscriptions::LOG_SUBSCRIPTION_PERMISSION_ORDER;
pub(super) use app_service_policy::RULE as AZURE_APP_SERVICE_REQUIREMENTS;
pub(super) use gke_operations_policy::RULE as GCP_GKE_OPERATIONS;
pub(super) use resource_policy::{
    AWS_LOAD_BALANCER_DELETION_PROTECTION, AWS_RDS_MULTI_AZ, AZURE_APP_SERVICE_LOGGING,
    AZURE_DEFENDER_STANDARD_PRICING,
    AZURE_EXPLICIT_TLS_MINIMUM, AZURE_OBSOLETE_TLS_MINIMUM, AZURE_PRIVATE_ENDPOINTS,
    DATABASE_BACKUPS,
    EXPLICIT_ENCRYPTION_KEY, GCP_BUCKET_VERSIONING, GCP_LOGGING,
};

const TOOL: &str = "autoreview-terraform";

pub fn supports_rule(id: &str) -> bool {
    super::artifact_policy::rules().any(|rule| rule.tool == TOOL && rule.id == id)
}

pub fn supports_path(path: &str) -> bool {
    Format::for_path(path).is_some()
}

#[derive(Default)]
pub struct Review {
    pub findings: Vec<AgentFinding>,
    pub coverage: Vec<AnalysisCoverageIssue>,
    sensitive: SensitiveExcerpts,
}

impl Review {
    pub fn redact_excerpts(&self, findings: &mut [AgentFinding]) {
        self.sensitive.redact(findings);
    }
}

#[derive(Default)]
struct RelatedModule {
    listeners: aws_listener_rules::Module,
    s3_versioning: aws_s3_versioning::Module,
    s3_object_lock: aws_s3_object_lock::Module,
    log_subscriptions: log_subscriptions::Module,
    network_acls: aws_network_acl::Module,
    azure_databases: azure_flexible_database::Module,
    azure_flexible_backups: azure_flexible_backups::Module,
    azure_gateways: azure_gateway_waf::Module,
    azure_front_doors: azure_frontdoor_waf::Module,
    azure_storage_bypass: azure_storage_bypass::Module,
    azure_queue_logging: azure_queue_logging::Module,
    azure_batch_keys: azure_batch_key::Module,
    gcp_guests: gcp_guest_policy::Module,
}

pub fn run(root: &Path, paths: &[String], enabled: impl Fn(&str) -> bool) -> Result<Review> {
    run_with_s3_versioning(root, paths, enabled, false)
}

pub fn run_with_s3_versioning(
    root: &Path,
    paths: &[String],
    enabled: impl Fn(&str) -> bool,
    s3_versioning_required: bool,
) -> Result<Review> {
    run_with_config(
        root,
        paths,
        enabled,
        &ArtifactChecksConfig {
            terraform_s3_versioning_required: s3_versioning_required,
            ..Default::default()
        },
    )
}

pub fn run_with_config(
    root: &Path,
    paths: &[String],
    enabled: impl Fn(&str) -> bool,
    config: &ArtifactChecksConfig,
) -> Result<Review> {
    let correctness = enabled("correctness");
    let security = enabled("security");
    let s3_versioning = security && config.terraform_s3_versioning_required;
    let mut review = Review::default();
    let enabled = correctness || security;
    let files = paths
        .iter()
        .filter_map(|path| Some((path, Format::for_path(path)?)));
    let mut files = files.peekable();
    if files.peek().is_none() {
        return Ok(review);
    }
    let root = root.canonicalize()?;
    let policies = if security {
        resource_policy::Policies::compile(&config.terraform_policies, &mut review.coverage)
    } else {
        resource_policy::Policies::default()
    };
    let iam_sensitive_actions = if security {
        aws_iam::sensitive_actions::Policies::compile(
            &config.terraform_policies.aws_iam_sensitive_actions, &mut review.coverage,
        )
    } else {
        aws_iam::sensitive_actions::Policies::default()
    };
    let mut hcl = None;
    let mut json = None;
    let mut azure_modules = BTreeMap::new();
    let mut related_modules = BTreeMap::<_, RelatedModule>::new();
    let mut aws_provider_locks = BTreeMap::new();
    for (path, format) in files {
        let primary_module_source = Path::new(path)
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(module_context::is_primary_name);
        let active_policies = policies.for_path(path);
        let selected_iam_actions = iam_sensitive_actions.for_path(path);

        let Some(source) = read_snapshot_file(&root, Path::new(path)) else {
            if enabled && root.join(path).symlink_metadata().is_ok() {
                review
                    .coverage
                    .push(incomplete(path, "read_failed", None, "Could not read"));
            }
            continue;
        };
        if !enabled && !source.contains("aws_db_instance") && !source.contains("aws_rds_cluster") {
            continue;
        }
        let parser = match format {
            Format::Hcl => &mut hcl,
            Format::Json => &mut json,
        };
        if parser.is_none() {
            *parser = Some(format.parser()?);
        }
        let tree = parser
            .as_mut()
            .and_then(|parser| parser.parse(&source, None));
        let syntax = Source {
            format,
            text: &source,
        };
        let aws_provider = if correctness && source.contains("aws_lambda_permission") {
            let module = Path::new(path).parent().unwrap_or_else(|| Path::new(""));
            aws_provider_locks
                .entry(module.to_path_buf())
                .or_insert_with(|| lambda_permissions::locked_aws_provider(&root, module))
                .as_ref()
        } else {
            None
        };
        if let Some(root) = tree
            .as_ref()
            .map(Tree::root_node)
            .filter(|root| syntax.valid_document(*root))
        {
            aws_credentials::providers(path, &syntax, root, security, &mut review);
            for resource in syntax.resources(root) {
                let Some(kind) = syntax.key_name(resource.kind) else {
                    continue;
                };
                if primary_module_source {
                    if !selected_iam_actions.is_empty() {
                        aws_iam::sensitive_actions::inspect_resource(
                            path, &syntax, &kind, &resource, &selected_iam_actions, &mut review.findings,
                        );
                    }
                    review.findings.extend(active_policies.inspect(path, &syntax, &kind, &resource));
                    review.findings.extend(active_policies.inspect_key_reference(path, &syntax, &kind, &resource));
                    review.findings.extend(active_policies.inspect_gcp_logging(path, &syntax, &kind, &resource));
                    review.findings.extend(active_policies.inspect_azure_private_endpoints(path, &syntax, &kind, &resource));
                    active_policies.inspect_azure_app_service_logging(path, &syntax, &kind, &resource, &mut review.findings);
                    active_policies.inspect_service_requirements(path, &syntax, &kind, &resource, &mut review.findings);
                    active_policies.inspect_exec_provisioners(path, &syntax, &kind, &resource, &mut review.findings);
                    if security {
                        review.findings.extend(active_policies.inspect_azure_minimum_tls(path, &syntax, &kind, &resource));
                    }
                    if kind == "google_sql_database_instance" {
                        active_policies.inspect_postgres_flags(path, &syntax, &resource, &mut review.findings);
                    }

                }
                if correctness && primary_module_source {
                    let directory = Path::new(path).parent().unwrap_or_else(|| Path::new(""));
                    related_modules
                        .entry(directory.to_path_buf())
                        .or_default()
                        .log_subscriptions
                        .inspect(path, &syntax, &kind, &resource, true);
                }
                if s3_versioning && primary_module_source && aws_s3_versioning::relates_to(&kind) {
                    let directory = Path::new(path).parent().unwrap_or_else(|| Path::new(""));
                    related_modules
                        .entry(directory.to_path_buf())
                        .or_default()
                        .s3_versioning
                        .inspect(path, &syntax, &kind, &resource, true);
                }
                if primary_module_source && policies.has_aws_s3_object_lock_checks() && aws_s3_object_lock::relates_to(&kind) {
                    let directory = Path::new(path).parent().unwrap_or_else(|| Path::new(""));
                    related_modules.entry(directory.to_path_buf()).or_default().s3_object_lock.inspect(
                        path, &syntax, &kind, &resource, policies.requires_aws_s3_object_lock(path, &kind),
                    );
                }
                if primary_module_source && policies.has_aws_acl_checks() && aws_network_acl::relates_to(&kind) {
                    let directory = Path::new(path).parent().unwrap_or_else(|| Path::new(""));
                    related_modules
                        .entry(directory.to_path_buf())
                        .or_default()
                        .network_acls
                        .inspect(path, &syntax, &kind, &resource, policies.aws_acl_checks(path, &kind));
                }
                if primary_module_source && policies.has_azure_flexible_backup_checks() && azure_flexible_backups::supports(&kind) {
                    let directory = Path::new(path).parent().unwrap_or_else(|| Path::new(""));
                    related_modules.entry(directory.to_path_buf()).or_default().azure_flexible_backups.inspect(
                        path, &syntax, &kind, &resource, policies.requires_azure_flexible_backup(path, &kind), true,
                    );
                }
                if primary_module_source && policies.has_azure_database_checks() && azure_flexible_database::relates_to(&kind) {
                    let directory = Path::new(path).parent().unwrap_or_else(|| Path::new(""));
                    related_modules
                        .entry(directory.to_path_buf())
                        .or_default()
                        .azure_databases
                        .inspect(path, &syntax, &kind, &resource, policies.azure_database_checks(path, &kind));
                }
                if primary_module_source && policies.has_azure_perimeter_checks() && azure_gateway_waf::relates_to(&kind) {
                    let directory = Path::new(path).parent().unwrap_or_else(|| Path::new(""));
                    related_modules
                        .entry(directory.to_path_buf())
                        .or_default()
                        .azure_gateways
                        .inspect(path, &syntax, &kind, &resource, policies.azure_perimeter_checks(path, &kind).contains(&AzurePerimeterCheck::ApplicationGatewayWaf));
                }
                if primary_module_source && policies.has_azure_perimeter_checks() && azure_frontdoor_waf::relates_to(&kind) {
                    let directory = Path::new(path).parent().unwrap_or_else(|| Path::new(""));
                    related_modules
                        .entry(directory.to_path_buf())
                        .or_default()
                        .azure_front_doors
                        .inspect(path, &syntax, &kind, &resource, policies.azure_perimeter_checks(path, &kind).contains(&AzurePerimeterCheck::FrontDoorWafAssociation));
                }
                if primary_module_source && policies.has_azure_storage_bypass() && azure_storage_bypass::relates_to(&kind) {
                    let directory = Path::new(path).parent().unwrap_or_else(|| Path::new(""));
                    related_modules.entry(directory.to_path_buf()).or_default().azure_storage_bypass.inspect(
                        path, &syntax, &kind, &resource, true, policies.requires_azure_storage_bypass(path, &kind),
                    );
                }
                if primary_module_source && policies.has_azure_queue_logging() && azure_queue_logging::relates_to(&kind) {
                    let directory = Path::new(path).parent().unwrap_or_else(|| Path::new(""));
                    related_modules.entry(directory.to_path_buf()).or_default().azure_queue_logging.inspect(
                        path, &syntax, &kind, &resource, policies.requires_azure_queue_logging(path, &kind), true,
                    );
                }
                if primary_module_source && policies.has_azure_batch_key_checks() && azure_batch_key::relates_to(&kind) {
                    let directory = Path::new(path).parent().unwrap_or_else(|| Path::new(""));
                    related_modules.entry(directory.to_path_buf()).or_default().azure_batch_keys.inspect(
                        path, &syntax, &kind, &resource, policies.requires_azure_batch_key(path, &kind), true,
                    );
                }
                if primary_module_source && policies.has_gcp_guest_checks() && gcp_guest_policy::relates_to(&kind) {
                    let directory = Path::new(path).parent().unwrap_or_else(|| Path::new(""));
                    related_modules
                        .entry(directory.to_path_buf())
                        .or_default()
                        .gcp_guests
                        .inspect(path, &syntax, &kind, &resource, policies.gcp_guest_checks(path, &kind));
                }
                aws_configuration::rds_passwords(
                    path,
                    &syntax,
                    &kind,
                    &resource,
                    security,
                    &mut review,
                );
                if kind == "aws_lambda_function" {
                    aws_credentials::lambda(path, &syntax, &resource, security, &mut review);
                }
                if security && kind == "aws_db_instance" {
                    review
                        .findings
                        .extend(aws_configuration::rds_backup_retention(
                            path, &syntax, &resource,
                        ));
                }
                match kind.as_str() {
                    "aws_lb" | "aws_alb" if security => {
                        review.findings.extend(aws_configuration::alb_header_filter(
                            path, &syntax, &resource,
                        ));
                    }
                    listener @ ("aws_lb_listener"
                    | "aws_alb_listener"
                    | "aws_lb_listener_rule"
                    | "aws_alb_listener_rule")
                        if security =>
                    {
                        if matches!(listener, "aws_lb_listener" | "aws_alb_listener") {
                            review
                                .findings
                                .extend(aws_lb_listener::inspect(path, &syntax, &resource));
                        }
                        if primary_module_source {
                            let directory =
                                Path::new(path).parent().unwrap_or_else(|| Path::new(""));
                            related_modules
                                .entry(directory.to_path_buf())
                                .or_default()
                                .listeners
                                .inspect(path, &syntax, listener, &resource, true);
                        }
                    }
                    "aws_redshift_parameter_group" if security => {
                        review
                            .findings
                            .extend(aws_configuration::redshift_required_tls(
                                path, &syntax, &resource,
                            ));
                    }
                    "aws_sns_topic" if security => {
                        review
                            .findings
                            .extend(aws_encryption::sns_topic(path, &syntax, &resource));
                    }
                    "aws_docdb_cluster" if security => {
                        review
                            .findings
                            .extend(aws_configuration::docdb_audit_export(
                                path, &syntax, &resource,
                            ));
                        review
                            .findings
                            .extend(aws_encryption::docdb_storage(path, &syntax, &resource));
                    }
                    "aws_sqs_queue" if security => {
                        review
                            .findings
                            .extend(aws_encryption::sqs_queue(path, &syntax, &resource));
                        aws_iam::sqs_policy(path, &syntax, &resource, &mut review.findings);
                    }
                    "aws_lambda_function" if correctness => {
                        lambda::inspect(path, &syntax, &resource, &mut review.findings);
                    }
                    "aws_lambda_permission" if security || correctness => {
                        lambda_permissions::inspect(
                            path,
                            &syntax,
                            &resource,
                            security,
                            correctness,
                            aws_provider,
                            &mut review.findings,
                        );
                    }
                    "azurerm_storage_sync" if security => {
                        review
                            .findings
                            .extend(azure_exposure::file_sync(path, &syntax, &resource));
                    }
                    "azurerm_key_vault" if security => {
                        review
                            .findings
                            .extend(azure_exposure::key_vault_firewall(path, &syntax, &resource));
                        review
                            .findings
                            .extend(azure_exposure::key_vault_purge_protection(
                                path, &syntax, &resource,
                            ));
                    }
                    "azurerm_iothub" if security => {
                        review
                            .findings
                            .extend(azure_exposure::iot_hub(path, &syntax, &resource));
                    }
                    "azurerm_cosmosdb_account" if security => {
                        azure_data::inspect_cosmosdb(
                            path,
                            &syntax,
                            &resource,
                            &mut review.findings,
                        );
                    }
                    azure_service_fabric::CLASSIC if security => {
                        review.findings.extend(azure_service_fabric::inspect_transport(
                            path, &syntax, &resource,
                        ));
                    }
                    kind @ ("azurerm_redis_cache"
                    | "azurerm_managed_redis"
                    | "azurerm_redis_enterprise_database")
                        if security =>
                    {
                        review
                            .findings
                            .extend(azure_data::redis(path, &syntax, kind, &resource));
                    }
                    kind if security && azure_exposure::relates_to_storage(kind) => {
                        if kind == "azurerm_storage_account" {
                            review
                                .findings
                                .extend(cloud_transport::azure_storage(path, &syntax, &resource));
                        }
                        let directory = Path::new(path).parent().unwrap_or_else(|| Path::new(""));
                        azure_modules
                            .entry(directory.to_path_buf())
                            .or_insert_with(azure_exposure::Module::default)
                            .inspect(path, &syntax, kind, &resource, true, &mut review.findings);
                    }
                    "google_sql_database_instance" => {
                        if security {
                            gcp_exposure::cloud_sql(path, &syntax, &resource, &mut review);
                        }
                        if correctness {
                            review.findings.extend(gcp_exposure::postgres_log_level(path, &syntax, &resource));
                        }
                    }
                    "google_compute_ssl_policy" | "google_compute_region_ssl_policy"
                        if security =>
                    {
                        gcp_ssl_policy::inspect(path, &syntax, &resource, &mut review.findings);
                    }
                    "google_dns_managed_zone" if security => {
                        gcp_hardening::inspect_dns_zone(
                            path,
                            &syntax,
                            &resource,
                            &mut review.findings,
                        );
                    }
                    "google_redis_instance" if security => {
                        gcp_hardening::inspect_redis_instance(
                            path,
                            &syntax,
                            &resource,
                            &mut review.findings,
                        );
                    }
                    "google_compute_firewall" if security => {
                        gcp_network::firewall(path, &syntax, &resource, &mut review.findings);
                    }
                    "google_project" if security => {
                        review.findings.extend(gcp_network::project_default_network(
                            path, &syntax, &resource,
                        ));
                    }
                    "google_container_cluster" if security => {
                        review
                            .findings
                            .extend(gcp_network::gke_control_plane(path, &syntax, &resource));
                        gcp_hardening::cluster(path, &syntax, &resource, &mut review.findings);
                    }
                    "google_container_node_pool" if security => {
                        gcp_hardening::inspect_node_pool(
                            path,
                            &syntax,
                            &resource,
                            &mut review.findings,
                        );
                    }
                    "google_compute_instance"
                    | "google_compute_instance_template"
                    | "google_compute_region_instance_template"
                        if security =>
                    {
                        if kind == "google_compute_instance" {
                            gcp_hardening::inspect_instance_metadata(
                                path,
                                &syntax,
                                &resource,
                                &mut review.findings,
                            );
                        }
                        review.findings.extend(gcp_hardening::integrity_monitoring(
                            path,
                            &syntax,
                            &resource,
                            resource.body,
                        ));
                    }
                    kind if security => {
                        aws_security::inspect(path, &syntax, kind, &resource, &mut review.findings);
                        azure_app_service::inspect(
                            path,
                            &syntax,
                            kind,
                            &resource,
                            &mut review.findings,
                        );
                        review
                            .findings
                            .extend(azure_waf::disabled_policy(path, &syntax, kind, &resource));
                        review
                            .findings
                            .extend(azure_access::inspect(path, &syntax, kind, &resource));
                        review
                            .findings
                            .extend(gcp_iam::inspect(path, &syntax, kind, &resource));
                    }
                    _ => {}
                }
            }
            if security && source.contains("aws_iam_policy_document") {
                for resource in syntax.data_sources(root) {
                    if syntax.key_name(resource.kind).as_deref() == Some("aws_iam_policy_document")
                    {
                        aws_iam::policy_document(path, &syntax, &resource, &mut review.findings);
                        if primary_module_source && !selected_iam_actions.is_empty() {
                            aws_iam::sensitive_actions::inspect_data(
                                path, &syntax, &resource, &selected_iam_actions, &mut review.findings,
                            );
                        }
                        aws_github_oidc::inspect(path, &syntax, &resource, &mut review.findings);
                    }
                }
            }
        } else if enabled {
            let line = tree
                .as_ref()
                .and_then(|tree| first_error_line(tree.root_node()));
            review
                .coverage
                .push(incomplete(path, "parse_failed", line, "Could not parse"));
        }
    }
    if !azure_modules.is_empty() || !related_modules.is_empty() {
        let selected = paths.iter().map(String::as_str).collect::<BTreeSet<_>>();
        azure_exposure::complete_modules(&root, &selected, azure_modules, &mut review.findings)?;
        let mut siblings = module_context::Siblings {
            root: &root,
            selected: &selected,
            hcl: &mut hcl,
            json: &mut json,
        };
        for (directory, mut module) in related_modules {
            let listeners_needed = module.listeners.needs_siblings();
            let versioning_needed = module.s3_versioning.needs_siblings();
            let object_lock_needed = module.s3_object_lock.needs_siblings();
            let subscription_order_needed = module.log_subscriptions.needs_siblings();
            let network_acls_needed = module.network_acls.needs_siblings();
            let azure_database_needed = module.azure_databases.needs_siblings();
            let azure_flexible_backups_needed = module.azure_flexible_backups.needs_siblings();
            let azure_gateway_needed = module.azure_gateways.needs_siblings();
            let azure_front_door_needed = module.azure_front_doors.needs_siblings();
            let azure_storage_bypass_needed = module.azure_storage_bypass.needs_siblings();
            let azure_queue_logging_needed = module.azure_queue_logging.needs_siblings();
            let azure_batch_keys_needed = module.azure_batch_keys.needs_siblings();
            let guest_metadata_needed = module.gcp_guests.needs_siblings();
            if !listeners_needed
                && !versioning_needed
                && !object_lock_needed
                && !subscription_order_needed
                && !network_acls_needed
                && !azure_database_needed
                && !azure_flexible_backups_needed
                && !azure_gateway_needed
                && !azure_front_door_needed
                && !azure_storage_bypass_needed
                && !azure_queue_logging_needed
                && !azure_batch_keys_needed
                && !guest_metadata_needed
            {
                continue;
            }
            if siblings.visit(
                &directory,
                &mut review.coverage,
                |path, source, kind, resource| {
                    if listeners_needed {
                        module
                            .listeners
                            .inspect(path, source, kind, resource, false);
                    }
                    if versioning_needed {
                        module
                            .s3_versioning
                            .inspect(path, source, kind, resource, false);
                    }
                    if object_lock_needed && aws_s3_object_lock::relates_to(kind) {
                        module.s3_object_lock.inspect(path, source, kind, resource, false);
                    }
                    if subscription_order_needed {
                        module
                            .log_subscriptions
                            .inspect(path, source, kind, resource, false);
                    }
                    if network_acls_needed {
                        module
                            .network_acls
                            .inspect(path, source, kind, resource, BTreeSet::new());
                    }
                    if azure_flexible_backups_needed && azure_flexible_backups::supports(kind) {
                        module.azure_flexible_backups.inspect(path, source, kind, resource,
                            policies.requires_azure_flexible_backup(path, kind), false);
                    }
                    if azure_database_needed {
                        module
                            .azure_databases
                            .inspect(path, source, kind, resource, BTreeSet::new());
                    }
                    if azure_gateway_needed {
                        module.azure_gateways.inspect(path, source, kind, resource, false);
                    }
                    if azure_front_door_needed {
                        module.azure_front_doors.inspect(path, source, kind, resource, false);
                    }
                    if azure_storage_bypass_needed && azure_storage_bypass::relates_to(kind) {
                        module.azure_storage_bypass.inspect(path, source, kind, resource, false,
                            policies.requires_azure_storage_bypass(path, kind));
                    }
                    if azure_queue_logging_needed && azure_queue_logging::relates_to(kind) {
                        module.azure_queue_logging.inspect(path, source, kind, resource,
                            policies.requires_azure_queue_logging(path, kind), false);
                    }
                    if azure_batch_keys_needed && azure_batch_key::relates_to(kind) {
                        module.azure_batch_keys.inspect(path, source, kind, resource,
                            policies.requires_azure_batch_key(path, kind), false);
                    }
                    if guest_metadata_needed {
                        module.gcp_guests.inspect(path, source, kind, resource, BTreeSet::new());
                    }
                },
            )? {
                review.findings.extend(module.listeners.findings());
                review.findings.extend(module.s3_versioning.findings());
                review.findings.extend(module.s3_object_lock.findings());
                review.findings.extend(module.log_subscriptions.findings());
                review.findings.extend(module.network_acls.findings());
                review.findings.extend(module.azure_databases.findings());
                review.findings.extend(module.azure_flexible_backups.findings());
                review.findings.extend(module.azure_gateways.findings());
                review.findings.extend(module.azure_front_doors.findings());
                review.findings.extend(module.azure_storage_bypass.findings());
                review.findings.extend(module.azure_queue_logging.findings());
                review.findings.extend(module.azure_batch_keys.findings());
                review.findings.extend(module.gcp_guests.findings());
            }
        }
    }
    Ok(review)
}

fn incomplete(path: &str, reason: &str, line: Option<u32>, action: &str) -> AnalysisCoverageIssue {
    AnalysisCoverageIssue {
        analyzer: TOOL.into(),
        reason: reason.into(),
        scope: "file".into(),
        path: Some(path.to_owned()),
        line,
        rule: None,
        detail: format!("{action} Terraform file {path}. Terraform checks were skipped."),
    }
}

fn first_error_line(mut node: Node<'_>) -> Option<u32> {
    if !node.has_error() {
        return None;
    }
    while !(node.is_error() || node.is_missing()) {
        let mut cursor = node.walk();
        let child = node.children(&mut cursor).find(|child| child.has_error());
        node = child?;
    }
    Some(node.start_position().row as u32 + 1)
}

fn range(node: Node<'_>) -> LocationRange {
    LocationRange {
        start_line: node.start_position().row as u32 + 1,
        start_col: Some(node.start_position().column as u32 + 1),
        end_line: Some(node.end_position().row as u32 + 1),
        end_col: Some(node.end_position().column as u32 + 1),
    }
}

const SENSITIVE_TCP_PORTS: [u16; 5] = [20, 21, 22, 3306, 3389];

fn world_source(source: &Source<'_>, node: Node<'_>) -> Option<IpAddr> {
    let value = source.string(node)?;
    let (ip, prefix) = value.split_once('/')?;
    (prefix == "0").then(|| ip.parse().ok()).flatten()
}

fn location(path: &str, node: Node<'_>, snippet: &str) -> Location {
    Location {
        path: path.to_owned(),
        range: range(node),
        snippet: snippet.to_owned(),
        side: Side::New,
    }
}

fn resource_finding(
    rule: &Rule,
    path: &str,
    resource: &Resource<'_>,
    site: Node<'_>,
    snippet: &str,
    message: &str,
) -> AgentFinding {
    let mut finding = rule.finding(path, range(site), snippet, message.into());
    finding.related_locations = Some(vec![location(path, resource.kind, "resource type")]);
    finding
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_declared_public_s3_bucket_acls_in_hcl_and_json() {
        let directory = tempfile::tempdir().unwrap();
        let hcl = r#"resource "aws_s3_bucket" "site" {
  bucket = "example-static-site"
  acl = "public-read"
  website {
    index_document = "index.html"
  }
}
resource "aws_s3_bucket_acl" "configured" {
  bucket = aws_s3_bucket.site.id
  acl = "authenticated-read"
}
resource "aws_s3_bucket_public_access_block" "site" {
  bucket = aws_s3_bucket.site.id
  block_public_acls = true
  ignore_public_acls = true
}
resource "aws_s3_bucket_acl" "private" {
  bucket = "example-private"
  acl = "private"
}
resource "aws_s3_bucket_acl" "unknown" {
  bucket = "example-unknown"
  acl = var.acl
}
module "custom" {
  source = "./buckets"
  acl = "public-read-write"
}
resource "aws_s3_bucket" "conflicting" {
  bucket = "example-conflicting"
  acl = "public-read"
  grant {
    type = "CanonicalUser"
    id = var.owner_id
    permissions = ["READ"]
  }
}
"#;
        let json = r#"{
  "resource": {
    "aws_s3_bucket_acl": {
      "public": {"bucket": "example-public", "acl": "public-read-write"},
      "private": {"bucket": "example-private", "acl": "private"},
      "dynamic": {"bucket": "example-dynamic", "acl": "${var.acl}"},
      "ambiguous": {"bucket": "example-ambiguous", "acl": "public-read", "acl": "private"},
      "conflicting": {
        "bucket": "example-conflicting",
        "acl": "public-read",
        "access_control_policy": {"owner": {"id": "${var.owner_id}"}}
      }
    }
  }
}"#;
        let paths = ["s3.tf".to_owned(), "s3.tf.json".to_owned()];
        std::fs::write(directory.path().join(&paths[0]), hcl).unwrap();
        std::fs::write(directory.path().join(&paths[1]), json).unwrap();
        let review = run(directory.path(), &paths, |aspect| aspect == "security").unwrap();
        assert!(review.coverage.is_empty(), "{:?}", review.coverage);
        let actual: Vec<_> = review
            .findings
            .iter()
            .filter(|finding| finding.source.rule_id.as_deref() == Some(S3_BUCKET_PUBLIC_ACL.id))
            .map(|finding| {
                assert_eq!(finding.related_locations.as_ref().unwrap().len(), 1);
                (
                    finding.location.path.as_str(),
                    finding.location.range.start_line,
                    finding.message.split('.').next().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            actual,
            [
                (
                    "s3.tf",
                    3,
                    "When this ACL is effective, anyone can list objects in the bucket"
                ),
                (
                    "s3.tf",
                    10,
                    "When this ACL is effective, any AWS account can list objects in the bucket"
                ),
                (
                    "s3.tf.json",
                    4,
                    "When this ACL is effective, anyone can list or create objects in the bucket"
                ),
            ]
        );
    }

    #[test]
    fn aws_alb_redshift_and_sns_respect_known_types_and_explicit_alternatives() {
        let directory = tempfile::tempdir().unwrap();
        let hcl = r#"resource "aws_lb" "default_filter" {}
resource "aws_alb" "strictest" {
  drop_invalid_header_fields = false
  desync_mitigation_mode = "strictest"
}
resource "aws_lb" "network" {
  load_balancer_type = "network"
}
resource "aws_lb" "unknown_mode" {
  desync_mitigation_mode = var.mode
}
resource "aws_redshift_parameter_group" "explicit" {
  family = "redshift-1.0"
  parameter {
    name = "require_ssl"
    value = "false"
  }
}
resource "aws_redshift_parameter_group" "default_tls" {
  family = "redshift-2.0"
}
resource "aws_sns_topic" "unset_key" {}
resource "aws_sns_topic" "key_reference" {
  kms_master_key_id = aws_kms_key.notifications.arn
}
resource "aws_redshift_parameter_group" "legacy_default_tls" {
  family = "redshift-1.0"
}
resource "aws_lb" "unknown_filter" {
  drop_invalid_header_fields = var.filter
}
"#;
        let json = r#"{
  "resource": {
    "aws_alb": {
      "explicit": {"load_balancer_type": "application", "drop_invalid_header_fields": false}
    },
    "aws_redshift_parameter_group": {
      "explicit": {
        "family": "redshift-2.0",
        "parameter": [{"name":"require_ssl","value":false}]
      }
    },
    "aws_sns_topic": {
      "empty_key": {"kms_master_key_id": ""},
      "aws_key": {"kms_master_key_id": "alias/aws/sns"}
    }
  }
}
"#;
        let paths = ["settings.tf".to_owned(), "settings.tf.json".to_owned()];
        std::fs::write(directory.path().join(&paths[0]), hcl).unwrap();
        std::fs::write(directory.path().join(&paths[1]), json).unwrap();
        let review = run(directory.path(), &paths, |aspect| aspect == "security").unwrap();
        assert!(review.coverage.is_empty(), "{:?}", review.coverage);
        let actual: Vec<_> = review
            .findings
            .iter()
            .map(|finding| {
                (
                    finding.location.path.as_str(),
                    finding.location.range.start_line,
                    finding.source.rule_id.as_deref().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            actual,
            [
                ("settings.tf", 1, ALB_INVALID_HEADER_FILTER_DISABLED.id),
                ("settings.tf", 3, ALB_INVALID_HEADER_FILTER_DISABLED.id),
                ("settings.tf", 9, ALB_INVALID_HEADER_FILTER_DISABLED.id),
                ("settings.tf", 16, REDSHIFT_REQUIRES_TLS_DISABLED.id),
                ("settings.tf", 22, SNS_TOPIC_ENCRYPTION_OMITTED.id),
                ("settings.tf", 27, REDSHIFT_REQUIRES_TLS_DISABLED.id),
                ("settings.tf.json", 4, ALB_INVALID_HEADER_FILTER_DISABLED.id),
                ("settings.tf.json", 9, REDSHIFT_REQUIRES_TLS_DISABLED.id),
                ("settings.tf.json", 13, SNS_TOPIC_ENCRYPTION_OMITTED.id),
            ]
        );
    }

    #[test]
    fn aws_docdb_exports_and_sqs_encryption_preserve_service_defaults() {
        let directory = tempfile::tempdir().unwrap();
        let hcl = r#"resource "aws_docdb_cluster" "missing" { storage_encrypted = true }
resource "aws_docdb_cluster" "profiler" {
  enabled_cloudwatch_logs_exports = ["profiler"]
  storage_encrypted = true
}
resource "aws_docdb_cluster" "audit" {
  enabled_cloudwatch_logs_exports = ["profiler", "audit"]
  storage_encrypted = true
}
resource "aws_docdb_cluster" "dynamic" {
  enabled_cloudwatch_logs_exports = ["profiler", var.extra]
  storage_encrypted = true
}
resource "aws_docdb_cluster" "duplicate" {
  enabled_cloudwatch_logs_exports = []
  enabled_cloudwatch_logs_exports = ["audit"]
  storage_encrypted = true
}
resource "aws_sqs_queue" "disabled" {
  sqs_managed_sse_enabled = false
}
resource "aws_sqs_queue" "default_on" {}
resource "aws_sqs_queue" "uses_kms" {
  kms_master_key_id = "alias/aws/sqs"
}
resource "aws_sqs_queue" "unknown_kms" {
  sqs_managed_sse_enabled = false
  kms_master_key_id = var.key
}
resource "aws_sqs_queue" "conflicting_kms" {
  sqs_managed_sse_enabled = false
  kms_master_key_id = ""
}
"#;
        let json = r#"{
  "resource": {
    "aws_docdb_cluster": {
      "null_export": {"enabled_cloudwatch_logs_exports": null, "storage_encrypted": true},
      "empty_export": {"enabled_cloudwatch_logs_exports": [], "storage_encrypted": true},
      "computed": {"enabled_cloudwatch_logs_exports": "${var.logs}", "storage_encrypted": true}
    },
    "aws_sqs_queue": {
      "null_kms": {"sqs_managed_sse_enabled": false, "kms_master_key_id": null},
      "kms": {"kms_master_key_id": "alias/aws/sqs"},
      "default_on": {}
    }
  }
}
"#;
        let paths = ["aws.tf".to_owned(), "aws.tf.json".to_owned()];
        std::fs::write(directory.path().join(&paths[0]), hcl).unwrap();
        std::fs::write(directory.path().join(&paths[1]), json).unwrap();
        let review = run(directory.path(), &paths, |aspect| aspect == "security").unwrap();
        assert!(review.coverage.is_empty(), "{:?}", review.coverage);
        let actual: Vec<_> = review
            .findings
            .iter()
            .map(|finding| {
                (
                    finding.location.path.as_str(),
                    finding.location.range.start_line,
                    finding.source.rule_id.as_deref().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            actual,
            [
                ("aws.tf", 1, DOCDB_AUDIT_LOGS_NOT_EXPORTED.id),
                ("aws.tf", 3, DOCDB_AUDIT_LOGS_NOT_EXPORTED.id),
                ("aws.tf", 20, SQS_QUEUE_ENCRYPTION_DISABLED.id),
                ("aws.tf.json", 4, DOCDB_AUDIT_LOGS_NOT_EXPORTED.id),
                ("aws.tf.json", 5, DOCDB_AUDIT_LOGS_NOT_EXPORTED.id),
                ("aws.tf.json", 9, SQS_QUEUE_ENCRYPTION_DISABLED.id),
            ]
        );
    }

    #[test]
    fn docdb_storage_encryption_distinguishes_new_clusters_from_restores() {
        let directory = tempfile::tempdir().unwrap();
        let hcl = r#"resource "aws_docdb_cluster" "omitted" {} # expected
resource "aws_docdb_cluster" "disabled" {
  storage_encrypted = (false) # expected
}
resource "aws_docdb_cluster" "null_setting" {
  storage_encrypted = null # expected
}
resource "aws_docdb_cluster" "encrypted" {
  storage_encrypted = true
}
resource "aws_docdb_cluster" "unknown" {
  storage_encrypted = var.encrypted
}
resource "aws_docdb_cluster" "snapshot" {
  snapshot_identifier = var.snapshot
  storage_encrypted = false
}
resource "aws_docdb_cluster" "global" {
  global_cluster_identifier = var.global_cluster
  storage_encrypted = false
}
resource "aws_docdb_cluster" "point_in_time" {
  restore_to_point_in_time {
    source_cluster_identifier = "original"
    use_latest_restorable_time = true
  }
}
resource "aws_docdb_cluster" "dynamic_restore" {
  dynamic "restore_to_point_in_time" {
    for_each = var.restore
    content {
      source_cluster_identifier = restore_to_point_in_time.value
      use_latest_restorable_time = true
    }
  }
}
resource "aws_docdb_cluster" "ambiguous" {
  storage_encrypted = false
  storage_encrypted = true
}
resource "aws_rds_cluster" "unrelated" {
  storage_encrypted = false
}
"#;
        let json = r#"{
  "resource": {
    "aws_docdb_cluster": {
      "omitted": {"snapshot_identifier": null},
      "disabled": {"storage_encrypted": false},
      "snapshot": {"snapshot_identifier": "${var.snapshot}", "storage_encrypted": false},
      "global": {"global_cluster_identifier": "reader", "storage_encrypted": false},
      "unknown": {"storage_encrypted": "${var.encrypted}"},
      "restore": {"restore_to_point_in_time": [{"source_cluster_identifier": "original"}]}
    }
  }
}
"#;
        let paths = ["docdb.tf".to_owned(), "docdb.tf.json".to_owned()];
        std::fs::write(directory.path().join(&paths[0]), hcl).unwrap();
        std::fs::write(directory.path().join(&paths[1]), json).unwrap();
        let review = run(directory.path(), &paths, |aspect| aspect == "security").unwrap();
        assert!(review.coverage.is_empty(), "{:?}", review.coverage);
        let actual = review
            .findings
            .iter()
            .filter(|finding| {
                finding.source.rule_id.as_deref() == Some(DOCDB_STORAGE_ENCRYPTION_DISABLED.id)
            })
            .map(|finding| {
                (
                    finding.location.path.as_str(),
                    finding.location.range.start_line,
                )
            })
            .collect::<Vec<_>>();
        let mut expected = hcl
            .lines()
            .enumerate()
            .filter(|(_, line)| line.ends_with("# expected"))
            .map(|(index, _)| ("docdb.tf", index as u32 + 1))
            .collect::<Vec<_>>();
        expected.extend([("docdb.tf.json", 4), ("docdb.tf.json", 5)]);
        assert_eq!(actual, expected);
    }

    #[test]
    fn gcp_dns_checks_explicit_public_zone_state_and_unique_signing_roles() {
        let directory = tempfile::tempdir().unwrap();
        let hcl = r#"resource "google_dns_managed_zone" "unsigned" {
  dnssec_config { state = "off" }
}
resource "google_dns_managed_zone" "transfer" {
  visibility = "public"
  dnssec_config {
    state = "transfer"
    default_key_specs {
      algorithm = "rsasha1"
      key_type = "zoneSigning"
    }
    default_key_specs {
      algorithm = "rsasha256"
      key_type = "keySigning"
    }
  }
}
resource "google_dns_managed_zone" "retained_state" {}
resource "google_dns_managed_zone" "private" {
  visibility = "private"
  dnssec_config { state = "off" }
}
resource "google_dns_managed_zone" "unknown_visibility" {
  visibility = var.visibility
  dnssec_config { state = "off" }
}
resource "google_dns_managed_zone" "duplicate_key" {
  dnssec_config {
    default_key_specs {
      algorithm = "rsasha1"
      key_type = "zoneSigning"
    }
    default_key_specs {
      algorithm = "rsasha256"
      key_type = "zoneSigning"
    }
  }
}
resource "google_dns_managed_zone" "dynamic_config" {
  dnssec_config { state = "off" }
  dynamic "dnssec_config" {
    for_each = var.config
    content { state = dnssec_config.value }
  }
}
resource "google_dns_managed_zone" "dynamic_role" {
  dnssec_config {
    default_key_specs {
      algorithm = "rsasha1"
      key_type = "zoneSigning"
    }
    default_key_specs {
      algorithm = "rsasha256"
      key_type = var.key_role
    }
  }
}
"#;
        let json = r#"{
  "resource": {"google_dns_managed_zone": {
    "unsigned": {
      "dnssec_config": {"state": "off"}
    },
    "signed": {
      "visibility": "public",
      "dnssec_config": [{
        "state": "on",
        "default_key_specs": [
          {"algorithm": "rsasha1", "key_type": "keySigning"},
          {"algorithm": "rsasha256", "key_type": "zoneSigning"}
        ]
      }]
    },
    "computed": {
      "dnssec_config": {"state": "${var.state}"}
    }
  }}
}
"#;
        let paths = ["dns.tf".to_owned(), "dns.tf.json".to_owned()];
        std::fs::write(directory.path().join(&paths[0]), hcl).unwrap();
        std::fs::write(directory.path().join(&paths[1]), json).unwrap();
        let review = run(directory.path(), &paths, |aspect| aspect == "security").unwrap();
        assert!(review.coverage.is_empty(), "{:?}", review.coverage);
        let actual: Vec<_> = review
            .findings
            .iter()
            .map(|finding| {
                (
                    finding.location.path.as_str(),
                    finding.location.range.start_line,
                    finding.source.rule_id.as_deref().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            actual,
            [
                ("dns.tf", 2, GCP_PUBLIC_DNS_ZONE_DISABLES_DNSSEC.id),
                ("dns.tf", 9, GCP_DNSSEC_CONFIGURES_RSASHA1.id),
                ("dns.tf.json", 4, GCP_PUBLIC_DNS_ZONE_DISABLES_DNSSEC.id),
                ("dns.tf.json", 11, GCP_DNSSEC_CONFIGURES_RSASHA1.id),
            ]
        );
    }

    #[test]
    fn gcp_redis_checks_default_scope_and_explicit_settings_independently() {
        let directory = tempfile::tempdir().unwrap();
        let hcl = r#"resource "google_redis_instance" "defaults" {
  memory_size_gb = 1
}
resource "google_redis_instance" "explicit" {
  auth_enabled = false
  transit_encryption_mode = "DISABLED"
}
resource "google_redis_instance" "enabled" {
  auth_enabled = true
  transit_encryption_mode = "SERVER_AUTHENTICATION"
}
resource "google_redis_instance" "dynamic" {
  auth_enabled = var.auth
  transit_encryption_mode = var.mode
}
resource "google_redis_instance" "duplicate" {
  auth_enabled = false
  auth_enabled = true
  transit_encryption_mode = "SERVER_AUTHENTICATION"
}
resource "google_redis_cluster" "other_resource" {
  transit_encryption_mode = "DISABLED"
}
"#;
        let json = r#"{
  "resource": {
    "google_redis_instance": {
      "nulls": {
        "auth_enabled": null,
        "transit_encryption_mode": null
      }
    }
  }
}
"#;
        let paths = ["redis.tf".to_owned(), "redis.tf.json".to_owned()];
        std::fs::write(directory.path().join(&paths[0]), hcl).unwrap();
        std::fs::write(directory.path().join(&paths[1]), json).unwrap();
        let review = run(directory.path(), &paths, |aspect| aspect == "security").unwrap();
        assert!(review.coverage.is_empty(), "{:?}", review.coverage);
        let actual: Vec<_> = review
            .findings
            .iter()
            .map(|finding| {
                (
                    finding.location.path.as_str(),
                    finding.location.range.start_line,
                    finding.source.rule_id.as_deref().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            actual,
            [
                ("redis.tf", 1, GCP_REDIS_AUTH_DISABLED.id),
                ("redis.tf", 1, GCP_REDIS_CLIENT_TLS_DISABLED.id),
                ("redis.tf", 5, GCP_REDIS_AUTH_DISABLED.id),
                ("redis.tf", 6, GCP_REDIS_CLIENT_TLS_DISABLED.id),
                ("redis.tf.json", 5, GCP_REDIS_AUTH_DISABLED.id),
                ("redis.tf.json", 6, GCP_REDIS_CLIENT_TLS_DISABLED.id),
            ]
        );
    }

    #[test]
    fn database_checks_require_explicit_supported_resource_settings() {
        let directory = tempfile::tempdir().unwrap();
        let hcl = r#"resource "aws_db_instance" "zero" {
  backup_retention_period = 0 # report
}
resource "aws_db_instance" "defaulted" {
}
resource "aws_db_instance" "dynamic" {
  backup_retention_period = var.days
}
resource "aws_rds_cluster" "cluster" {
  backup_retention_period = 0
}
resource "aws_db_instance" "aurora" {
  engine = "aurora-postgresql"
  backup_retention_period = 0
}
resource "aws_db_instance" "custom_oracle" {
  engine = "custom-oracle-ee"
  backup_retention_period = 0
}
resource "aws_db_instance" "unknown_engine" {
  engine = var.engine
  backup_retention_period = 0
}
resource "google_sql_database_instance" "mysql" {
  database_version = "MYSQL_8_0"
  settings {
    database_flags {
      name = "local_infile"
      value = "on" # report
    }
  }
}
resource "google_sql_database_instance" "postgres" {
  database_version = "POSTGRES_16"
  settings {
    database_flags {
      name = "local_infile"
      value = "on"
    }
  }
}
resource "google_sql_database_instance" "invalid_mysql_version" {
  database_version = "MYSQL_unknown"
  settings {
    database_flags {
      name = "local_infile"
      value = "on"
    }
  }
}
resource "google_sql_database_instance" "off" {
  database_version = "MYSQL_8_0"
  settings {
    database_flags {
      name = "local_infile"
      value = "off"
    }
  }
}
resource "google_sql_database_instance" "duplicate" {
  database_version = "MYSQL_8_0"
  settings {
    database_flags {
      name = "local_infile"
      value = "on"
    }
    database_flags {
      name = "local_infile"
      value = "off"
    }
  }
}
"#;
        let json = r#"{
  "resource": {
    "aws_db_instance": {
      "test": {
        "backup_retention_period": "0"
      }
    },
    "google_sql_database_instance": {
      "test": {
        "database_version": "MYSQL_8_4",
        "settings": [{
          "database_flags": [{
            "name": "local_infile",
            "value": "on"
          }]
        }]
      }
    }
  }
}
"#;
        let paths = ["db.tf".to_owned(), "db.tf.json".to_owned()];
        std::fs::write(directory.path().join(&paths[0]), hcl).unwrap();
        std::fs::write(directory.path().join(&paths[1]), json).unwrap();
        let review = run(directory.path(), &paths, |aspect| aspect == "security").unwrap();
        assert!(review.coverage.is_empty(), "{:?}", review.coverage);
        let actual: Vec<_> = review
            .findings
            .iter()
            .map(|finding| {
                (
                    finding.location.path.as_str(),
                    finding.location.range.start_line,
                    finding.source.rule_id.as_deref().unwrap(),
                )
            })
            .collect();
        let anchors: Vec<_> = hcl
            .lines()
            .enumerate()
            .filter_map(|(index, line)| line.ends_with("# report").then_some(index as u32 + 1))
            .collect();
        assert_eq!(
            actual,
            [
                (
                    "db.tf",
                    anchors[0],
                    RDS_INSTANCE_AUTOMATED_BACKUPS_DISABLED.id
                ),
                (
                    "db.tf",
                    anchors[1],
                    GCP_CLOUD_SQL_MYSQL_LOCAL_INFILE_ENABLED.id
                ),
                ("db.tf.json", 5, RDS_INSTANCE_AUTOMATED_BACKUPS_DISABLED.id),
                (
                    "db.tf.json",
                    14,
                    GCP_CLOUD_SQL_MYSQL_LOCAL_INFILE_ENABLED.id
                ),
            ]
        );
    }

    #[test]
    fn gcp_instance_metadata_reports_only_proven_security_overrides() {
        let directory = tempfile::tempdir().unwrap();
        let hcl = r#"resource "google_compute_instance" "direct" {
  metadata = {
    "enable-oslogin" = "No" # os-login
    serial-port-enable = true # serial
  }
}
resource "google_compute_instance" "ignored" {
  metadata = {
    enable-oslogin = true
    serial-port-enable = "FALSE"
  }
}
resource "google_compute_instance" "duplicate" {
  metadata = { enable-oslogin = false, "enable-oslogin" = true }
}
resource "google_compute_instance" "dynamic" {
  metadata = { enable-oslogin = var.os_login, serial-port-enable = var.serial }
}
resource "google_compute_instance" "computed_key" {
  metadata = { (var.key) = true, enable-oslogin = false }
}
resource "google_compute_project_metadata" "project" {
  metadata = { enable-oslogin = false, serial-port-enable = true }
}
"#;
        let json = r#"{
  "resource": {
    "google_compute_instance": {
      "vm": {
        "metadata": {
          "enable-oslogin": 0,
          "serial-port-enable": "YeS"
        }
      }
    }
  }
}
"#;
        let paths = ["instance.tf".to_owned(), "instance.tf.json".to_owned()];
        std::fs::write(directory.path().join(&paths[0]), hcl).unwrap();
        std::fs::write(directory.path().join(&paths[1]), json).unwrap();
        let review = run(directory.path(), &paths, |aspect| aspect == "security").unwrap();
        assert!(review.coverage.is_empty(), "{:?}", review.coverage);
        let actual: Vec<_> = review
            .findings
            .iter()
            .map(|finding| {
                (
                    finding.location.path.as_str(),
                    finding.location.range.start_line,
                    finding.source.rule_id.as_deref().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            actual,
            [
                ("instance.tf", 3, GCP_INSTANCE_OS_LOGIN_DISABLED.id),
                ("instance.tf", 4, GCP_INSTANCE_SERIAL_CONSOLE_ENABLED.id),
                ("instance.tf.json", 6, GCP_INSTANCE_OS_LOGIN_DISABLED.id),
                (
                    "instance.tf.json",
                    7,
                    GCP_INSTANCE_SERIAL_CONSOLE_ENABLED.id
                ),
            ]
        );
        assert!(
            run(directory.path(), &paths, |aspect| aspect == "correctness")
                .unwrap()
                .findings
                .is_empty()
        );
    }

    #[test]
    fn lambda_checks_resolved_hcl_fields_and_environment_keys() {
        let directory = tempfile::tempdir().unwrap();
        let source = r#"resource "aws_lambda_function" "image" {
  package_type = ("Image")
  handler = "app.handler" # finding handler
  runtime = "python3.13" # finding runtime
  environment {
    variables = {
      AWS_REGION = var.region # finding AWS_REGION
      "AWS_SESSION_TOKEN" = "internal-fixture-value" # finding AWS_SESSION_TOKEN
      "AWS_LAMBDA_METADATA_TOKEN" = var.token # finding AWS_LAMBDA_METADATA_TOKEN
      PATH = "/usr/bin"
      AWS_REGION_FOR_WORKER = var.region
      (AWS_DEFAULT_REGION) = var.region
      ("AWS_LAMBDA_FUNCTION_NAME") = var.name # finding AWS_LAMBDA_FUNCTION_NAME
      (var.extra_name) = "demo"
    }
  }
  tags = { AWS_REGION = "tag" }
}
resource "aws_lambda_function" "zip" {
  package_type = "Zip"
  handler = "app.handler"
  runtime = "python3.13"
  environment { variables = var.environment }
}
resource "aws_lambda_function" "unknown" {
  package_type = var.package_type
  handler = "app.handler"
  environment { variables = merge(var.environment, {}) }
}
resource "aws_lambda_function" "unset" {
  package_type = "Image"
  handler = null
  runtime = var.runtime
}
resource "other_service" "example" {
  package_type = "Image"
  handler = "app.handler"
  environment { variables = { AWS_REGION = var.region } }
}"#;
        std::fs::write(directory.path().join("lambda.tf"), source).unwrap();
        let review = run(directory.path(), &["lambda.tf".into()], |_| true).unwrap();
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
        assert_eq!(
            review.findings[0].related_locations.as_ref().unwrap()[0]
                .range
                .start_line,
            2
        );
        assert!(!serde_json::to_string(&review.findings)
            .unwrap()
            .contains("internal-fixture-value"));
    }

    #[test]
    fn lambda_checks_terraform_json_and_nested_block_arrays() {
        let directory = tempfile::tempdir().unwrap();
        let source = r#"{
  "resource": {
    "aws_lambda_function": {
      "image": {
        "package_type": "Image",
        "handler": "app.handler",
        "runtime": null,
        "environment": [{
          "variables": {
            "AWS_REGION": "${var.region}",
            "AWS_LAMBDA_MAX_CONCURRENCY": "5",
            "LOG_LEVEL": "info"
          }
        }]
      },
      "template": {
        "package_type": "${var.package_type}",
        "handler": "app.handler"
      }
    },
    "other_service": {
      "image": { "package_type": "Image", "handler": "example" }
    }
  }
}"#;
        std::fs::write(directory.path().join("lambda.tf.json"), source).unwrap();
        std::fs::write(directory.path().join("data.json"), source).unwrap();
        let review = run(
            directory.path(),
            &["lambda.tf.json".into(), "data.json".into()],
            |_| true,
        )
        .unwrap();
        assert!(review.coverage.is_empty(), "{:?}", review.coverage);
        let found: Vec<_> = review
            .findings
            .iter()
            .map(|finding| {
                (
                    finding.location.path.as_str(),
                    finding.location.range.start_line,
                    finding.location.snippet.as_str(),
                )
            })
            .collect();
        assert_eq!(
            found,
            [
                ("lambda.tf.json", 6, "handler"),
                ("lambda.tf.json", 10, "AWS_REGION"),
                ("lambda.tf.json", 11, "AWS_LAMBDA_MAX_CONCURRENCY"),
            ]
        );
    }

    #[test]
    fn aws_security_checks_literal_settings_and_respects_aspect_selection() {
        let directory = tempfile::tempdir().unwrap();
        let source = r#"resource "aws_launch_template" "optional" {
  metadata_options {
    http_endpoint = var.metadata_endpoint
    http_tokens = ("optional") # finding terraform-aws-ec2-optional-imds-token
  }
}
resource "aws_launch_template" "edge" {
  metadata_options {
    http_endpoint = "disabled"
    http_tokens = "optional"
  }
}
resource "aws_launch_template" "inherited" {
  metadata_options { http_endpoint = "enabled" }
}
resource "aws_launch_template" "parametrized" {
  metadata_options { http_tokens = var.tokens }
}
resource "aws_api_gateway_domain_name" "rest" {
  security_policy = "TLS_1_0" # finding terraform-aws-api-gateway-legacy-tls
}
resource "aws_api_gateway_domain_name" "enhanced" {
  security_policy = "SecurityPolicy_TLS13_1_3_2025_09"
}
resource "aws_api_gateway_domain_name" "unknown" {
  security_policy = var.policy
}
resource "aws_apigatewayv2_domain_name" "http" {
  domain_name_configuration {}
}
resource "aws_cloudfront_distribution" "default_certificate" {
  viewer_certificate {
    cloudfront_default_certificate = (true) # finding terraform-aws-cloudfront-legacy-viewer-tls
    minimum_protocol_version = "TLSv1.2_2021"
  }
}
resource "aws_cloudfront_distribution" "legacy" {
  viewer_certificate {
    acm_certificate_arn = var.certificate
    minimum_protocol_version = "TLSv1.1_2016" # finding terraform-aws-cloudfront-legacy-viewer-tls
  }
}
resource "aws_cloudfront_distribution" "omitted" {
  viewer_certificate { acm_certificate_arn = var.certificate } # finding terraform-aws-cloudfront-legacy-viewer-tls
}
resource "aws_cloudfront_distribution" "modern" {
  viewer_certificate {
    acm_certificate_arn = var.certificate
    minimum_protocol_version = "TLSv1.3_2025"
  }
}
resource "aws_cloudfront_distribution" "unknown" {
  viewer_certificate {
    acm_certificate_arn = var.certificate
    minimum_protocol_version = var.policy
  }
}
resource "aws_lambda_function" "image" {
  package_type = "Image"
  handler = "app.handler"
}"#;
        std::fs::write(directory.path().join("infra.tf"), source).unwrap();
        let paths = ["infra.tf".into()];
        let security = run(directory.path(), &paths, |category| category == "security").unwrap();
        assert!(security.coverage.is_empty(), "{:?}", security.coverage);
        let expected: Vec<_> = source
            .lines()
            .enumerate()
            .filter_map(|(line, text)| Some((line as u32 + 1, text.split_once("# finding ")?.1)))
            .collect();
        let found: Vec<_> = security
            .findings
            .iter()
            .map(|finding| {
                (
                    finding.location.range.start_line,
                    finding.source.rule_id.as_deref().unwrap(),
                )
            })
            .collect();
        assert_eq!(found, expected);
        let correctness = run(directory.path(), &paths, |category| {
            category == "correctness"
        })
        .unwrap();
        let [finding] = correctness.findings.as_slice() else {
            panic!("expected one Lambda correctness finding");
        };
        assert_eq!(
            finding.source.rule_id.as_deref(),
            Some(LAMBDA_IMAGE_FIELDS.id)
        );
    }

    #[test]
    fn aws_security_checks_terraform_json_nested_blocks() {
        let directory = tempfile::tempdir().unwrap();
        let source = r#"{
  "resource": {
    "aws_launch_template": {
      "optional": { "metadata_options": [{ "http_tokens": "optional" }] },
      "required": { "metadata_options": { "http_tokens": "required" } }
    },
    "aws_api_gateway_domain_name": {
      "legacy": { "security_policy": "TLS_1_0" },
      "unknown": { "security_policy": "${var.policy}" }
    },
    "aws_cloudfront_distribution": {
      "default": { "viewer_certificate": [{ "cloudfront_default_certificate": true }] },
      "custom": { "viewer_certificate": { "minimum_protocol_version": "TLSv1.2_2025" } }
    }
  }
}"#;
        std::fs::write(directory.path().join("infra.tf.json"), source).unwrap();
        let review = run(directory.path(), &["infra.tf.json".into()], |_| true).unwrap();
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
                (4, EC2_OPTIONAL_IMDS_TOKEN.id),
                (8, API_GATEWAY_LEGACY_TLS.id),
                (12, CLOUDFRONT_LEGACY_TLS.id),
            ]
        );
    }

    #[test]
    fn invalid_terraform_inputs_report_incomplete_coverage() {
        let directory = tempfile::tempdir().unwrap();
        for (name, source) in [
            (
                "broken.tf",
                "resource \"aws_lambda_function\" \"bad\" {\n  package_type = ",
            ),
            (
                "broken.tf.json",
                "{ \"resource\": /* Terraform JSON has no comments */ {} }",
            ),
        ] {
            std::fs::write(directory.path().join(name), source).unwrap();
        }
        let review = run(
            directory.path(),
            &[
                "broken.tf".into(),
                "broken.tf.json".into(),
                "deleted.tf".into(),
            ],
            |_| true,
        )
        .unwrap();
        assert!(review.findings.is_empty());
        let coverage: Vec<_> = review
            .coverage
            .iter()
            .map(|issue| (issue.path.as_deref(), issue.reason.as_str()))
            .collect();
        assert_eq!(
            coverage,
            [
                (Some("broken.tf"), "parse_failed"),
                (Some("broken.tf.json"), "parse_failed"),
            ]
        );
    }
}
