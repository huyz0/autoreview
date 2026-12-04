use autoreview_schema::{
    artifact_config::{
        AppServiceLoggingChannel, AwsAthenaResultCheck, AwsNetworkAclCheck, AwsNetworkCheck, AwsServiceCheck, AzureAppServiceCheck, AzureDeploymentCheck,
        AzureFlexibleDatabaseCheck, AzureKeyVaultCheck, AzurePerimeterCheck, AzureSecurityNotificationCheck, GcpComputeCheck, GcpIamCheck,
        GcpServiceConfigurationCheck, GcpStorageProtectionCheck, GkeOperationCheck,
        TerraformCheckScope, TerraformExecProvisioner, TerraformPolicies, TerraformResourcePolicyScope,
    },
    AgentFinding, AnalysisCoverageIssue,
};
use std::collections::BTreeSet;

use globset::GlobSet;
use tree_sitter::Node;

use super::super::artifact_policy::match_policy_paths as matcher;
use super::aws_auto_scaling_tags::TagPolicies;

use super::{
    app_service_policy, aws_encryption, aws_network_policy, aws_service_policy, azure_deployment_policy, azure_key_vault_policy,
    azure_security_notifications, cloud_sql_flag_policy::PostgresFlagPolicies, exec_provisioners, gcp_compute_policy,
    gcp_iam, gcp_service_configuration, gcp_storage_protection, gke_operations_policy,
    resource_finding,
    syntax::{Resource, Source},
    Rule, TOOL,
};

pub(in crate::analyzers) const AWS_RDS_MULTI_AZ: Rule = Rule {
    id: "terraform-aws-rds-multi-az-required",
    category: "security",
    subcategory: "data-protection.availability",
    tool: TOOL,
    title: "Repository policy requires Multi-AZ for this RDS instance",
    reference: "https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/db_instance#multi_az",
    enabled_by: "artifactChecks.terraformPolicies.awsRdsMultiAz",
};

pub(in crate::analyzers) const AWS_LOAD_BALANCER_DELETION_PROTECTION: Rule = Rule {
    id: "terraform-aws-load-balancer-deletion-protection-required",
    title: "Repository policy requires deletion protection for this AWS load balancer",
    reference: "https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/lb#enable_deletion_protection",
    enabled_by: "artifactChecks.terraformPolicies.awsLoadBalancerDeletionProtection",
    ..AWS_RDS_MULTI_AZ
};

pub(in crate::analyzers) const GCP_BUCKET_VERSIONING: Rule = Rule {
    id: "terraform-gcp-storage-bucket-versioning-required",
    subcategory: "data-protection.recovery",
    title: "Repository policy requires versioning for this Cloud Storage bucket",
    reference: "https://registry.terraform.io/providers/hashicorp/google/latest/docs/resources/storage_bucket#versioning",
    enabled_by: "artifactChecks.terraformPolicies.gcpStorageVersioning",
    ..AWS_RDS_MULTI_AZ
};

pub(in crate::analyzers) const AZURE_DEFENDER_STANDARD_PRICING: Rule = Rule {
    id: "terraform-azure-defender-standard-pricing-required",
    subcategory: "configuration.cloud-policy",
    title: "Repository policy requires Standard pricing for this Azure Defender plan",
    reference: "https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/security_center_subscription_pricing",
    enabled_by: "artifactChecks.terraformPolicies.azureDefenderStandardPricing",
    ..AWS_RDS_MULTI_AZ
};

pub(in crate::analyzers) const EXPLICIT_ENCRYPTION_KEY: Rule = Rule {
    id: "terraform-explicit-encryption-key-required",
    subcategory: "data-protection.encryption",
    title: "Repository policy requires an explicit encryption key reference",
    reference: "https://developer.hashicorp.com/terraform/language/expressions/references",
    enabled_by: "artifactChecks.terraformPolicies.explicitEncryptionKeys",
    ..AWS_RDS_MULTI_AZ
};

pub(in crate::analyzers) const DATABASE_BACKUPS: Rule = Rule {
    id: "terraform-database-backup-policy",
    subcategory: "data-protection.recovery",
    title: "Repository policy requires database backups",
    reference: "https://registry.terraform.io/providers/hashicorp/google/latest/docs/resources/sql_database_instance#backup_configuration",
    enabled_by: "artifactChecks.terraformPolicies.databaseBackups",
    ..AWS_RDS_MULTI_AZ
};

pub(in crate::analyzers) const GCP_LOGGING: Rule = Rule {
    id: "terraform-gcp-logging-policy",
    subcategory: "cloud.audit-logging",
    title: "Repository policy requires Google Cloud logging configuration",
    reference: "https://docs.cloud.google.com/logging/docs",
    enabled_by: "artifactChecks.terraformPolicies.gcpLogging",
    ..AWS_RDS_MULTI_AZ
};

pub(in crate::analyzers) const AZURE_OBSOLETE_TLS_MINIMUM: Rule = Rule {
    id: "terraform-azure-obsolete-tls-minimum",
    subcategory: "transport.tls",
    title: "Azure resource requests an obsolete TLS minimum",
    reference: "https://learn.microsoft.com/en-us/azure/storage/common/transport-layer-security-configure-minimum-version",
    enabled_by: "Terraform Azure SQL servers and Azure Storage accounts",
    ..AWS_RDS_MULTI_AZ
};

pub(in crate::analyzers) const AZURE_EXPLICIT_TLS_MINIMUM: Rule = Rule {
    id: "terraform-azure-explicit-tls-minimum-required",
    title: "Repository policy requires an explicit TLS minimum",
    enabled_by: "artifactChecks.terraformPolicies.azureExplicitMinimumTls",
    ..AZURE_OBSOLETE_TLS_MINIMUM
};

pub(in crate::analyzers) const AZURE_PRIVATE_ENDPOINTS: Rule = Rule {
    id: "terraform-azure-private-endpoint-policy",
    subcategory: "access-control.network",
    title: "Repository policy requires the Azure public endpoint to be disabled",
    reference: "https://learn.microsoft.com/en-us/azure/private-link/private-endpoint-overview",
    enabled_by: "artifactChecks.terraformPolicies.azurePrivateEndpoints",
    ..AWS_RDS_MULTI_AZ
};

pub(in crate::analyzers) const AZURE_APP_SERVICE_LOGGING: Rule = Rule {
    id: "terraform-azure-app-service-logging-policy",
    subcategory: "cloud.audit-logging",
    title: "Repository policy requires an Azure App Service logging channel",
    reference: "https://learn.microsoft.com/en-us/azure/app-service/troubleshoot-diagnostic-logs",
    enabled_by: "artifactChecks.terraformPolicies.azureAppServiceLogging",
    ..AWS_RDS_MULTI_AZ
};

struct ResourceScope {
    paths: GlobSet,
    resource_types: Vec<String>,
}

impl ResourceScope {
    fn compile(
        scopes: &[TerraformResourcePolicyScope],
        rule: &Rule,
        coverage: &mut Vec<AnalysisCoverageIssue>,
    ) -> Vec<Self> {
        scopes
            .iter()
            .map(|scope| Self {
                paths: matcher(&scope.paths, rule, coverage),
                resource_types: scope.resource_types.clone(),
            })
            .collect()
    }

    fn matches(&self, path: &str, target: Option<&str>) -> bool {
        self.paths.is_match(path) && self.matches_type(target)
    }

    fn matches_type(&self, target: Option<&str>) -> bool {
        self.resource_types.is_empty()
            || target.is_some_and(|target| self.resource_types.iter().any(|item| item == target))
    }
}

struct ScopedChecks<T>(Vec<(ResourceScope, Vec<T>)>);

impl<T> Default for ScopedChecks<T> {
    fn default() -> Self {
        Self(Vec::new())
    }
}

impl<T: Copy + Ord> ScopedChecks<T> {
    fn compile(scopes: &[TerraformCheckScope<T>], rule: &Rule, coverage: &mut Vec<AnalysisCoverageIssue>) -> Self {
        Self(scopes.iter().map(|scope| {
            (
                ResourceScope {
                    paths: matcher(&scope.paths, rule, coverage),
                    resource_types: scope.resource_types.clone(),
                },
                scope.checks.clone(),
            )
        }).collect())
    }

    fn selected(&self, path: &str, kind: &str) -> BTreeSet<T> {
        self.0.iter().filter(|(scope, _)| scope.matches(path, Some(kind)))
            .flat_map(|(_, checks)| checks.iter().copied()).collect()
    }

    fn compile_per_rule(
        scopes: &[TerraformCheckScope<T>],
        rule_for: impl Fn(T) -> &'static Rule,
        coverage: &mut Vec<AnalysisCoverageIssue>,
    ) -> Self {
        let mut compiled = Vec::new();
        for scope in scopes {
            for check in scope.checks.iter().copied().collect::<BTreeSet<_>>() {
                compiled.push((
                    ResourceScope {
                        paths: matcher(&scope.paths, rule_for(check), coverage),
                        resource_types: scope.resource_types.clone(),
                    },
                    vec![check],
                ));
            }
        }
        Self(compiled)
    }
}

#[derive(Default)]
pub(super) struct Policies {
    rds_multi_az: GlobSet,
    aws_auto_scaling_tags: TagPolicies,
    exec_provisioners: ScopedChecks<TerraformExecProvisioner>,
    aws_s3_object_lock: Vec<ResourceScope>,
    load_balancer_deletion_protection: GlobSet,
    gcp_bucket_versioning: GlobSet,
    azure_defender_pricing: Vec<ResourceScope>,
    gcp_postgres_flags: PostgresFlagPolicies,
    explicit_encryption_keys: Vec<ResourceScope>,
    database_backups: Vec<ResourceScope>,
    aws_athena_result_requirements: ScopedChecks<AwsAthenaResultCheck>,
    gcp_logging: Vec<ResourceScope>,
    azure_explicit_minimum_tls: Vec<ResourceScope>,
    azure_private_endpoints: Vec<ResourceScope>,
    azure_storage_trusted_service_bypass: Vec<ResourceScope>,
    azure_storage_queue_logging: Vec<ResourceScope>,
    azure_app_service_logging: Vec<(ResourceScope, Vec<AppServiceLoggingChannel>)>,
    azure_app_service_requirements: ScopedChecks<AzureAppServiceCheck>,
    gcp_gke_operations: ScopedChecks<GkeOperationCheck>,
    gcp_iam: ScopedChecks<GcpIamCheck>,
    gcp_compute_requirements: ScopedChecks<GcpComputeCheck>,
    gcp_service_configuration: ScopedChecks<GcpServiceConfigurationCheck>,
    gcp_storage_protection: ScopedChecks<GcpStorageProtectionCheck>,
    aws_service_requirements: ScopedChecks<AwsServiceCheck>,
    aws_network_requirements: ScopedChecks<AwsNetworkCheck>,
    aws_network_acl_requirements: ScopedChecks<AwsNetworkAclCheck>,
    azure_flexible_database_settings: ScopedChecks<AzureFlexibleDatabaseCheck>,
    azure_deployment_requirements: ScopedChecks<AzureDeploymentCheck>,
    azure_perimeter_requirements: ScopedChecks<AzurePerimeterCheck>,
    azure_security_notifications: ScopedChecks<AzureSecurityNotificationCheck>,
    azure_key_vault_requirements: ScopedChecks<AzureKeyVaultCheck>,
}

impl Policies {
    pub(super) fn compile(
        config: &TerraformPolicies,
        coverage: &mut Vec<AnalysisCoverageIssue>,
    ) -> Self {
        Self {
            rds_multi_az: matcher(&config.aws_rds_multi_az, &AWS_RDS_MULTI_AZ, coverage),
            aws_auto_scaling_tags: TagPolicies::compile(&config.aws_auto_scaling_required_tags, coverage),
            exec_provisioners: ScopedChecks::compile(&config.exec_provisioners, &exec_provisioners::RULE, coverage),
            load_balancer_deletion_protection: matcher(
                &config.aws_load_balancer_deletion_protection,
                &AWS_LOAD_BALANCER_DELETION_PROTECTION,
                coverage,
            ),
            gcp_bucket_versioning: matcher(
                &config.gcp_storage_versioning,
                &GCP_BUCKET_VERSIONING,
                coverage,
            ),
            azure_defender_pricing: ResourceScope::compile(
                &config.azure_defender_standard_pricing,
                &AZURE_DEFENDER_STANDARD_PRICING,
                coverage,
            ),
            azure_storage_trusted_service_bypass: ResourceScope::compile(
                &config.azure_storage_trusted_service_bypass,
                &super::azure_storage_bypass::RULE,
                coverage,
            ),
            azure_storage_queue_logging: ResourceScope::compile(
                &config.azure_storage_queue_logging,
                &super::azure_queue_logging::RULE,
                coverage,
            ),
            aws_s3_object_lock: ResourceScope::compile(
                &config.aws_s3_object_lock,
                &super::aws_s3_object_lock::RULE,
                coverage,
            ),
            explicit_encryption_keys: ResourceScope::compile(
                &config.explicit_encryption_keys,
                &EXPLICIT_ENCRYPTION_KEY,
                coverage,
            ),
            database_backups: ResourceScope::compile(
                &config.database_backups,
                &DATABASE_BACKUPS,
                coverage,
            ),
            aws_athena_result_requirements: ScopedChecks::compile(
                &config.aws_athena_result_requirements,
                &aws_encryption::ATHENA_RESULT_REQUIREMENTS,
                coverage,
            ),
            gcp_logging: ResourceScope::compile(&config.gcp_logging, &GCP_LOGGING, coverage),
            azure_explicit_minimum_tls: ResourceScope::compile(
                &config.azure_explicit_minimum_tls,
                &AZURE_EXPLICIT_TLS_MINIMUM,
                coverage,
            ),
            azure_private_endpoints: ResourceScope::compile(
                &config.azure_private_endpoints,
                &AZURE_PRIVATE_ENDPOINTS,
                coverage,
            ),
            azure_app_service_logging: config
                .azure_app_service_logging
                .iter()
                .map(|scope| {
                    (
                        ResourceScope {
                            paths: matcher(&scope.paths, &AZURE_APP_SERVICE_LOGGING, coverage),
                            resource_types: scope.resource_types.clone(),
                        },
                        scope.channels.clone(),
                    )
                })
                .collect(),
            azure_app_service_requirements: ScopedChecks::compile(&config.azure_app_service_requirements, &app_service_policy::RULE, coverage),
            gcp_gke_operations: ScopedChecks::compile(&config.gcp_gke_operations, &gke_operations_policy::RULE, coverage),
            gcp_iam: ScopedChecks::compile(&config.gcp_iam, &gcp_iam::GCP_IAM_POLICY, coverage),
            gcp_compute_requirements: ScopedChecks::compile(
                &config.gcp_compute_requirements, &gcp_compute_policy::RULE, coverage,
            ),
            gcp_service_configuration: ScopedChecks::compile(
                &config.gcp_service_configuration,
                &gcp_service_configuration::RULE,
                coverage,
            ),
            gcp_storage_protection: ScopedChecks::compile(
                &config.gcp_storage_protection,
                &gcp_storage_protection::RULE,
                coverage,
            ),
            aws_service_requirements: ScopedChecks::compile(&config.aws_service_requirements, &aws_service_policy::RULE, coverage),
            aws_network_requirements: ScopedChecks::compile(
                &config.aws_network_requirements,
                &aws_network_policy::RULE,
                coverage,
            ),
            aws_network_acl_requirements: ScopedChecks::compile_per_rule(
                &config.aws_network_acl_requirements,
                |check| match check {
                    AwsNetworkAclCheck::NoEffectiveAllProtocols => &super::aws_network_acl::ALL_PROTOCOLS,
                    AwsNetworkAclCheck::NoWorldSensitiveIngress => &super::aws_network_acl::WORLD_INGRESS,
                },
                coverage,
            ),
            azure_flexible_database_settings: ScopedChecks::compile(
                &config.azure_flexible_database_settings,
                &super::azure_flexible_database::RULE,
                coverage,
            ),
            azure_deployment_requirements: ScopedChecks::compile(
                &config.azure_deployment_requirements,
                &azure_deployment_policy::RULE,
                coverage,
            ),
            azure_perimeter_requirements: ScopedChecks::compile_per_rule(
                &config.azure_perimeter_requirements,
                |check| match check {
                    AzurePerimeterCheck::ApplicationGatewayWaf => &super::azure_gateway_waf::RULE,
                    AzurePerimeterCheck::FrontDoorWafAssociation => &super::azure_frontdoor_waf::RULE,
                },
                coverage,
            ),
            azure_security_notifications: ScopedChecks::compile(
                &config.azure_security_notifications,
                &azure_security_notifications::RULE,
                coverage,
            ),
            azure_key_vault_requirements: ScopedChecks::compile(
                &config.azure_key_vault_requirements,
                &azure_key_vault_policy::RULE,
                coverage,
            ),
            gcp_postgres_flags: PostgresFlagPolicies::compile(
                &config.gcp_postgres_database_flags,
                coverage,
            ),
        }
    }

    pub(super) fn for_path(&self, path: &str) -> ActivePolicies<'_> {
        ActivePolicies {
            rds_multi_az: self.rds_multi_az.is_match(path),
            aws_auto_scaling_tags: &self.aws_auto_scaling_tags,
            exec_provisioners: &self.exec_provisioners,
            load_balancer_deletion_protection: self
                .load_balancer_deletion_protection
                .is_match(path),
            gcp_bucket_versioning: self.gcp_bucket_versioning.is_match(path),
            azure_defender_pricing: &self.azure_defender_pricing,
            gcp_postgres_flags: &self.gcp_postgres_flags,
            explicit_encryption_keys: &self.explicit_encryption_keys,
            database_backups: &self.database_backups,
            aws_athena_result_requirements: &self.aws_athena_result_requirements,
            gcp_logging: &self.gcp_logging,
            azure_explicit_minimum_tls: &self.azure_explicit_minimum_tls,
            azure_private_endpoints: &self.azure_private_endpoints,
            azure_app_service_logging: &self.azure_app_service_logging,
            azure_app_service_requirements: &self.azure_app_service_requirements,
            gcp_gke_operations: &self.gcp_gke_operations,
            gcp_iam: &self.gcp_iam,
            gcp_compute_requirements: &self.gcp_compute_requirements,
            gcp_service_configuration: &self.gcp_service_configuration,
            gcp_storage_protection: &self.gcp_storage_protection,
            aws_service_requirements: &self.aws_service_requirements,
            aws_network_requirements: &self.aws_network_requirements,
            azure_deployment_requirements: &self.azure_deployment_requirements,
            azure_security_notifications: &self.azure_security_notifications,
            azure_key_vault_requirements: &self.azure_key_vault_requirements,
        }
    }

    pub(super) fn has_aws_acl_checks(&self) -> bool {
        !self.aws_network_acl_requirements.0.is_empty()
    }

    pub(super) fn aws_acl_checks(&self, path: &str, kind: &str) -> BTreeSet<AwsNetworkAclCheck> {
        self.aws_network_acl_requirements.selected(path, kind)
    }

    pub(super) fn has_aws_s3_object_lock_checks(&self) -> bool {
        !self.aws_s3_object_lock.is_empty()
    }

    pub(super) fn requires_aws_s3_object_lock(&self, path: &str, kind: &str) -> bool {
        kind == super::aws_bucket_owner::BUCKET
            && self.aws_s3_object_lock.iter().any(|scope| scope.matches(path, Some(kind)))
    }

    pub(super) fn has_azure_flexible_backup_checks(&self) -> bool {
        self.database_backups.iter().any(|scope| {
            scope.resource_types.is_empty()
                || scope.resource_types.iter().any(|kind| super::azure_flexible_backups::supports(kind))
        })
    }

    pub(super) fn requires_azure_flexible_backup(&self, path: &str, kind: &str) -> bool {
        self.database_backups.iter().any(|scope| scope.matches(path, Some(kind)))
    }

    pub(super) fn has_azure_database_checks(&self) -> bool {
        !self.azure_flexible_database_settings.0.is_empty()
    }

    pub(super) fn has_azure_perimeter_checks(&self) -> bool {
        !self.azure_perimeter_requirements.0.is_empty()
    }

    pub(super) fn has_azure_storage_bypass(&self) -> bool {
        !self.azure_storage_trusted_service_bypass.is_empty()
    }

    pub(super) fn requires_azure_storage_bypass(&self, path: &str, kind: &str) -> bool {
        kind == super::azure_storage_bypass::ACCOUNT
            && self.azure_storage_trusted_service_bypass.iter().any(|scope| scope.matches(path, Some(kind)))
    }

    pub(super) fn has_azure_batch_key_checks(&self) -> bool {
        self.explicit_encryption_keys
            .iter()
            .any(|scope| scope.matches_type(Some(super::azure_batch_key::ACCOUNT)))
    }

    pub(super) fn requires_azure_batch_key(&self, path: &str, kind: &str) -> bool {
        kind == super::azure_batch_key::ACCOUNT
            && self.explicit_encryption_keys.iter().any(|scope| scope.matches(path, Some(kind)))
    }

    pub(super) fn has_azure_queue_logging(&self) -> bool {
        !self.azure_storage_queue_logging.is_empty()
    }

    pub(super) fn requires_azure_queue_logging(&self, path: &str, kind: &str) -> bool {
        kind == super::azure_queue_logging::ACCOUNT
            && self.azure_storage_queue_logging.iter().any(|scope| scope.matches(path, Some(kind)))
    }

    pub(super) fn azure_perimeter_checks(&self, path: &str, kind: &str) -> BTreeSet<AzurePerimeterCheck> {
        self.azure_perimeter_requirements.selected(path, kind)
    }

    pub(super) fn azure_database_checks(&self, path: &str, kind: &str) -> BTreeSet<AzureFlexibleDatabaseCheck> {
        self.azure_flexible_database_settings.selected(path, kind)
    }

    pub(super) fn has_gcp_guest_checks(&self) -> bool {
        self.gcp_compute_requirements.0.iter().flat_map(|(_, checks)| checks).copied()
            .any(super::gcp_guest_policy::guest_check)
    }

    pub(super) fn gcp_guest_checks(&self, path: &str, kind: &str) -> BTreeSet<GcpComputeCheck> {
        self.gcp_compute_requirements.selected(path, kind).into_iter()
            .filter(|check| super::gcp_guest_policy::guest_check(*check)).collect()
    }
}

pub(super) struct ActivePolicies<'policy> {
    rds_multi_az: bool,
    aws_auto_scaling_tags: &'policy TagPolicies,
    exec_provisioners: &'policy ScopedChecks<TerraformExecProvisioner>,
    load_balancer_deletion_protection: bool,
    gcp_bucket_versioning: bool,
    azure_defender_pricing: &'policy [ResourceScope],
    gcp_postgres_flags: &'policy PostgresFlagPolicies,
    explicit_encryption_keys: &'policy [ResourceScope],
    database_backups: &'policy [ResourceScope],
    aws_athena_result_requirements: &'policy ScopedChecks<AwsAthenaResultCheck>,
    gcp_logging: &'policy [ResourceScope],
    azure_explicit_minimum_tls: &'policy [ResourceScope],
    azure_private_endpoints: &'policy [ResourceScope],
    azure_app_service_logging: &'policy [(ResourceScope, Vec<AppServiceLoggingChannel>)],
    azure_app_service_requirements: &'policy ScopedChecks<AzureAppServiceCheck>,
    gcp_gke_operations: &'policy ScopedChecks<GkeOperationCheck>,
    gcp_iam: &'policy ScopedChecks<GcpIamCheck>,
    gcp_compute_requirements: &'policy ScopedChecks<GcpComputeCheck>,
    gcp_service_configuration: &'policy ScopedChecks<GcpServiceConfigurationCheck>,
    gcp_storage_protection: &'policy ScopedChecks<GcpStorageProtectionCheck>,
    aws_service_requirements: &'policy ScopedChecks<AwsServiceCheck>,
    aws_network_requirements: &'policy ScopedChecks<AwsNetworkCheck>,
    azure_deployment_requirements: &'policy ScopedChecks<AzureDeploymentCheck>,
    azure_security_notifications: &'policy ScopedChecks<AzureSecurityNotificationCheck>,
    azure_key_vault_requirements: &'policy ScopedChecks<AzureKeyVaultCheck>,
}

impl ActivePolicies<'_> {
    pub(super) fn inspect_exec_provisioners(
        &self,
        path: &str,
        source: &Source<'_>,
        kind: &str,
        resource: &Resource<'_>,
        findings: &mut Vec<AgentFinding>,
    ) {
        let checks = self.exec_provisioners.selected(path, kind);
        if !checks.is_empty() {
            exec_provisioners::inspect(path, source, resource, &checks, findings);
        }
    }

    pub(super) fn inspect_service_requirements(
        &self,
        path: &str,
        source: &Source<'_>,
        kind: &str,
        resource: &Resource<'_>,
        findings: &mut Vec<AgentFinding>,
    ) {
        if app_service_policy::supports(kind) {
            for check in self.azure_app_service_requirements.selected(path, kind) {
                findings.extend(app_service_policy::inspect(path, source, kind, resource, check));
            }
        }
        if gcp_compute_policy::supports(kind) {
            for check in self.gcp_compute_requirements.selected(path, kind) {
                gcp_compute_policy::inspect(path, source, kind, resource, check, findings);
            }
        }
        if gcp_service_configuration::supports(kind) {
            for check in self.gcp_service_configuration.selected(path, kind) {
                findings.extend(gcp_service_configuration::inspect(path, source, kind, resource, check));
            }
        }
        if gcp_storage_protection::supports(kind) {
            for check in self.gcp_storage_protection.selected(path, kind) {
                findings.extend(gcp_storage_protection::inspect(
                    path, source, kind, resource, check,
                ));
            }
        }
        if gcp_iam::supports_policy(kind) {
            for check in self.gcp_iam.selected(path, kind) {
                findings.extend(gcp_iam::inspect_policy(path, source, kind, resource, check));
            }
        }
        if aws_service_policy::supports(kind) {
            for check in self.aws_service_requirements.selected(path, kind) {
                findings.extend(aws_service_policy::inspect(path, source, kind, resource, check));
            }
        }
        if aws_network_policy::supports(kind) {
            for check in self.aws_network_requirements.selected(path, kind) {
                findings.extend(aws_network_policy::inspect(path, source, kind, resource, check));
            }
        }
        if matches!(kind, "aws_athena_database" | "aws_athena_workgroup")
            && self.aws_athena_result_requirements.selected(path, kind)
                .contains(&AwsAthenaResultCheck::ExplicitResultEncryption)
        {
            findings.extend(aws_encryption::explicit_athena_result_encryption(
                path, source, kind, resource,
            ));
        }
        if azure_deployment_policy::supports(kind) {
            for check in self.azure_deployment_requirements.selected(path, kind) {
                findings.extend(azure_deployment_policy::inspect(path, source, kind, resource, check));
            }
        }
        if azure_security_notifications::supports(kind) {
            let checks = self.azure_security_notifications.selected(path, kind);
            findings.extend(azure_security_notifications::inspect(path, source, kind, resource, &checks));
        }
        if azure_key_vault_policy::supports(kind) {
            for check in self.azure_key_vault_requirements.selected(path, kind) {
                findings.extend(azure_key_vault_policy::inspect(
                    path, source, kind, resource, check,
                ));
            }
        }
        if matches!(kind, "google_container_cluster" | "google_container_node_pool") {
            for check in self.gcp_gke_operations.selected(path, kind) {
                findings.extend(gke_operations_policy::inspect(path, source, kind, resource, check));
            }
        }
    }

    pub(super) fn inspect_key_reference(
        &self,
        path: &str,
        source: &Source<'_>,
        kind: &str,
        resource: &Resource<'_>,
    ) -> Option<AgentFinding> {
        if !self
            .explicit_encryption_keys
            .iter()
            .any(|scope| scope.matches(path, Some(kind)))
        {
            return None;
        }
        if matches!(kind, super::aws_service_keys::LAMBDA | super::aws_service_keys::EMR | super::aws_service_keys::OPENSEARCH) {
            let (site, snippet, message) = super::aws_service_keys::required_key_site(source, kind, resource)?;
            return Some(resource_finding(&EXPLICIT_ENCRYPTION_KEY, path, resource, site, snippet, message));
        }
        if kind == "aws_fsx_lustre_file_system" {
            let deployment = source.field(resource.body, "deployment_type")?;
            if !matches!(
                source.string(deployment.value).as_deref(),
                Some("PERSISTENT_1" | "PERSISTENT_2")
            ) {
                return None;
            }
        }
        let (blocks, argument) = encryption_key_argument(kind)?;
        if kind == "azurerm_cosmosdb_account"
            && !manages_key_argument(source, resource.body, argument)?
        {
            return None;
        }
        let site = missing_encryption_key(source, resource, blocks, argument)?;
        Some(resource_finding(
            &EXPLICIT_ENCRYPTION_KEY,
            path,
            resource,
            site,
            argument,
            &format!(
                "Set {argument} to the encryption key reference required by repository policy."
            ),
        ))
    }

    pub(super) fn inspect_azure_app_service_logging(
        &self,
        path: &str,
        source: &Source<'_>,
        kind: &str,
        resource: &Resource<'_>,
        findings: &mut Vec<AgentFinding>,
    ) {
        let legacy = match kind {
            "azurerm_app_service" | "azurerm_app_service_slot" => true,
            "azurerm_windows_web_app" | "azurerm_windows_web_app_slot" => false,
            _ => return,
        };
        let channels: BTreeSet<_> = self
            .azure_app_service_logging
            .iter()
            .filter(|(scope, _)| scope.matches(path, Some(kind)))
            .flat_map(|(_, channels)| channels.iter().copied())
            .collect();
        if channels.is_empty() {
            return;
        }
        if legacy
            && nested_body(source, resource.body, &["site_config"]).is_some_and(|site| {
                site.is_some_and(|body| source.has_field(body, "linux_fx_version"))
            })
        {
            return;
        }
        let Some(logs) = nested_body(source, resource.body, &["logs"]) else {
            return;
        };
        findings.extend(channels.into_iter().filter_map(|channel| {
            let (setting, message) = match channel {
                AppServiceLoggingChannel::DetailedErrors => (
                    if legacy {
                        "detailed_error_messages_enabled"
                    } else {
                        "detailed_error_messages"
                    },
                    "Enable detailed error logging for this App Service resource.",
                ),
                AppServiceLoggingChannel::FailedRequests => (
                    if legacy {
                        "failed_request_tracing_enabled"
                    } else {
                        "failed_request_tracing"
                    },
                    "Enable failed request tracing for this App Service resource.",
                ),
                AppServiceLoggingChannel::HttpAccess => (
                    "http_logs",
                    "Configure an HTTP access log destination for this App Service resource.",
                ),
            };
            let site = match (logs, channel) {
                (None, _) => resource.name,
                (Some(logs), AppServiceLoggingChannel::HttpAccess) => {
                    missing_http_log_destination(source, resource, logs)?
                }
                (Some(logs), _) => omitted_or_false(source, logs, setting, resource.name)?,
            };
            Some(resource_finding(
                &AZURE_APP_SERVICE_LOGGING,
                path,
                resource,
                site,
                setting,
                message,
            ))
        }));
    }

    pub(super) fn inspect_azure_private_endpoints(
        &self,
        path: &str,
        source: &Source<'_>,
        kind: &str,
        resource: &Resource<'_>,
    ) -> Option<AgentFinding> {
        if !self
            .azure_private_endpoints
            .iter()
            .any(|scope| scope.matches(path, Some(kind)))
        {
            return None;
        }
        let setting = match kind {
            "azurerm_data_factory" => "public_network_enabled",
            "azurerm_cognitive_account"
            | "azurerm_eventgrid_domain"
            | "azurerm_redis_cache"
            | "azurerm_search_service"
            | "azurerm_mssql_server" => "public_network_access_enabled",
            _ => return None,
        };
        let site = super::azure_data::enabled_site(source, resource, setting)?;
        Some(resource_finding(
            &AZURE_PRIVATE_ENDPOINTS, path, resource, site, setting,
            &format!("Set {setting} to false on this resource. Verify that required clients can use the configured private connection."),
        ))
    }

    pub(super) fn inspect_azure_minimum_tls(
        &self,
        path: &str,
        source: &Source<'_>,
        kind: &str,
        resource: &Resource<'_>,
    ) -> Option<AgentFinding> {
        let (setting, recommended, retired) = match kind {
            "azurerm_mssql_server" => ("minimum_tls_version", "1.2", ["1.0", "1.1"]),
            "azurerm_storage_account" => ("min_tls_version", "TLS1_2", ["TLS1_0", "TLS1_1"]),
            _ => return None,
        };
        let configured = source.field(resource.body, setting);
        let (rule, site) = match configured {
            Some(field)
                if source
                    .string(field.value)
                    .is_some_and(|value| retired.contains(&value.as_str())) =>
            {
                (&AZURE_OBSOLETE_TLS_MINIMUM, field.site)
            }
            _ if self
                .azure_explicit_minimum_tls
                .iter()
                .any(|scope| scope.matches(path, Some(kind))) =>
            {
                let site = match configured {
                    Some(field) if source.is_null(field.value) => field.site,
                    None if !source.has_field(resource.body, setting) => resource.name,
                    _ => return None,
                };
                (&AZURE_EXPLICIT_TLS_MINIMUM, site)
            }
            _ => return None,
        };
        Some(resource_finding(
            rule,
            path,
            resource,
            site,
            setting,
            &format!("Declare {setting} as \"{recommended}\" for this Azure resource."),
        ))
    }

    pub(super) fn inspect_gcp_logging(
        &self,
        path: &str,
        source: &Source<'_>,
        kind: &str,
        resource: &Resource<'_>,
    ) -> Option<AgentFinding> {
        if !self
            .gcp_logging
            .iter()
            .any(|scope| scope.matches(path, Some(kind)))
        {
            return None;
        }
        let body = resource.body;
        let (site, setting, message) = match kind {
            "google_data_fusion_instance" => {
                let setting = "enable_stackdriver_logging";
                (
                    omitted_or_false(source, body, setting, resource.name)?,
                    setting,
                    "Enable Cloud Logging for this Cloud Data Fusion instance.",
                )
            }
            "google_container_cluster" => {
                let setting = "enable_intranode_visibility";
                let site = match source.field(body, setting) {
                    Some(field) if source.boolean(field.value) == Some(false) => field.site,
                    None if !source.has_field(body, setting) => {
                        if source.has_field(body, "enable_autopilot") {
                            let mode = source.field(body, "enable_autopilot")?;
                            if source.boolean(mode.value)? {
                                return None;
                            }
                        }
                        resource.name
                    }
                    _ => return None,
                };
                (site, setting, "Enable GKE intranode visibility. Configure VPC flow logging separately where required.")
            }
            "google_compute_subnetwork" => {
                if source.has_field(body, "purpose") {
                    let purpose = source.field(body, "purpose")?;
                    if matches!(
                        source.string(purpose.value)?.as_str(),
                        "REGIONAL_MANAGED_PROXY" | "GLOBAL_MANAGED_PROXY"
                    ) {
                        return None;
                    }
                }
                if nested_body(source, body, &["log_config"])?.is_some() {
                    return None;
                }
                (
                    resource.name,
                    "log_config",
                    "Configure VPC flow logging for this subnet.",
                )
            }
            "google_storage_bucket" => {
                let site = match nested_body(source, body, &["logging"])? {
                    None => resource.name,
                    Some(logging) => match source.field(logging, "log_bucket") {
                        Some(field) if source.string(field.value).as_deref() == Some("") => {
                            field.site
                        }
                        None if !source.has_field(logging, "log_bucket") => resource.name,
                        _ => return None,
                    },
                };
                (
                    site,
                    "logging.log_bucket",
                    "Configure the approved access log destination for this Cloud Storage bucket.",
                )
            }
            _ => return None,
        };
        Some(resource_finding(
            &GCP_LOGGING,
            path,
            resource,
            site,
            setting,
            message,
        ))
    }

    pub(super) fn inspect_postgres_flags(
        &self,
        path: &str,
        source: &Source<'_>,
        resource: &Resource<'_>,
        findings: &mut Vec<AgentFinding>,
    ) {
        self.gcp_postgres_flags
            .inspect(path, source, resource, findings);
    }

    pub(super) fn inspect(
        &self,
        path: &str,
        source: &Source<'_>,
        kind: &str,
        resource: &Resource<'_>,
    ) -> Option<AgentFinding> {
        let body = resource.body;
        let (rule, site, snippet, message) = match kind {
            "aws_autoscaling_group" => return self.aws_auto_scaling_tags.inspect(path, source, resource),
            "aws_db_instance" if self.rds_multi_az => (
                &AWS_RDS_MULTI_AZ,
                omitted_or_false(source, body, "multi_az", resource.name)?,
                "multi_az is disabled or omitted",
                "Enable Multi-AZ for RDS instances covered by the repository's availability policy.",
            ),
            "aws_lb" | "aws_alb" if self.load_balancer_deletion_protection => (
                &AWS_LOAD_BALANCER_DELETION_PROTECTION,
                load_balancer_deletion_setting(source, resource)?,
                "enable_deletion_protection is disabled or omitted",
                "Enable deletion protection on AWS load balancers covered by this repository policy.",
            ),
            "google_storage_bucket" if self.gcp_bucket_versioning => (
                &GCP_BUCKET_VERSIONING,
                bucket_versioning_setting(source, resource)?,
                "versioning is disabled or omitted",
                "Enable object versioning for Cloud Storage buckets covered by the repository's recovery policy.",
            ),
            "azurerm_security_center_subscription_pricing" => (
                &AZURE_DEFENDER_STANDARD_PRICING,
                defender_pricing_setting(self.azure_defender_pricing, path, source, resource)?,
                "tier is omitted or is not Standard",
                "Select the Standard tier for this Azure Defender plan as required by repository policy.",
            ),
            _ if self.database_backups.iter().any(|scope| scope.matches(path, Some(kind))) => {
                let (site, setting, message) = disabled_database_backups(source, kind, resource)?;
                (&DATABASE_BACKUPS, site, setting, message)
            }
            _ => return None,
        };
        Some(resource_finding(
            rule, path, resource, site, snippet, message,
        ))
    }
}

fn defender_pricing_setting<'tree>(
    scopes: &[ResourceScope],
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'tree>,
) -> Option<Node<'tree>> {
    let body = resource.body;
    let resource_type = match source.field(body, "resource_type") {
        Some(field) => source.string(field.value),
        None if !source.has_field(body, "resource_type") => Some("VirtualMachines".into()),
        _ => None,
    };
    if !scopes
        .iter()
        .any(|scope| scope.matches(path, resource_type.as_deref()))
    {
        return None;
    }
    match source.field(body, "tier") {
        Some(field)
            if source
                .string(field.value)
                .is_some_and(|tier| tier != "Standard") =>
        {
            Some(field.site)
        }
        None if !source.has_field(body, "tier") => Some(resource.name),
        _ => None,
    }
}

fn encryption_key_argument(resource_type: &str) -> Option<(&'static [&'static str], &'static str)> {
    let setting: (&[&str], &str) = match resource_type {
        "azurerm_cosmosdb_account" => (&[], "key_vault_key_id"),
        "aws_backup_vault" => (&[], "kms_key_arn"),
        "aws_codebuild_project" => (&[], "encryption_key"),
        "aws_cloudtrail"
        | "aws_cloudwatch_log_group"
        | "aws_docdb_cluster"
        | "aws_ebs_snapshot_copy"
        | "aws_ebs_volume"
        | "aws_efs_file_system"
        | "aws_fsx_lustre_file_system"
        | "aws_fsx_ontap_file_system"
        | "aws_fsx_windows_file_system"
        | "aws_imagebuilder_component"
        | "aws_kinesis_stream"
        | "aws_kinesis_video_stream"
        | "aws_redshift_cluster"
        | "aws_s3_bucket_object"
        | "aws_s3_object"
        | "aws_s3_object_copy"
        | "aws_sagemaker_domain"
        | "aws_secretsmanager_secret"
        | "aws_timestreamwrite_database" => (&[], "kms_key_id"),
        "google_artifact_registry_repository" | "google_dataflow_job" | "google_pubsub_topic" => {
            (&[], "kms_key_name")
        }
        "aws_dynamodb_table" => (&["server_side_encryption"], "kms_key_arn"),
        "google_bigquery_dataset" => (&["default_encryption_configuration"], "kms_key_name"),
        "google_bigquery_table" => (&["encryption_configuration"], "kms_key_name"),
        "google_bigtable_instance" => (&["cluster"], "kms_key_name"),
        "google_dataproc_cluster" => (&["cluster_config", "encryption_config"], "kms_key_name"),
        "google_spanner_database" => (&["encryption_config"], "kms_key_name"),
        "google_vertex_ai_dataset" | "google_vertex_ai_metadata_store" => {
            (&["encryption_spec"], "kms_key_name")
        }
        _ => return None,
    };
    Some(setting)
}

pub(super) fn manages_key_argument(source: &Source<'_>, body: Node<'_>, argument: &str) -> Option<bool> {
    let Some(lifecycle) = nested_body(source, body, &["lifecycle"])? else {
        return Some(true);
    };
    let Some(ignored) = source.field(lifecycle, "ignore_changes") else {
        return (!source.has_field(lifecycle, "ignore_changes")).then_some(true);
    };
    let names = |value: Node<'_>, expected: &str| {
        source.text.get(value.byte_range()).map(str::trim) == Some(expected)
            || source.string(value).as_deref() == Some(expected)
    };
    if names(ignored.value, "all") {
        return Some(false);
    }
    Some(!source
        .sequence(ignored.value)?
        .into_iter()
        .any(|value| names(value, argument)))
}

fn missing_encryption_key<'tree>(
    source: &Source<'_>,
    resource: &Resource<'tree>,
    blocks: &[&str],
    argument: &str,
) -> Option<Node<'tree>> {
    let Some(body) = nested_body(source, resource.body, blocks)? else {
        return Some(resource.name);
    };
    match source.field(body, argument) {
        Some(field) if source.is_null(field.value) => Some(field.site),
        None if !source.has_field(body, argument) => Some(resource.name),
        _ => None,
    }
}

/// A missing literal block is distinct from an unresolved or competing block.
pub(super) fn nested_body<'tree>(
    source: &Source<'_>,
    mut body: Node<'tree>,
    blocks: &[&str],
) -> Option<Option<Node<'tree>>> {
    for name in blocks {
        let children = source.complete_blocks(body, name)?;
        body = match children.as_slice() {
            [child] => *child,
            [] => return Some(None),
            _ => return None,
        };
    }
    Some(Some(body))
}

fn disabled_database_backups<'tree>(
    source: &Source<'_>,
    kind: &str,
    resource: &Resource<'tree>,
) -> Option<(Node<'tree>, &'static str, &'static str)> {
    let body = resource.body;
    match kind {
        "aws_elasticache_cluster" | "aws_elasticache_replication_group" => {
            let engine = source.field(body, "engine")?;
            let engine = source.string(engine.value)?;
            let group = kind == "aws_elasticache_replication_group";
            if !(engine == "redis" || group && engine == "valkey") {
                return None;
            }
            if group && source.has_field(body, "global_replication_group_id") {
                return None;
            }
            if group || source.has_field(body, "node_type") {
                let node_type = source.field(body, "node_type")?;
                let node_type = source.string(node_type.value)?;
                if node_type == "cache.t1.micro" || group && !node_type.starts_with("cache.") {
                    return None;
                }
            }
            let setting = "snapshot_retention_limit";
            let site = match source.field(body, setting) {
                Some(field)
                    if source.unsigned_integer(field.value) == Some(0)
                        || source.is_null(field.value) =>
                {
                    field.site
                }
                None if !source.has_field(body, setting) => resource.name,
                _ => return None,
            };
            Some((site, setting, "Set ElastiCache snapshot retention to the nonzero number of days required by the repository."))
        }
        kind if super::azure_flexible_backups::supports(kind) => {
            let site = super::azure_flexible_backups::disabled_default(source, resource)?;
            Some((site, super::azure_flexible_backups::GEO_BACKUP, "Enable geo-redundant backups for this Azure Flexible Server. Changing the setting on an existing server can require replacement."))
        }
        "google_sql_database_instance" => {
            if source.has_field(body, "master_instance_name")
                || source.has_field(body, "replica_configuration")
            {
                return None;
            }
            if source.has_field(body, "instance_type") {
                let instance_type = source.field(body, "instance_type")?;
                if source.string(instance_type.value)?.as_str() != "CLOUD_SQL_INSTANCE" {
                    return None;
                }
            }
            let site = match nested_body(source, body, &["settings", "backup_configuration"])? {
                Some(backup) => omitted_or_false(source, backup, "enabled", resource.name)?,
                None => resource.name,
            };
            Some((
                site,
                "backup_configuration.enabled",
                "Explicitly enable automated backups for this primary Cloud SQL instance.",
            ))
        }
        _ => None,
    }
}

fn missing_http_log_destination<'tree>(
    source: &Source<'_>,
    resource: &Resource<'tree>,
    logs: Node<'tree>,
) -> Option<Node<'tree>> {
    let Some(http) = nested_body(source, logs, &["http_logs"])? else {
        return Some(resource.name);
    };
    let file_system = nested_body(source, http, &["file_system"])?;
    let blob = nested_body(source, http, &["azure_blob_storage"])?;
    match (file_system, blob) {
        (Some(_), _) => None,
        (None, None) => Some(resource.name),
        (None, Some(blob)) => match source.field(blob, "sas_url") {
            Some(field)
                if source.is_null(field.value)
                    || source.string(field.value).as_deref() == Some("") =>
            {
                Some(field.site)
            }
            None if !source.has_field(blob, "sas_url") => Some(resource.name),
            _ => None,
        },
    }
}

fn load_balancer_deletion_setting<'tree>(
    source: &Source<'_>,
    resource: &Resource<'tree>,
) -> Option<Node<'tree>> {
    let body = resource.body;
    match source.field(body, "load_balancer_type") {
        Some(field)
            if matches!(
                source.string(field.value).as_deref(),
                Some("application" | "network")
            ) => {}
        None if !source.has_field(body, "load_balancer_type") => {}
        _ => return None,
    }
    omitted_or_false(source, body, "enable_deletion_protection", resource.name)
}

fn bucket_versioning_setting<'tree>(
    source: &Source<'_>,
    resource: &Resource<'tree>,
) -> Option<Node<'tree>> {
    let blocks = source.complete_blocks(resource.body, "versioning")?;
    match blocks.as_slice() {
        [] => Some(resource.name),
        [block] => {
            let field = source.field(*block, "enabled")?;
            (source.boolean(field.value) == Some(false)).then_some(field.site)
        }
        _ => None,
    }
}

pub(super) fn omitted_or_false<'tree>(
    source: &Source<'_>,
    body: Node<'tree>,
    setting: &str,
    omitted_site: Node<'tree>,
) -> Option<Node<'tree>> {
    match source.field(body, setting) {
        Some(field) if source.boolean(field.value) == Some(false) => Some(field.site),
        None if !source.has_field(body, setting) => Some(omitted_site),
        _ => None,
    }
}
