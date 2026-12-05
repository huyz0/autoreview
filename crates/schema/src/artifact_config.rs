use std::{collections::BTreeMap, num::NonZeroU32};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArtifactChecksConfig {
    #[serde(default)]
    pub immutable_github_action_refs: bool,
    #[serde(default)]
    pub github_actions_script_inputs: bool,
    #[serde(default)]
    pub github_actions_least_privilege: bool,
    #[serde(default)]
    pub github_actions_workflow_contracts: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub github_actions_declarations: Vec<GitHubActionsDeclarationScope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dependabot_minimum_cooldown_days: Option<u32>,
    #[serde(default, skip_serializing_if = "DependencyReleaseAge::is_empty")]
    pub dependency_release_age: DependencyReleaseAge,
    pub go_tls_minimum_version: Option<GoTlsMinimumVersion>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub digest_minimum_256_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub go_private_path_permissions: Vec<GoPrivatePathScope>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub go_explicit_listener_bind_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub go_listener_tls_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub python_private_path_permissions: Vec<PrivatePathScope>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub go_review: Vec<GoReviewContext>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rust_performance_evidence: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ecosystem_contracts_evidence: Option<String>,
    #[serde(default)]
    pub dockerfile_image_digests: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dockerfile_package_upgrades: Vec<DockerfilePackageUpgradePolicy>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dockerfile_apt_retained_archives: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dockerfile_local_archive_adds: Vec<DockerfileLocalArchiveAddScope>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub compose_no_new_privileges: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub compose_read_only_root_filesystem: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kubernetes_run_as_non_root: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kubernetes_disallow_privilege_escalation: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kubernetes_read_only_root_filesystem: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kubernetes_static_cpu_manager: Vec<KubernetesStaticCpuScope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kubernetes_release_evidence: Option<String>,
    #[serde(default)]
    pub terraform_s3_versioning_required: bool,
    #[serde(default, skip_serializing_if = "TerraformPolicies::is_empty")]
    pub terraform_policies: TerraformPolicies,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub java_servlet_session_cookie_names: Vec<String>,
    #[serde(default)]
    pub open_ai_chat_completion_budget: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ai_sdk_attribution: Vec<AiSdkAttributionScope>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ai_system_instruction_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ai_safety_setting_scopes: Vec<AiSafetySettingScope>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub claude_provider_endpoints: Vec<ClaudeProviderEndpointScope>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ide_relative_executables: Vec<IdeRelativeExecutableScope>,
    #[serde(default)]
    pub django_rest_framework_default_throttling: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub django_nullable_nontext_blank_fields: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub django_string_field_null_policy: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub django_nullable_blank_unique_text_fields: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub django_decimal_money_fields: Vec<DjangoDecimalMoneyScope>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub dask_security_encryption: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub python_explicit_text_encoding: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub python_authenticated_encryption_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub python_tls_cipher_suites: Vec<PythonTlsCipherScope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub python_minimum_version: Option<PythonMinimumVersion>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub django_minimum_version: Option<DjangoMinimumVersion>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub python_base_method_conflicts: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub javascript_stringified_object_keys: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub browser_no_native_dialog_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aws_cdk_bucket_explicit_encryption_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aws_cdk_codebuild_no_badge_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub jsx_no_prop_spread_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub html_indexable_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub html_subresource_integrity: Vec<HtmlIntegrityScope>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub apex_no_global_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub apex_explicit_sharing_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub apex_named_credentials: Vec<ApexNamedCredentialScope>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub visualforce_csp_paths: Vec<String>,
    #[serde(default)]
    pub gitleaks: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub semgrep_config: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub semgrep_authoring: Vec<SemgrepAuthoringScope>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub react_localization: Vec<ReactLocalizationScope>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub react_next_applications: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pyramid_cookies: Vec<PyramidCookieScope>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pyramid_csrf: Vec<PyramidCsrfScope>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub laravel_session_cookies: Vec<LaravelSessionCookieScope>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub symfony_csrf_config_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub symfony_private_cors_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub android_pin_expiration_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hugo_public_production_sites: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scala_compile_diagnostics_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub django_response_cookies: Vec<DjangoResponseCookieScope>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub django_csrf_exempt_session_posts: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ocaml_portability: Vec<OcamlPortabilityScope>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ocaml_input_security: Vec<OcamlInputSecurityScope>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ocaml_structural_equality: Vec<String>,
    pub npm_advisory_snapshot: Option<String>,
    #[serde(default)]
    pub npm_package_completeness: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub npm_exact_dependency_versions: Vec<NpmExactDependencyVersionScope>,
    #[serde(default)]
    pub transactional_postgres_migrations: Vec<String>,
    #[serde(default)]
    pub postgres_required_columns: Option<PostgresRequiredColumns>,
    #[serde(default)]
    pub locale_catalogs: Vec<LocaleCatalogConfig>,
    #[serde(default)]
    pub protobuf_compatibility: Vec<String>,
    #[serde(default)]
    pub open_api_compatibility: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub open_api_basic_authentication_denied: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub open_ai_actions_confirmation: Vec<OpenAiActionsConfirmationScope>,
    #[serde(default)]
    pub mybatis_named_record_arguments: Vec<String>,
    #[serde(default)]
    pub outbox_operations: Vec<OutboxOperationConfig>,
    #[serde(default)]
    pub express_route_policies: Vec<ExpressRoutePolicy>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub express_session_cookies: Vec<ExpressSessionCookieScope>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub express_middleware_policies: Vec<ExpressMiddlewareScope>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub argon2id_required_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sequelize_explicit_postgres_tls_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub node_gcm_explicit_tag_length_paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PythonTlsCipherScope {
    pub paths: Vec<String>,
    pub allowed_suites: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HtmlIntegrityScope {
    pub paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exempt_hosts: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ApexNamedCredentialScope {
    pub paths: Vec<String>,
    pub hosts: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OpenAiActionsConfirmationScope {
    pub paths: Vec<String>,
    pub operation_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DockerfileLocalArchiveAddScope {
    pub paths: Vec<String>,
    pub context: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExpressSessionCookieScope {
    pub paths: Vec<String>,
    pub expected_name: Option<String>,
    pub expected_path: Option<String>,
    pub max_age_milliseconds: Option<std::num::NonZeroU64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExpressMiddlewareScope {
    pub paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_directory_listings: Option<Vec<ExpressDirectoryListing>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub jwt_revocation_mounts: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExpressDirectoryListing {
    pub mount: String,
    pub directory: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DependencyReleaseAge {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bun_minimum_days: Option<NonZeroU32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub poetry_minimum_days: Option<NonZeroU32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pnpm_minimum_days: Option<NonZeroU32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub yarn_minimum_days: Option<NonZeroU32>,
}

impl DependencyReleaseAge {
    fn is_empty(&self) -> bool {
        self.bun_minimum_days.is_none()
            && self.poetry_minimum_days.is_none()
            && self.pnpm_minimum_days.is_none()
            && self.yarn_minimum_days.is_none()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PrivatePathScope {
    pub paths: Vec<String>,
    pub destinations: Vec<String>,
}

pub type GoPrivatePathScope = PrivatePathScope;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct KubernetesStaticCpuScope {
    pub paths: Vec<String>,
    pub namespaces: Vec<String>,
    pub kinds: Vec<String>,
    pub containers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LaravelSessionCookieScope {
    pub paths: Vec<String>,
    #[serde(default)]
    pub require_secure: bool,
    #[serde(default)]
    pub host_only: bool,
    #[serde(default)]
    pub require_same_site_lax_or_strict: bool,
    pub max_persistent_cookie_minutes: Option<NonZeroU32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DjangoDecimalMoneyScope {
    pub paths: Vec<String>,
    pub models: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AiSdkAttributionScope {
    pub paths: Vec<String>,
    pub checks: Vec<AiSdkAttributionCheck>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AiSdkAttributionCheck {
    OpenAiResponsesSafetyIdentifier,
    AnthropicMessagesUserId,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AiSafetySettingScope {
    pub paths: Vec<String>,
    pub provider: AiSafetyProvider,
    pub models: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AiSafetyProvider {
    Cohere,
    Gemini,
    Mistral,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ClaudeProviderEndpointScope {
    pub paths: Vec<String>,
    pub allowed_endpoints: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IdeRelativeExecutableScope {
    pub paths: Vec<String>,
    #[serde(default)]
    pub approved_paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NpmExactDependencyVersionScope {
    pub paths: Vec<String>,
    pub groups: Vec<NpmDependencyGroup>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum NpmDependencyGroup {
    Dependencies,
    DevDependencies,
    OptionalDependencies,
    PeerDependencies,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GitHubActionsDeclarationScope {
    pub paths: Vec<String>,
    #[serde(default)]
    pub forbid_workflow_secret_env: bool,
    pub allowed_inherited_secret_workflows: Option<Vec<String>>,
    #[serde(default)]
    pub require_push_branch_allowlist: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DockerfilePackageUpgradePolicy {
    pub paths: Vec<String>,
    #[serde(default)]
    pub include_targeted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OcamlPortabilityScope {
    pub paths: Vec<String>,
    pub checks: Vec<OcamlPortabilityCheck>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum OcamlPortabilityCheck {
    NormalizeCrlfInput,
    ExplicitInputMode,
    ExplicitOutputMode,
    PlatformTempDir,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OcamlInputSecurityScope {
    pub paths: Vec<String>,
    pub checks: Vec<OcamlInputSecurityCheck>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum OcamlInputSecurityCheck {
    StrongDigests,
    NoMarshalInput,
    ContainedPathSuffixes,
    LiteralShellCommands,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PyramidCookieScope {
    pub paths: Vec<String>,
    pub checks: Vec<PyramidCookieCheck>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum PyramidCookieCheck {
    Secure,
    HttpOnly,
    SameSite,
    AuthTktSameSite,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DjangoResponseCookieScope {
    pub paths: Vec<String>,
    pub cookie_names: Vec<String>,
    pub checks: Vec<DjangoResponseCookieCheck>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum DjangoResponseCookieCheck {
    Secure,
    HttpOnly,
    SameSite,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PyramidCsrfScope {
    pub paths: Vec<String>,
    pub checks: Vec<PyramidCsrfCheck>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum PyramidCsrfCheck {
    ViewRequireCsrf,
    DefaultRequireCsrf,
    DefaultCheckOrigin,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReactLocalizationScope {
    pub paths: Vec<String>,
    pub checks: Vec<ReactLocalizationCheck>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub selection_label_hooks: Vec<ReactLocalizationImport>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ReactLocalizationCheck {
    I18nextKeyFormat,
    UnlocalizedUserText,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReactLocalizationImport {
    pub module: String,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SemgrepAuthoringScope {
    pub paths: Vec<String>,
    #[serde(default)]
    pub checks: Vec<SemgrepAuthoringCheck>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disallowed_cwe_ids: Vec<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_option_keys: Option<Vec<String>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SemgrepAuthoringCheck {
    CanonicalLanguages,
    Category,
    Technology,
    CweFormat,
    OwaspFormat,
    References,
    RegistryManagedLicense,
    Confidence,
    Impact,
    Likelihood,
    Subcategory,
    MessageWhitespace,
    SingleLineMessage,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TerraformPolicies {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aws_rds_multi_az: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aws_auto_scaling_required_tags: Vec<TerraformRequiredTagScope>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exec_provisioners: Vec<TerraformCheckScope<TerraformExecProvisioner>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aws_s3_object_lock: Vec<TerraformResourcePolicyScope>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aws_load_balancer_deletion_protection: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gcp_storage_versioning: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub azure_defender_standard_pricing: Vec<TerraformResourcePolicyScope>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gcp_postgres_database_flags: Vec<TerraformPostgresFlagPolicy>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub explicit_encryption_keys: Vec<TerraformResourcePolicyScope>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub database_backups: Vec<TerraformResourcePolicyScope>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aws_athena_result_requirements: Vec<TerraformCheckScope<AwsAthenaResultCheck>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gcp_logging: Vec<TerraformResourcePolicyScope>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub azure_explicit_minimum_tls: Vec<TerraformResourcePolicyScope>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub azure_private_endpoints: Vec<TerraformResourcePolicyScope>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub azure_storage_trusted_service_bypass: Vec<TerraformResourcePolicyScope>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub azure_storage_queue_logging: Vec<TerraformResourcePolicyScope>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub azure_app_service_logging: Vec<TerraformAppServiceLoggingPolicy>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub azure_app_service_requirements: Vec<TerraformCheckScope<AzureAppServiceCheck>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gcp_gke_operations: Vec<TerraformCheckScope<GkeOperationCheck>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gcp_iam: Vec<TerraformCheckScope<GcpIamCheck>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gcp_compute_requirements: Vec<TerraformCheckScope<GcpComputeCheck>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gcp_service_configuration: Vec<TerraformCheckScope<GcpServiceConfigurationCheck>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gcp_storage_protection: Vec<TerraformCheckScope<GcpStorageProtectionCheck>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aws_service_requirements: Vec<TerraformCheckScope<AwsServiceCheck>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aws_network_requirements: Vec<TerraformCheckScope<AwsNetworkCheck>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aws_network_acl_requirements: Vec<TerraformCheckScope<AwsNetworkAclCheck>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub azure_flexible_database_settings: Vec<TerraformCheckScope<AzureFlexibleDatabaseCheck>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub azure_deployment_requirements: Vec<TerraformCheckScope<AzureDeploymentCheck>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub azure_perimeter_requirements: Vec<TerraformCheckScope<AzurePerimeterCheck>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub azure_security_notifications: Vec<TerraformCheckScope<AzureSecurityNotificationCheck>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub azure_key_vault_requirements: Vec<TerraformCheckScope<AzureKeyVaultCheck>>,
}

impl TerraformPolicies {
    pub fn is_empty(&self) -> bool {
        self.aws_rds_multi_az.is_empty()
            && self.aws_auto_scaling_required_tags.is_empty()
            && self.exec_provisioners.is_empty()
            && self.aws_s3_object_lock.is_empty()
            && self.aws_load_balancer_deletion_protection.is_empty()
            && self.gcp_storage_versioning.is_empty()
            && self.azure_defender_standard_pricing.is_empty()
            && self.gcp_postgres_database_flags.is_empty()
            && self.explicit_encryption_keys.is_empty()
            && self.database_backups.is_empty()
            && self.aws_athena_result_requirements.is_empty()
            && self.gcp_logging.is_empty()
            && self.azure_explicit_minimum_tls.is_empty()
            && self.azure_private_endpoints.is_empty()
            && self.azure_storage_trusted_service_bypass.is_empty()
            && self.azure_storage_queue_logging.is_empty()
            && self.azure_app_service_logging.is_empty()
            && self.azure_app_service_requirements.is_empty()
            && self.gcp_gke_operations.is_empty()
            && self.gcp_iam.is_empty()
            && self.gcp_compute_requirements.is_empty()
            && self.gcp_service_configuration.is_empty()
            && self.gcp_storage_protection.is_empty()
            && self.aws_service_requirements.is_empty()
            && self.aws_network_requirements.is_empty()
            && self.aws_network_acl_requirements.is_empty()
            && self.azure_flexible_database_settings.is_empty()
            && self.azure_deployment_requirements.is_empty()
            && self.azure_perimeter_requirements.is_empty()
            && self.azure_security_notifications.is_empty()
            && self.azure_key_vault_requirements.is_empty()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TerraformResourcePolicyScope {
    pub paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resource_types: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TerraformCheckScope<T> {
    pub paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resource_types: Vec<String>,
    pub checks: Vec<T>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TerraformRequiredTagScope {
    pub paths: Vec<String>,
    pub required_keys: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum TerraformExecProvisioner {
    LocalExec,
    RemoteExec,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AzureAppServiceCheck {
    Http2,
    ClientCertificate,
    ManagedIdentity,
    PlatformAuthentication,
    SystemAssignedIdentity,
    RestrictedCorsOrigins,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum GkeOperationCheck {
    NodeAutoRepair,
    NodeAutoUpgrade,
    CosNodes,
    ResourceLabels,
    SecureBoot,
    ClusterLogging,
    ClusterMonitoring,
    VpcNativeNetworking,
    BinaryAuthorization,
    MetadataServer,
    GoogleGroupsRbac,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum GcpServiceConfigurationCheck {
    PrivateCloudBuildWorkers,
    PrivateDataflowWorkers,
    PrivateDataFusion,
    DataFusionMonitoring,
    PrivateDataprocNodes,
    PrivateIpv4GoogleAccess,
    PrivateIpv6GoogleAccess,
    CloudSqlNoPublicIpv4,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum GcpStorageProtectionCheck {
    BootDiskCustomerKey,
    ComputeDiskCustomerKey,
    BigtableClusterKmsKey,
    KmsPreventDestroy,
    BucketUniformAccess,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum GcpComputeCheck {
    DisableIpForwarding,
    NoExternalIp,
    ProjectOsLogin,
    ShieldedSecureBoot,
    ShieldedVtpm,
    InheritedOsLogin,
    InheritedSerialConsole,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum GcpIamCheck {
    DefaultServiceAccount,
    PublicCloudRunInvoker,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AwsServiceCheck {
    EcrScanOnPush,
    EcrImmutableTags,
    S3RestrictedCorsOrigins,
    RdsIamAuthentication,
    LoadBalancerAccessLogs,
    ConfigAllRegions,
    KmsAutomaticRotation,
    RdsLogExports,
    EksControlPlaneLogs,
    LambdaActiveTracing,
    SsmSessionLogProtection,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AwsNetworkCheck {
    CrossZoneLoadBalancing,
    Ec2NoPublicIp,
    SecurityGroupDescription,
    SubnetNoImplicitPublicIp,
    TransferPrivateEndpoint,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AwsNetworkAclCheck {
    NoEffectiveAllProtocols,
    NoWorldSensitiveIngress,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AwsAthenaResultCheck {
    ExplicitResultEncryption,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AzureFlexibleDatabaseCheck {
    SecureTransport,
    LogCheckpoints,
    LogConnections,
    ConnectionThrottling,
    ExplicitTls13Floor,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AzureSecurityNotificationCheck {
    DefenderAlertEmail,
    DefenderContactEmail,
    DefenderContactPhone,
    DefenderAdminNotifications,
    SqlAlertRecipients,
    SqlAdminNotifications,
    SqlAllThreatCategories,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AzureKeyVaultCheck {
    SecretContentType,
    SecretExpiration,
    KeyExpiration,
    HardwareBackedKey,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AzureDeploymentCheck {
    AksPolicy,
    DiskEncryptionSet,
    DataExplorerDiskEncryption,
    DataExplorerDoubleEncryption,
    VmssHostEncryption,
    VmssAutomaticImageUpgrade,
    SynapseManagedNetwork,
    DisableNicForwarding,
    ContainerGroupPrivateNetwork,
    ApiManagementClassicVnetInjection,
    AutomationVariableEncryption,
    ServiceFabricEntraAuthentication,
    DisableVmExtensionOperations,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AzurePerimeterCheck {
    ApplicationGatewayWaf,
    FrontDoorWafAssociation,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TerraformAppServiceLoggingPolicy {
    pub paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resource_types: Vec<String>,
    pub channels: Vec<AppServiceLoggingChannel>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AppServiceLoggingChannel {
    DetailedErrors,
    FailedRequests,
    HttpAccess,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TerraformPostgresFlagPolicy {
    pub paths: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub required_values: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub forbidden_values: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GoTlsMinimumVersion {
    #[serde(rename = "1.2")]
    V12,
    #[serde(rename = "1.3")]
    V13,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PythonMinimumVersion(pub u16, pub u16);

impl TryFrom<String> for PythonMinimumVersion {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        let message = "Python minimum version must be a quoted major.minor version, such as '3.7'";
        let (major, minor) = parse_major_minor(&value).ok_or(message)?;
        Ok(Self(major, minor))
    }
}

impl From<PythonMinimumVersion> for String {
    fn from(PythonMinimumVersion(major, minor): PythonMinimumVersion) -> Self {
        format!("{major}.{minor}")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct DjangoMinimumVersion(pub u16, pub u16);

impl TryFrom<String> for DjangoMinimumVersion {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        let (major, minor) = parse_major_minor(&value)
            .ok_or("Django minimum version must be a quoted major.minor version, such as '2.0'")?;
        Ok(Self(major, minor))
    }
}

impl From<DjangoMinimumVersion> for String {
    fn from(DjangoMinimumVersion(major, minor): DjangoMinimumVersion) -> Self {
        format!("{major}.{minor}")
    }
}

fn parse_major_minor(value: &str) -> Option<(u16, u16)> {
    let (major, minor) = value.split_once('.')?;
    if [major, minor]
        .iter()
        .any(|part| part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()))
    {
        return None;
    }
    Some((major.parse().ok()?, minor.parse().ok()?))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PostgresRequiredColumns {
    pub schema: String,
    pub migrations: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExpressRoutePolicy {
    pub paths: Vec<String>,
    pub method: String,
    pub route: String,
    pub authorization: Option<RouteAuthorization>,
    pub workload: Option<RouteWorkloadLimit>,
    pub shared_resource: Option<RouteSharedResource>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RouteAuthorization {
    pub entity: String,
    pub verifier: ImportedOperation,
    pub protected_operation: ImportedOperation,
    #[serde(default)]
    pub verifier_key_argument: usize,
    #[serde(default)]
    pub operation_key_argument: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RouteWorkloadLimit {
    pub operation: ImportedOperation,
    #[serde(default)]
    pub options_argument: usize,
    pub limit_field: String,
    pub maximum: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RouteSharedResource {
    pub resource: String,
    pub check: ImportedOperation,
    pub mutation: ImportedOperation,
    #[serde(default)]
    pub check_key_argument: usize,
    #[serde(default)]
    pub mutation_key_argument: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OutboxOperationConfig {
    pub paths: Vec<String>,
    pub database_write: ImportedOperation,
    pub broker_publish: ImportedOperation,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportedOperation {
    pub module: String,
    pub export: String,
    #[serde(default)]
    pub members: Vec<String>,
    pub first_argument: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocaleCatalogConfig {
    pub reference: String,
    pub translations: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GoReviewContext {
    pub name: String,
    #[serde(default = "go_repository_root")]
    pub module: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace: Option<String>,
    pub goos: String,
    pub goarch: String,
    #[serde(default)]
    pub cgo: bool,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default = "go_readonly_mode")]
    pub module_mode: String,
    #[serde(default)]
    pub inputs: Vec<String>,
    #[serde(default)]
    pub required_packages: Vec<String>,
    #[serde(default = "go_typed_checks")]
    pub typed_checks: bool,
}

fn go_repository_root() -> String {
    ".".into()
}

fn go_readonly_mode() -> String {
    "readonly".into()
}

fn go_typed_checks() -> bool {
    true
}
