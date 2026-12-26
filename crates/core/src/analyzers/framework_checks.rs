mod angular_sanitizer;
mod angularjs_sce;
mod async_io;
mod async_scheduling;
mod browser_lifecycle;
mod ai_output_budget;
mod ai_refusal;
mod ai_system_instructions;
mod ai_safety_settings;
mod ai_toolchain_policies;
mod apex_contracts;
mod apex_loops;
mod apex_source_policy;
mod ai_attribution;
mod react_jwt_route;
mod react_href;
mod mustache;
mod nestjs_cors;
mod aws_cdk;
mod c_checks;
mod csharp_checks;
mod claude_settings;
mod discarded_strings;
mod digest_policy;
mod express_middleware_policy;
mod elixir_checks;
mod fetch;
mod go_cancel;
mod gradle_kotlin;
mod grpc_target;
mod java;
mod jest;
mod json_config;
mod npm_dependency_versions;
mod jquery_markup;
mod js_loop_work;
mod mcp_config;
mod kotlin_ownership;
pub(super) mod kotlin_syntax;
mod node_boundaries;
mod node_io_boundaries;
mod node_security;
mod node_streams;
mod sdk_credentials;
mod node_tls;
mod node_zlib;
pub(super) mod outbox;
mod php_laravel;
mod php_symfony;
mod php_cors;
mod php_hash_loose;
mod php_wordpress_nonce;
mod prisma;
mod promise_value;
mod private_paths;
mod repeated_query;
pub(super) mod python;
mod rabbitmq;
mod rails_config;
mod react;
mod request_sinks;
pub(super) mod react_localization;
pub(super) mod route_policy;
mod ruby_http;
mod ruby_integer;
mod ruby_digest_security;
mod ruby_jwt;
mod ruby_sdk_credentials;
mod ruby_openssl;
mod ruby_syntax;
mod ruby_transport;
mod scala_play_config;
mod scala_source;
mod testing_library;
mod unused_declarations;
pub(super) mod web;
mod web_cleartext;
mod web_source_policy;
mod web_evaluation;
mod web_local_writes;
mod web_markup;
mod web_message_receive;
mod web_navigation;
mod web_postmessage;
mod web_syntax;

pub use go_cancel::run_go_tls_minimum_policy;
pub(super) use go_cancel::GO_TLS_MINIMUM_POLICY;
pub use java::run_nullability_regressions;
pub(in crate::analyzers) use java::TrustCallbacks;
pub use mcp_config::RULE_ID as MCP_CONFIG_LITERAL_CREDENTIAL_RULE_ID;
pub use outbox::run_outbox_policy;
pub(in crate::analyzers) use python::{COOKIE_POLICY, CSRF_POLICY};
pub use python::{run_pyramid_cookie_policy, run_pyramid_csrf_policy};
pub use react_localization::run_react_localization;
pub use route_policy::run_express_route_policy;

pub(super) fn go_transaction_write_finding(rule_id: &str, anchor: &Location) -> Option<AgentFinding> {
    (rule_id == go_cancel::TRANSACTION_RULE.id)
        .then(|| go_cancel::TRANSACTION_RULE.finding(anchor.clone(), Vec::new()))
}

use std::path::Path;

use autoreview_langsupport::Language;
use autoreview_schema::{
    AgentFinding, FindingSource, FindingSourceKind, Location, LocationRange, Severity, Side,
};
use tree_sitter::{Node, Parser, Tree};

use super::ast_grep::{RuleCatalogEntry, RuleDefinition};

fn rules() -> impl Iterator<Item = &'static Rule> {
    [
        &ai_output_budget::ANTHROPIC_REQUIRED,
        &ai_refusal::ANTHROPIC_REFUSAL,
        &ai_refusal::OPENAI_REFUSAL,
        &ai_system_instructions::ANTHROPIC_INSTRUCTION,
        &ai_system_instructions::GEMINI_INSTRUCTION,
        &ai_system_instructions::OPENAI_CHAT_INSTRUCTION,
        &ai_safety_settings::COHERE,
        &ai_safety_settings::GEMINI,
        &ai_safety_settings::MISTRAL,
        &ai_toolchain_policies::CLAUDE_ENDPOINT,
        &ai_toolchain_policies::IDE_EXECUTABLE,
        &express_middleware_policy::DIRECTORY,
        &express_middleware_policy::REVOCATION,
        &web_source_policy::ARGON2_TYPE,
        &npm_dependency_versions::RULE,
        &ai_output_budget::OPENAI_BUDGET,
        &ai_attribution::OPENAI_SAFETY_IDENTIFIER,
        &ai_attribution::ANTHROPIC_USER_ID,
        &go_cancel::RULE,
        &go_cancel::CHANNEL_MUTEX_RULE,
        &go_cancel::GOROUTINE_LOCAL_CHANNEL_RULE,
        &go_cancel::SHARED_HTTP_URL,
        &go_cancel::SPAN_RULE,
        &go_cancel::TRACE_PARENT_RULE,
        &go_cancel::TRANSACTION_RULE,
        &go_cancel::HTTP_RULE,
        &go_cancel::DIRECTORY_LISTING,
        &go_cancel::WEBSOCKET_ORIGIN,
        &go_cancel::CLEARTEXT_SEND,
        &go_cancel::CLEARTEXT_CONSTRUCTOR,
        &go_cancel::REVERSE_PROXY_DIRECTOR_RULE,
        &go_cancel::HTTP_REQUEST_DECOMPRESSION_RULE,
        &go_cancel::FILESYSTEM_PATH_RULE,
        &go_cancel::PRIVATE_PATH_PERMISSIONS,
        &go_cancel::THIRD_PARTY_SEND,
        &go_cancel::TEMPLATE_RULE,
        &go_cancel::HTML_RESPONSE_RULE,
        &go_cancel::LITERAL_CONDITION,
        &go_cancel::REPEATED_ELSE_IF,
        &go_cancel::IDENTICAL_BRANCHES,
        &go_cancel::NARROWING_RULE,
        &go_cancel::LOOP_CLOSURE_RULE,
        &go_cancel::TLS_RULE,
        &go_cancel::CIPHER_RULE,
        &go_cancel::PROTOCOL_RULE,
        &go_cancel::GRPC_TRANSPORT_RULE,
        &go_cancel::stream_contracts::GRPC_STATUS,
        &go_cancel::stream_contracts::REQUEUE_ERROR,
        &go_cancel::stream_contracts::PGX_BATCH,
        &go_cancel::stream_contracts::PGX_COMMIT_ROLLBACK,
        &go_cancel::stream_contracts::REENTRANT_GROUP,
        &go_cancel::stream_contracts::RETURNED_BODY,
        &go_cancel::stream_contracts::GIN_COPIED_RESPONSE,
        &go_cancel::listeners::EXPLICIT_BIND,
        &go_cancel::listeners::HTTP_TLS,
        &go_cancel::listeners::GRPC_TLS,
        &go_cancel::DES_RULE,
        &go_cancel::HASH_RULE,
        &go_cancel::RC4_RULE,
        &go_cancel::RSA_RULE,
        &digest_policy::RULE,
        &web_source_policy::DIALOG,
        &web_source_policy::JSX_SPREAD,
        &go_cancel::RANGE_ASSERT_RULE,
        &unused_declarations::GO,
        &unused_declarations::JAVA_METHOD,
        &unused_declarations::JAVA_TYPE,
        &unused_declarations::TYPESCRIPT,
        &repeated_query::GO,
        &repeated_query::JAVA,
        &repeated_query::TYPESCRIPT,
        &java::SPRING_RULE,
        &java::SPRING_REQUEST_MAPPING_RULE,
        &java::HIBERNATE_RULE,
        &java::FIXED_SIZE_LIST_RULE,
        &java::SPEL_RULE,
        &java::XML_FACTORY_RULE,
        &java::LEGACY_PROTOCOLS_RULE,
        &java::UNSAFE_RENEGOTIATION_RULE,
        &java::APACHE_CLEARTEXT,
        &java::APACHE_DEPRECATED,
        &java::KOTLIN_APACHE_DEPRECATED,
        &gradle_kotlin::RULE,
        &apex_loops::DML,
        &apex_loops::SOQL,
        &apex_loops::SOSL,
        &apex_loops::METERED_CALL,
        &apex_contracts::INSTANCE_URL,
        &apex_contracts::CLEARTEXT,
        &apex_contracts::FIXED_KEY,
        &apex_contracts::FIXED_IV,
        &apex_source_policy::GLOBAL,
        &apex_source_policy::SHARING,
        &apex_contracts::NAMED_CREDENTIAL,
        &java::APACHE_OLD_PROTOCOL,
        &java::POSIX_PERMISSIONS_RULE,
        &java::SQL_CONSTRUCTED,
        &java::SQL_RUNTIME,
        &java::JNDI_CONSTRUCTED_FILTER_RULE,
        &java::JNDI_ANONYMOUS_PRINCIPAL,
        &java::JNDI_EMPTY_SIMPLE_PASSWORD,
        &java::MONGODB_NOSQLI_RULE,
        &java::WEAK_HASH_RULE,
        &java::SPRING_PASSWORD_MD5_RULE,
        &java::DIGEST_HEX_RULE,
        &java::NULL_CIPHER_RULE,
        &java::KOTLIN_DIGEST_HEX,
        &java::KOTLIN_NULL_CIPHER,
        &java::KOTLIN_RSA_KEY_SIZE,
        &java::KOTLIN_COMMONS_DIGEST,
        &java::RSA_KEY_SIZE_RULE,
        &java::BLOWFISH_KEY_SIZE_RULE,
        &java::CIPHER_ECB_RULE,
        &java::CIPHER_DEFAULT_AES_RULE,
        &java::CIPHER_WEAK_RULE,
        &java::DES_RULE,
        &java::DESEDE_RULE,
        &java::RSA_NO_PADDING_RULE,
        &java::SSL_CONTEXT_OBSOLETE_RULE,
        &java::OTEL_RULE,
        &java::CONSTRUCTOR_RULE,
        &java::EXECUTOR_SHUTDOWN_RULE,
        &java::CACHED_FAILURE,
        &java::CLOSE_FROM_TASK,
        &java::STALE_READER,
        &java::JDBC_WRONG_COLUMN,
        &java::JDBC_REEXECUTED,
        &java::KOTLIN_JDBC_NULL_CHECK,
        &java::KOTLIN_JDBC_REEXECUTION,
        &java::NIO_PARTIAL_WRITE,
        &java::NIO_ACTIVE_VIEW,
        &java::DECOMPRESSION_RULE,
        &java::HTTP_BODY_OWNERSHIP,
        &java::WEBFLUX_BUFFER_OWNERSHIP,
        &java::FUTURE_CLOSE_RULE,
        &kotlin_ownership::TIMEOUT,
        &kotlin_ownership::STATE_FLOW,
        &kotlin_ownership::CALLBACK_FLOW,
        &kotlin_ownership::STARTUP,
        &kotlin_ownership::UPDATE,
        &kotlin_ownership::COMPLETION_EMISSION,
        &kotlin_ownership::WRONG_SCHEDULER,
        &java::PAGINATION_RULE,
        &java::SERVLET_COOKIE_HTTP_ONLY,
        &java::SERVLET_COOKIE_SECURE,
        &java::NULLABILITY_REGRESSION_RULE,
        &java::ASSIGNED_CONDITION_RULE,
        &java::CONSTANT_CONDITION_RULE,
        &java::SELF_COMPARISON_RULE,
        &java::SERVLET_CORS_RULE,
        &jest::RULE,
        &testing_library::USER_EVENT_RULE,
        &testing_library::WAIT_FOR_RULE,
        &testing_library::async_results::RULE,
        &node_tls::RULE,
        &web::grpc::RULE,
        &node_tls::JAVASCRIPT_RULE,
        &node_tls::TYPESCRIPT_RULE,
        &react::dom_root::RULE,
        &react::effect_contract::ASYNC_SETUP,
        &react::effect_contract::INVALID_CLEANUP,
        &react::observer::RULE,
        &react::INTERVAL_RULE,
        &react::LISTENER_RULE,
        &react::STATE_NOOP_RULE,
        &react::PROP_SNAPSHOT_RULE,
        &react::migration::FIND_DOM_NODE,
        &react::migration::CLASS_LIFECYCLE,
        &react::migration::STYLED_DURING_RENDER,
        &prisma::RULE,
        &rabbitmq::RULE,
        &go_cancel::JWT_RULE,
        &go_cancel::JWT_PARSE_UNVERIFIED_RULE,
        &go_cancel::ARCHIVE_RULE,
        &go_cancel::PPROF_RULE,
        &go_cancel::LIBXML2_ENTITY_SUBSTITUTION,
        &go_cancel::TELNET_CLEARTEXT,
        &go_cancel::FTP_CLEARTEXT,
        &go_cancel::SQL_FORMAT_RULE,
        &go_cancel::SSH_RULE,
        &go_cancel::TEMP_RULE,
        &go_cancel::COOKIE_RULE,
        &go_cancel::GORILLA_RULE,
        &web_cleartext::RULE,
        &web_cleartext::NODE_HTTP_RULE,
        &web_cleartext::GOT_RULE,
        &web_cleartext::NODE_REST_CLIENT_RULE,
        &web_cleartext::NODE_FTP_RULE,
        &web_cleartext::NODE_TELNET_RULE,
        &web_cleartext::WEBSOCKET_RULE,
        &web_markup::DOM_RULE,
        &web_markup::REACT_RULE,
        &jquery_markup::RULE,
        &web_markup::REACT_MARKDOWN_RULE,
        &web_postmessage::RULE,
        &web_message_receive::RULE,
        &web_navigation::RULE,
        &web_evaluation::RULE,
        &web_local_writes::RULE,
        &web_syntax::DEBUGGER,
        &web_syntax::IDENTICAL_TERNARY,
        &web_syntax::WRITES_UNDEFINED,
        &web_syntax::UNEXPANDED_PLACEHOLDER,
        &web_syntax::STABLE_SELF_COMPARISON,
        &web_syntax::STRINGIFIED_OBJECT_KEY,
        &node_zlib::RULE,
        &node_streams::CHUNK_DECODING,
        &node_streams::BACKPRESSURE,
        &async_io::BODY_DEADLINE,
        &async_io::PIPELINE_SUCCESS,
        &js_loop_work::BUFFER_COPY,
        &js_loop_work::SET_REBUILD,
        &browser_lifecycle::OBJECT_URL,
        &browser_lifecycle::ABORT_LISTENER,
        &node_boundaries::CREDENTIAL_LOG,
        &node_boundaries::RACE_TIMER,
        &async_scheduling::LIMIT_AFTER_FETCH,
        &async_scheduling::EXIT_DURING_TERMINATION,
        &node_io_boundaries::DECODED_LIMIT,
        &node_io_boundaries::EARLY_RESPONSE,
        &node_tls::server::RULE,
        &node_tls::sequelize::CERTIFICATE,
        &node_tls::sequelize::MINIMUM,
        &node_tls::sequelize::EXPLICIT,
        &angularjs_sce::DISABLED,
        &angularjs_sce::RESOURCE,
        &angularjs_sce::RUNTIME_TRUST,
        &mustache::RULE,
        &php_laravel::SESSION_HTTP_ONLY,
        &php_laravel::SAME_SITE_INCOMPATIBLE,
        &php_laravel::SECURE_POLICY,
        &php_laravel::DOMAIN_POLICY,
        &php_laravel::SAME_SITE_POLICY,
        &php_laravel::LIFETIME_POLICY,
        &php_cors::WILDCARD_ORIGIN,
        &php_symfony::CSRF,
        &php_symfony::CORS,
        &php_hash_loose::LOOSE_HASH_EQUALITY,
        &php_wordpress_nonce::DISCARDED_NONCE_CHECK,
        &mcp_config::RULE,
        &claude_settings::AUTO_APPROVAL,
        &claude_settings::WEAKER_SANDBOX,
        &csharp_checks::DOUBLE_EPSILON,
        &csharp_checks::INTERPOLATED_MESSAGE,
        &csharp_checks::INFINITE_TIMEOUT,
        &csharp_checks::OBSOLETE_X509_PRIVATE_KEY,
        &csharp_checks::X509_SUBJECT_ONLY,
        &elixir_checks::REQUEST_ATOM,
        &scala_play_config::CSRF_HEADERS_BYPASS,
        &scala_play_config::SESSION_COOKIE_SECURE_DISABLED,
        &scala_source::INDEX_BOUND,
        &scala_source::COMPILER_DIAGNOSTICS,
    ]
    .into_iter()
    .chain(fetch::RULES)
    .chain([&angular_sanitizer::RULE])
    .chain([&nestjs_cors::RULE])
    .chain([&nestjs_cors::REGEX_RULE])
    .chain([&react_jwt_route::RULE])
    .chain([&react_href::RULE])
    .chain(aws_cdk::RULES)
    .chain(csharp_checks::CRYPTO_RULES)
    .chain(csharp_checks::DESERIALIZATION_RULES)
    .chain(csharp_checks::IDENTITY_MODEL_RULES)
    .chain(csharp_checks::HOSTING_RULES)
    .chain(csharp_checks::INTEROP_RULES)
    .chain(csharp_checks::XML_RULES)
    .chain(discarded_strings::RULES)
    .chain(promise_value::RULES)
    .chain(node_security::RULES.iter().copied())
    .chain([
        &sdk_credentials::PYTHON,
        &sdk_credentials::NODE,
        &sdk_credentials::JAVA,
        &sdk_credentials::RUBY,
        &go_cancel::GO_SDK,
        &sdk_credentials::ASSIGNMENT,
    ])
    .chain(rails_config::RULES)
    .chain([&ruby_integer::RULE, &rails_config::MODEL_FORMAT_RULE])
    .chain(java::JDK_TRANSPORT_RULES)
    .chain(std::iter::once(&java::UNIREST_TRANSPORT_RULE))
    .chain(java::JVM_PLAIN_SOCKET_RULES)
    .chain(java::COMMONS_NET_RULES)
    .chain([&java::SMTP_SESSION_RULE])
    .chain([&java::SPRING_RESTTEMPLATE_RULE])
    .chain(java::AUTH0_JWT_RULES)
    .chain(java::JJWT_RULES)
    .chain([&java::REGEX_PARAMETER_RULE])
    .chain(java::EXPRESSION_EVALUATOR_RULES)
    .chain(java::FIXED_PARAMETER_RULES)
    .chain(go_cancel::JWT_SIGNING_RULES)
    .chain(rails_config::SESSION_RULES)
    .chain(std::iter::once(&rails_config::LEGACY_SECRETS_RULE))
    .chain(std::iter::once(&rails_config::HTTP_BASIC_RULE))
    .chain(std::iter::once(&rails_config::LOGGING_RULE))
    .chain(ruby_openssl::RULES)
    .chain(ruby_jwt::RULES)
    .chain([&ruby_digest_security::MD5_PASSWORD])
    .chain(ruby_transport::RULES)
    .chain(ruby_http::RULES)
    .chain(request_sinks::rules())
    .chain(python::RULES.iter().copied())
    .chain(c_checks::RULES)
}

pub(crate) fn rule_summaries() -> impl Iterator<Item = (&'static str, &'static str, &'static str)> {
    rules().map(|rule| (rule.id, rule.category, rule.message))
}

pub(super) fn semantic_ids() -> impl Iterator<Item = String> {
    rules().map(|rule| rule.id.to_owned())
}

pub(super) fn catalog_entries() -> impl Iterator<Item = RuleCatalogEntry> {
    rules().map(|rule| RuleCatalogEntry {
        id: rule.id.into(),
        kind: "framework".into(),
        category: rule.category.into(),
        subcategories: rule
            .subcategories
            .iter()
            .map(|label| (*label).into())
            .collect(),
    })
}

pub(super) fn definition(id: &str) -> Option<RuleDefinition> {
    let rule = rules().find(|rule| rule.id == id)?;
    let mut metadata = serde_json::json!({
        "id": rule.id, "kind": "framework", "category": rule.category, "semantic": true,
        "message": rule.message, "references": [rule.reference],
        "metadata": rule.metadata(),
    });
    if let Some(setting) = rule_policy_setting(id) {
        metadata["enabledBy"] = serde_json::json!(setting);
    }
    Some(RuleDefinition {
        id: rule.id.into(),
        source_label: "builtin".into(),
        kind: "framework".into(),
        category: rule.category.into(),
        semantic: true,
        yaml: serde_yaml::to_string(&metadata).ok()?,
    })
}

fn rule_policy_setting(id: &str) -> Option<&'static str> {
    match id {
        id if id == ai_output_budget::OPENAI_BUDGET.id => Some(ai_output_budget::OPENAI_POLICY_SETTING),
        id if ai_attribution::checks_rule(id) => Some(ai_attribution::POLICY_SETTING),
        id if ai_safety_settings::checks_rule(id) => Some(ai_safety_settings::SETTING),
        id if id == ai_toolchain_policies::CLAUDE_ENDPOINT.id => Some(ai_toolchain_policies::CLAUDE_SETTING),
        id if id == ai_toolchain_policies::IDE_EXECUTABLE.id => Some(ai_toolchain_policies::IDE_SETTING),
        id if id == npm_dependency_versions::RULE.id => Some(npm_dependency_versions::SETTING),
        id if id == node_security::aead::EXPLICIT_TAG_LENGTH.id => {
            Some(node_security::aead::TAG_LENGTH_SETTING)
        }
        id if id == node_tls::sequelize::EXPLICIT.id => Some(node_tls::sequelize::EXPLICIT_SETTING),
        id if id == web_source_policy::ARGON2_TYPE.id => Some(web_source_policy::ARGON2_SETTING),
        id if express_middleware_policy::checks_rule(id) => Some(express_middleware_policy::SETTING),
        id if id == go_cancel::PRIVATE_PATH_PERMISSIONS.id => Some(go_cancel::PERMISSIONS_POLICY),
        id if id == go_cancel::listeners::EXPLICIT_BIND.id => {
            Some(go_cancel::listeners::EXPLICIT_BIND_SETTING)
        }
        id if id == digest_policy::RULE.id => Some(digest_policy::SETTING),
        id if id == aws_cdk::EXPLICIT_BUCKET_ENCRYPTION.id => {
            Some(aws_cdk::EXPLICIT_BUCKET_ENCRYPTION_SETTING)
        }
        id if id == aws_cdk::CODEBUILD_BADGE.id => Some(aws_cdk::CODEBUILD_BADGE_SETTING),
        id if id == web_source_policy::DIALOG.id => Some(web_source_policy::DIALOG_SETTING),
        id if id == web_source_policy::JSX_SPREAD.id => Some(web_source_policy::JSX_SETTING),
        id if id == apex_source_policy::GLOBAL.id => Some(apex_source_policy::GLOBAL_SETTING),
        id if id == apex_source_policy::SHARING.id => Some(apex_source_policy::SHARING_SETTING),
        id if id == apex_contracts::NAMED_CREDENTIAL.id => Some(apex_contracts::NAMED_CREDENTIAL_SETTING),
        id if [go_cancel::listeners::HTTP_TLS.id, go_cancel::listeners::GRPC_TLS.id].contains(&id) => {
            Some(go_cancel::listeners::LISTENER_TLS_SETTING)
        }
        id if id == python::PRIVATE_PATH_PERMISSIONS.id => Some(python::PRIVATE_PATH_PERMISSIONS_SETTING),
        id if php_laravel::is_policy(id) => Some(php_laravel::POLICY_SETTING),
        id if id == php_symfony::CSRF.id => Some(php_symfony::CSRF_SETTING),
        id if id == php_symfony::CORS.id => Some(php_symfony::CORS_SETTING),
        python::DRF_THROTTLE_POLICY_ID => Some(python::DRF_THROTTLE_POLICY_SETTING),
        python::DASK_ENCRYPTION_POLICY_ID => Some(python::DASK_ENCRYPTION_POLICY_SETTING),
        python::TEXT_ENCODING_POLICY_ID => Some(python::TEXT_ENCODING_POLICY_SETTING),
        python::LIBRARY_VERSION_POLICY_ID => Some(python::LIBRARY_VERSION_POLICY_SETTING),
        python::DJANGO_MINIMUM_VERSION_POLICY_ID => Some("artifactChecks.djangoMinimumVersion"),
        python::DJANGO_RESPONSE_COOKIE_POLICY_ID => Some(python::DJANGO_RESPONSE_COOKIE_POLICY_SETTING),
        "python-django-csrf-exempt-session-post" => Some("artifactChecks.djangoCsrfExemptSessionPosts"),
        python::BASE_METHOD_POLICY_ID => Some(python::BASE_METHOD_POLICY_SETTING),
        id if id == web_syntax::STRINGIFIED_OBJECT_KEY.id => Some("artifactChecks.javascriptStringifiedObjectKeys"),
        _ => python::django_field_policy_setting(id).or_else(|| python::crypto_policy_setting(id)),
    }
}

/// Whether a rule reads repository artifact settings when scanning a snapshot.
pub fn reads_repository_policy(id: &str) -> bool {
    rule_policy_setting(id).is_some()
        || [java::SERVLET_COOKIE_HTTP_ONLY.id, java::SERVLET_COOKIE_SECURE.id].contains(&id)
}

pub fn run_framework_checks(root: &Path, changed: &[String]) -> Vec<AgentFinding> {
    run_framework_checks_with_cookie_names(root, changed, &[])
}

pub fn run_framework_checks_with_cookie_names(
    root: &Path,
    changed: &[String],
    java_servlet_session_cookie_names: &[String],
) -> Vec<AgentFinding> {
    review_framework_checks(root, changed, java_servlet_session_cookie_names).findings
}

#[derive(Default)]
pub struct FrameworkReview {
    pub findings: Vec<AgentFinding>,
    pub coverage: Vec<autoreview_schema::AnalysisCoverageIssue>,
    sensitive: super::sensitive_excerpts::SensitiveExcerpts,
}

impl FrameworkReview {
    pub fn redact_excerpts(&self, findings: &mut [AgentFinding]) {
        self.sensitive.redact_details(findings);
    }

    /// Whether credential data stands in lines `first` to `last` of `path`.
    pub fn covers_credential(&self, path: &str, first: u32, last: u32) -> bool {
        self.sensitive.covers(path, first, last)
    }
}

pub fn review_framework_checks(
    root: &Path,
    changed: &[String],
    java_servlet_session_cookie_names: &[String],
) -> FrameworkReview {
    let config = autoreview_schema::artifact_config::ArtifactChecksConfig {
        java_servlet_session_cookie_names: java_servlet_session_cookie_names.to_vec(),
        ..Default::default()
    };
    review_framework_checks_with_config(root, changed, &config)
}

pub fn review_framework_checks_with_config(
    root: &Path,
    changed: &[String],
    config: &autoreview_schema::artifact_config::ArtifactChecksConfig,
) -> FrameworkReview {
    review_source_checks(root, changed, config, false)
}

/// Static diff and rule replay also include design and performance smells.
pub fn review_with_cross_file_smells(
    root: &Path,
    changed: &[String],
    config: &autoreview_schema::artifact_config::ArtifactChecksConfig,
) -> FrameworkReview {
    review_source_checks(root, changed, config, true)
}

fn review_source_checks(
    root: &Path,
    changed: &[String],
    config: &autoreview_schema::artifact_config::ArtifactChecksConfig,
    cross_file_smells: bool,
) -> FrameworkReview {
    let mut sensitive = super::sensitive_excerpts::SensitiveExcerpts::default();
    let mut coverage = Vec::new();
    let laravel_sessions =
        php_laravel::Policy::compile(&config.laravel_session_cookies, &mut coverage);
    let symfony = php_symfony::Policy::compile(config, &mut coverage);
    let mut findings = go_cancel::run_with_sensitive_excerpts(
        root,
        changed,
        &mut sensitive,
        cross_file_smells.then_some(&mut coverage),
    );
    findings.extend(go_cancel::run_private_path_permissions(
        root,
        changed,
        &config.go_private_path_permissions,
        &mut coverage,
    ));
    findings.extend(go_cancel::listeners::run(root, changed, config, &mut coverage));
    findings.extend(digest_policy::run(
        root,
        changed,
        &config.digest_minimum_256_paths,
        &mut coverage,
    ));
    findings.extend(python::run_private_path_permissions(
        root,
        changed,
        &config.python_private_path_permissions,
        &mut coverage,
    ));
    findings.extend(rails_config::inspect_legacy_secrets(
        root,
        changed,
        &mut sensitive,
    ));
    findings.extend(java::run_with_cookie_names(
        root,
        changed,
        &config.java_servlet_session_cookie_names,
        &mut sensitive,
        cross_file_smells.then_some(&mut coverage),
    ));
    findings.extend(scala_play_config::run(root, changed));
    findings.extend(scala_source::run(
        root,
        changed,
        &config.scala_compile_diagnostics_paths,
        &mut coverage,
    ));
    findings.extend(apex_loops::run(root, changed, config, &mut coverage));
    findings.extend(run_sources(
        root,
        changed,
        |language| language != Language::Python,
        |path, source, syntax, language| {
            let mut findings = discarded_strings::inspect(path, source, syntax, language);
            if cross_file_smells {
                findings.extend(unused_declarations::inspect(path, source, syntax, language, &mut coverage));
            }
            if language == Language::Kotlin {
                findings.extend(java::inspect_kotlin_jca(path, source, syntax));
                findings.extend(java::inspect_kotlin_jdbc(path, source, syntax));
                findings.extend(kotlin_ownership::inspect(path, source, syntax));
                findings.extend(gradle_kotlin::inspect(path, source, syntax, &mut sensitive));
            } else if language == Language::Ruby {
                findings.extend(sdk_credentials::assignment_findings(path, source, syntax, &mut sensitive));
                findings.extend(rails_config::inspect(path, source, syntax));
                findings.extend(rails_config::inspect_model_format(
                    root, path, source, syntax,
                ));
                findings.extend(ruby_integer::inspect(path, source, syntax));
                findings.extend(rails_config::inspect_session(
                    path,
                    source,
                    syntax,
                    &mut sensitive,
                ));
                findings.extend(rails_config::inspect_http_basic(
                    root,
                    path,
                    source,
                    syntax,
                    &mut sensitive,
                ));
                findings.extend(rails_config::inspect_logging(path, source, syntax));
                findings.extend(ruby_openssl::inspect(path, source, syntax, &mut sensitive));
                findings.extend(ruby_http::inspect(path, source, syntax));
                findings.extend(ruby_digest_security::inspect(path, source, syntax));
                findings.extend(ruby_jwt::inspect(path, source, syntax, &mut sensitive));
                findings.extend(ruby_sdk_credentials::inspect(path, source, syntax, &mut sensitive));
                findings.extend(ruby_transport::inspect(
                    path,
                    source,
                    syntax,
                    &mut sensitive,
                ));
            } else if language == Language::Php {
                findings.extend(php_laravel::inspect(root, path, source, syntax, &laravel_sessions));
                findings.extend(php_symfony::inspect(root, path, source, syntax, &symfony));
                findings.extend(php_cors::inspect(path, source, syntax));
                findings.extend(php_hash_loose::inspect(path, source, syntax));
                findings.extend(php_wordpress_nonce::inspect(path, source, syntax));
            } else if language == Language::CSharp {
                findings.extend(csharp_checks::inspect(root, path, source, syntax));
            } else if language == Language::Elixir {
                findings.extend(elixir_checks::inspect(path, source, syntax));
            }
            findings
        },
    ));
    findings.extend(python::run_with_config(root, changed, config, &mut sensitive));
    findings.extend(python::run_crypto_policies(root, changed, config, &mut coverage));
    findings.extend(python::run_django_response_cookie_policy(
        root,
        changed,
        &config.django_response_cookies,
        &mut coverage,
    ));
    findings.extend(python::run_django_csrf_session_policy(
        root,
        changed,
        &config.django_csrf_exempt_session_posts,
        &mut coverage,
    ));
    findings.extend(ai_attribution::run(root, changed, &config.ai_sdk_attribution, &mut coverage));
    findings.extend(ai_system_instructions::run(
        root,
        changed,
        &config.ai_system_instruction_paths,
        &mut coverage,
    ));
    findings.extend(ai_safety_settings::run(
        root,
        changed,
        &config.ai_safety_setting_scopes,
        &mut coverage,
    ));
    findings.extend(express_middleware_policy::run(
        root,
        changed,
        &config.express_middleware_policies,
        &mut coverage,
    ));
    findings.extend(web_source_policy::run(root, changed, config, &mut coverage));
    findings.extend(c_checks::run(root, changed));
    let mut web_queries = cross_file_smells.then(|| web::repeated_queries::Queries::new(root));
    let session_cookies =
        node_security::session_cookie::Policy::new(&config.express_session_cookies, &mut coverage);
    findings.extend(web::run(root, changed, |path, source, file| {
        let mut web_findings = react::inspect(path, source, file);
        web_findings.extend(sdk_credentials::assignment_findings(path, source, file, &mut sensitive));
        if let Some(queries) = &mut web_queries {
            web_findings.extend(queries.inspect(path, source, file, &mut coverage));
        }
        web_findings.extend(react_jwt_route::inspect(path, source, file));
        web_findings.extend(react_href::inspect(path, source, file));
        web_findings.extend(angular_sanitizer::inspect(path, source, file));
        web_findings.extend(angularjs_sce::inspect(path, source, file));
        web_findings.extend(nestjs_cors::inspect(path, source, file));
        web_findings.extend(mustache::inspect(path, source, file));
        web_findings.extend(prisma::inspect(path, source, file));
        web_findings.extend(ai_output_budget::inspect_node(path, source, file, config.open_ai_chat_completion_budget));
        web_findings.extend(ai_refusal::inspect(path, source, file));
        web_findings.extend(rabbitmq::inspect(path, source, file));
        web_findings.extend(aws_cdk::inspect(path, source, file));
        web_findings.extend(jest::inspect(root, path, source, file));
        web_findings.extend(testing_library::inspect(root, path, source, file));
        web_findings.extend(node_security::inspect(
            path,
            source,
            file,
            &mut sensitive,
            &session_cookies,
        ));
        web_findings.extend(node_tls::inspect(path, source, file));
        web_findings.extend(node_tls::sequelize::inspect(root, path, source, file));
        web_findings.extend(web::grpc::inspect(path, source, file));
        web_findings.extend(node_zlib::inspect(path, source, file));
        web_findings.extend(node_streams::inspect(path, source, file));
        web_findings.extend(async_io::inspect(path, source, file));
        web_findings.extend(js_loop_work::inspect(path, source, file));
        web_findings.extend(browser_lifecycle::inspect(path, source, file));
        web_findings.extend(node_boundaries::inspect(path, source, file));
        web_findings.extend(async_scheduling::inspect(path, source, file));
        web_findings.extend(node_io_boundaries::inspect(path, source, file));
        web_findings.extend(fetch::inspect(path, source, file));
        web_findings.extend(web_cleartext::inspect(path, source, file));
        web_findings.extend(web_cleartext::inspect_node_http(path, source, file));
        web_findings.extend(web_cleartext::inspect_got(path, source, file));
        web_findings.extend(web_cleartext::inspect_node_rest_client(path, source, file));
        web_findings.extend(web_cleartext::inspect_node_transfer(path, source, file));
        web_findings.extend(promise_value::inspect(path, source, file));
        web_findings.extend(web_markup::inspect(path, source, file));
        web_findings.extend(jquery_markup::inspect(path, source, file));
        web_findings.extend(web_postmessage::inspect(path, source, file));
        web_findings.extend(web_message_receive::inspect(path, source, file));
        web_findings.extend(web_navigation::inspect(path, source, file));
        web_findings.extend(web_evaluation::inspect(path, source, file));
        web_findings.extend(web_local_writes::inspect(path, source, file));
        web_findings.extend(web_syntax::inspect(path, source, file));
        web_findings.extend(web_syntax::inspect_expressions(path, source, file, config.javascript_stringified_object_keys));
        web_findings.extend(request_sinks::inspect(path, source, file));
        web_findings
    }));
    findings.extend(mcp_config::run(root, changed, &mut sensitive));
    findings.extend(claude_settings::run(root, changed));
    findings.extend(ai_toolchain_policies::run(root, changed, config, &mut coverage));
    findings.extend(npm_dependency_versions::run(
        root,
        changed,
        &config.npm_exact_dependency_versions,
        &mut coverage,
    ));
    sensitive.redact(&mut findings);
    FrameworkReview {
        findings,
        coverage,
        sensitive,
    }
}

struct Rule {
    id: &'static str,
    category: &'static str,
    subcategories: &'static [&'static str],
    title: &'static str,
    message: &'static str,
    reference: &'static str,
}

impl Rule {
    fn finding_at<'tree>(
        &self,
        path: &str,
        source: &str,
        anchor: Node<'tree>,
        evidence: impl IntoIterator<Item = Node<'tree>>,
    ) -> AgentFinding {
        self.finding(
            location(path, anchor, source),
            evidence.into_iter().map(|node| location(path, node, source)).collect(),
        )
    }

    fn metadata(&self) -> std::collections::HashMap<String, serde_json::Value> {
        super::artifact_policy::rule_metadata(self.reference, self.subcategories)
    }

    fn finding(&self, anchor: Location, related: Vec<Location>) -> AgentFinding {
        AgentFinding {
            source: FindingSource {
                kind: FindingSourceKind::Analyzer,
                tool: "autoreview-frameworks".into(),
                rule_id: Some(self.id.into()),
                aspect: None,
                backend: None,
            },
            category: self.category.into(),
            severity: Severity::Medium,
            confidence: 0.8,
            title: self.title.into(),
            message: self.message.into(),
            location: anchor,
            related_locations: (!related.is_empty()).then_some(related),
            suggestion: None,
            tags: None,
            meta: Some(self.metadata()),
            suggested_patch: None,
        }
    }
}

fn location(path: &str, node: Node<'_>, source: &str) -> Location {
    Location {
        path: path.into(),
        range: LocationRange {
            start_line: node.start_position().row as u32 + 1,
            end_line: Some(node.end_position().row as u32 + 1),
            ..Default::default()
        },
        snippet: text(node, source).lines().next().unwrap_or("").into(),
        side: Side::New,
    }
}

pub(super) fn text<'s>(node: Node<'_>, source: &'s str) -> &'s str {
    node.utf8_text(source.as_bytes()).unwrap_or("")
}

fn run_sources(
    root: &Path,
    paths: &[String],
    accepts: impl Fn(autoreview_langsupport::Language) -> bool,
    mut check: impl FnMut(&str, &str, Node<'_>, autoreview_langsupport::Language) -> Vec<AgentFinding>,
) -> Vec<AgentFinding> {
    let Ok(root) = root.canonicalize() else {
        return Vec::new();
    };
    let mut findings = Vec::new();
    for path in paths {
        let absolute = root.join(path);
        let Some(language) = autoreview_langsupport::language_for_path(&absolute)
            .filter(|language| accepts(*language))
        else {
            continue;
        };
        let Some(mut parser) = autoreview_langsupport::parser_for(language) else {
            continue;
        };
        let Some(resolved) = absolute
            .canonicalize()
            .ok()
            .filter(|file| file.starts_with(&root))
        else {
            continue;
        };
        if !absolute.symlink_metadata().is_ok_and(|meta| meta.is_file()) {
            continue;
        }
        let Some((source, tree)) = parse_source(&mut parser, &resolved) else {
            continue;
        };
        findings.extend(check(path, &source, tree.root_node(), language));
    }
    findings
}

fn parse_source(parser: &mut Parser, path: &Path) -> Option<(String, Tree)> {
    let source = std::fs::read_to_string(path).ok()?;
    let tree = parser.parse(&source, None)?;
    (!tree.root_node().has_error()).then_some((source, tree))
}

fn adjacent_statement<'tree>(
    node: Node<'tree>,
    advance: fn(&Node<'tree>) -> Option<Node<'tree>>,
) -> Option<Node<'tree>> {
    std::iter::successors(advance(&node), advance).find(|part| !part.is_extra())
}

fn only_statement(node: Node<'_>) -> Option<Node<'_>> {
    let mut children = children(node).filter(|node| !node.is_extra());
    let first = children.next()?;
    children.next().is_none().then_some(first)
}

pub(super) fn children(node: Node<'_>) -> impl DoubleEndedIterator<Item = Node<'_>> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .collect::<Vec<_>>()
        .into_iter()
}

fn same_syntax(left: Node<'_>, right: Node<'_>, source: &str) -> bool {
    let mut pairs = vec![(left, right)];
    while let Some((left, right)) = pairs.pop() {
        if left.kind() != right.kind() {
            return false;
        }
        if left.child_count() == 0 && right.child_count() == 0 {
            if text(left, source) != text(right, source) {
                return false;
            }
            continue;
        }
        let (mut left_cursor, mut right_cursor) = (left.walk(), right.walk());
        let mut left_children = left
            .children(&mut left_cursor)
            .filter(|node| !node.is_extra());
        let mut right_children = right
            .children(&mut right_cursor)
            .filter(|node| !node.is_extra());
        loop {
            match (left_children.next(), right_children.next()) {
                (Some(left), Some(right)) => pairs.push((left, right)),
                (None, None) => break,
                _ => return false,
            }
        }
    }
    true
}

pub(super) fn descendants(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    let mut stack = vec![node];
    std::iter::from_fn(move || {
        let node = stack.pop()?;
        let mut cursor = node.walk();
        let start = stack.len();
        stack.extend(node.named_children(&mut cursor));
        stack[start..].reverse();
        Some(node)
    })
}
