mod android_lifecycle;
mod client_boundary;
mod completion_boundary;
mod concurrency_boundary;
mod database;
mod deployment_boundary;
mod dispatch;
mod go_service;
mod jvm_deployment;
mod jvm_runtime;
mod kotlin_native;
mod kotlin_ui;
mod lifecycle;
mod messaging;
mod operation;
mod payload;
mod rust_runtime;
mod rust_transport;
mod transport;

use serde::Deserialize;

use crate::analyzers::artifact_policy::Rule;

use super::TOOL;
use lifecycle::LifecycleFact;
pub(super) use lifecycle::RESOURCE_TIMEOUT;

const CONFIG: &str = "artifactChecks.ecosystemContractsEvidence";

const fn correctness_rule(
    id: &'static str,
    title: &'static str,
    subcategory: &'static str,
    reference: &'static str,
) -> Rule {
    Rule {
        id,
        title,
        subcategory,
        reference,
        category: "correctness",
        tool: TOOL,
        enabled_by: CONFIG,
    }
}

pub(in crate::analyzers) const RULES: &[&Rule] = &[
    &lifecycle::POST_COMMIT,
    &lifecycle::STALE_ENTITY,
    &lifecycle::KTOR_REPEAT,
    &lifecycle::AXUM_ORDER,
    &RESOURCE_TIMEOUT,
    &database::HIBERNATE_READ_ONLY,
    &database::R2DBC_CONNECTION,
    &database::JOOQ_OUTER_CONTEXT,
    &database::EXPOSED_QUERY,
    &database::GO_SINGLE_CONNECTION,
    &database::SQLX_SINGLE_CONNECTION,
    &database::DIESEL_CONFLICT,
    &messaging::JAVA_KAFKA_REWIND,
    &messaging::JAVA_KAFKA_POLL_LEASE,
    &messaging::GO_KAFKA_FRONTIER,
    &messaging::RUST_KAFKA_FRONTIER,
    &messaging::GO_JETSTREAM_ACK,
    &transport::JAXRS_COMMITTED_STATUS,
    &transport::JAVA_GRPC_BACKPRESSURE,
    &transport::KTOR_VALIDATION,
    &transport::KTOR_ENGINE_DEADLINE,
    &transport::HTTP_UPGRADE_CLEANUP,
    &transport::HTTP_RETRY_BODY,
    &transport::TOWER_RETRY_DEADLINE,
    &transport::TONIC_REMOTE_DEADLINE,
    &dispatch::SCOPED_VALUE_HANDOFF,
    &dispatch::BLOCKED_EVENT_LOOP,
    &dispatch::INTERRUPTED_FLOW_EFFECT,
    &dispatch::SUPERVISED_DEFERRED,
    &dispatch::SINGLEFLIGHT_CANCELLATION,
    &dispatch::BROADCAST_LAG,
    &payload::SHADED_PROVIDER,
    &payload::KOTLIN_SUBTYPE,
    &payload::KOTLIN_COERCION,
    &payload::SERDE_UNTAGGED,
    &payload::MERGE_PATCH_CLEAR,
    &go_service::REDIS_WATCH,
    &go_service::CONTROLLER_FINALIZER,
    &go_service::CONTROLLER_CACHE_INDEX,
    &go_service::FIBER_LIFETIME,
    &go_service::SQS_BATCH,
    &go_service::S3_MULTIPART,
    &go_service::METRIC_CARDINALITY,
    &jvm_runtime::PGJDBC_CURSOR,
    &jvm_runtime::STOPPED_TESTCONTAINER,
    &rust_runtime::MAPPED_RANGE,
    &rust_runtime::CRITERION_BOUNDARY,
    &rust_runtime::MOKA_WEIGHT,
    &rust_runtime::FFI_CALLBACK_DRAIN,
    &rust_transport::PROTECTED_REDIRECT_HEADER,
    &rust_transport::TLS_INTERMEDIATE,
    &rust_transport::CARGO_FEATURE_CONTRACT,
    &kotlin_ui::STALE_COMPOSE_CALLBACK,
    &kotlin_ui::COMPOSE_ITEM_STATE,
    &kotlin_ui::COMPOSE_STATE_BUDGET,
    &kotlin_ui::KOIN_SCOPE_CAPTURE,
    &jvm_deployment::NATIVE_RESOURCE,
    &jvm_deployment::DURABLE_REPLACEMENT,
    &kotlin_native::SWIFT_CANCELLATION,
    &android_lifecycle::WORKMANAGER_COMPLETION,
    &android_lifecycle::ROOM_INVALIDATION,
    &android_lifecycle::HILT_RETAINED_ACTIVITY,
    &operation::SPRING_ROLLBACK_RETRY,
    &operation::ROOM_MIGRATION_INVARIANT,
    &operation::INFORMER_TOMBSTONE,
    &operation::TOWER_READINESS_IDENTITY,
    &concurrency_boundary::REACTOR_GROUP_STARVATION,
    &concurrency_boundary::UNDELIVERED_CHANNEL_RESOURCE,
    &concurrency_boundary::POOL_BUFFER_ESCAPE,
    &concurrency_boundary::INTERVAL_CATCH_UP,
    &completion_boundary::SPRING_TRANSACTIONAL_TEST,
    &completion_boundary::STALE_STATE_REPLAY,
    &completion_boundary::HTTP_FLUSH_CAPABILITY,
    &completion_boundary::CHANNEL_WORKER_BOUND,
    &client_boundary::AVRO_READER_INTERPRETATION,
    &client_boundary::RESTORED_COMPOSE_ACTION,
    &client_boundary::GRPC_REPEATED_EFFECT,
    &client_boundary::REQWEST_CONNECTION_BUDGET,
    &deployment_boundary::VIRTUAL_THREAD_FAN_OUT,
    &deployment_boundary::DECODED_ROUTE_BUDGET,
    &deployment_boundary::TELEMETRY_EXPORT_DRAIN,
];

#[derive(Deserialize)]
#[serde(untagged)]
pub(super) enum Fact {
    Lifecycle(LifecycleFact),
    Service(ServiceFact),
    Runtime(RuntimeFact),
}

impl Fact {
    pub(super) fn rule(&self) -> &'static Rule {
        match self {
            Self::Lifecycle(fact) => fact.rule(),
            Self::Service(fact) => fact.rule(),
            Self::Runtime(fact) => fact.rule(),
        }
    }

    pub(super) fn verdict(&self) -> Option<bool> {
        match self {
            Self::Lifecycle(fact) => fact.verdict(),
            Self::Service(fact) => fact.verdict(),
            Self::Runtime(fact) => fact.verdict(),
        }
    }

    pub(super) fn message(&self) -> &'static str {
        match self {
            Self::Lifecycle(fact) => fact.message(),
            Self::Service(fact) => fact.message(),
            Self::Runtime(fact) => fact.message(),
        }
    }
}

#[derive(Deserialize)]
#[serde(
    tag = "kind",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub(super) enum ServiceFact {
    Database(database::Database),
    Messaging(messaging::Messaging),
    Transport(transport::Transport),
    Dispatch(dispatch::Dispatch),
    GoService(go_service::GoService),
}

impl ServiceFact {
    fn rule(&self) -> &'static Rule {
        match self {
            Self::Database(fact) => fact.rule(),
            Self::Messaging(fact) => fact.rule(),
            Self::Transport(fact) => fact.rule(),
            Self::Dispatch(fact) => fact.rule(),
            Self::GoService(fact) => fact.rule(),
        }
    }

    fn verdict(&self) -> Option<bool> {
        match self {
            Self::Database(fact) => fact.verdict(),
            Self::Messaging(fact) => fact.verdict(),
            Self::Transport(fact) => fact.verdict(),
            Self::Dispatch(fact) => fact.verdict(),
            Self::GoService(fact) => fact.verdict(),
        }
    }

    fn message(&self) -> &'static str {
        match self {
            Self::Database(fact) => fact.message(),
            Self::Messaging(fact) => fact.message(),
            Self::Transport(fact) => fact.message(),
            Self::Dispatch(fact) => fact.message(),
            Self::GoService(fact) => fact.message(),
        }
    }
}

#[derive(Deserialize)]
#[serde(
    tag = "kind",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub(super) enum RuntimeFact {
    Payload(payload::Payload),
    JvmRuntime(jvm_runtime::JvmRuntime),
    RustRuntime(rust_runtime::RustRuntime),
    RustTransport(rust_transport::RustTransport),
    KotlinUi(kotlin_ui::KotlinUi),
    JvmDeployment(jvm_deployment::JvmDeployment),
    KotlinNative(kotlin_native::KotlinNative),
    AndroidLifecycle(android_lifecycle::AndroidLifecycle),
    Operation(operation::Operation),
    ConcurrencyBoundary(concurrency_boundary::ConcurrencyBoundary),
    CompletionBoundary(completion_boundary::CompletionBoundary),
    ClientBoundary(client_boundary::ClientBoundary),
    DeploymentBoundary(deployment_boundary::DeploymentBoundary),
}

impl RuntimeFact {
    fn rule(&self) -> &'static Rule {
        match self {
            Self::Payload(fact) => fact.rule(),
            Self::JvmRuntime(fact) => fact.rule(),
            Self::RustRuntime(fact) => fact.rule(),
            Self::RustTransport(fact) => fact.rule(),
            Self::KotlinUi(fact) => fact.rule(),
            Self::JvmDeployment(fact) => fact.rule(),
            Self::KotlinNative(fact) => fact.rule(),
            Self::AndroidLifecycle(fact) => fact.rule(),
            Self::Operation(fact) => fact.rule(),
            Self::ConcurrencyBoundary(fact) => fact.rule(),
            Self::CompletionBoundary(fact) => fact.rule(),
            Self::ClientBoundary(fact) => fact.rule(),
            Self::DeploymentBoundary(fact) => fact.rule(),
        }
    }

    fn verdict(&self) -> Option<bool> {
        match self {
            Self::Payload(fact) => fact.verdict(),
            Self::JvmRuntime(fact) => fact.verdict(),
            Self::RustRuntime(fact) => fact.verdict(),
            Self::RustTransport(fact) => fact.verdict(),
            Self::KotlinUi(fact) => fact.verdict(),
            Self::JvmDeployment(fact) => fact.verdict(),
            Self::KotlinNative(fact) => fact.verdict(),
            Self::AndroidLifecycle(fact) => fact.verdict(),
            Self::Operation(fact) => fact.verdict(),
            Self::ConcurrencyBoundary(fact) => fact.verdict(),
            Self::CompletionBoundary(fact) => fact.verdict(),
            Self::ClientBoundary(fact) => fact.verdict(),
            Self::DeploymentBoundary(fact) => fact.verdict(),
        }
    }

    fn message(&self) -> &'static str {
        match self {
            Self::Payload(fact) => fact.message(),
            Self::JvmRuntime(fact) => fact.message(),
            Self::RustRuntime(fact) => fact.message(),
            Self::RustTransport(fact) => fact.message(),
            Self::KotlinUi(fact) => fact.message(),
            Self::JvmDeployment(fact) => fact.message(),
            Self::KotlinNative(fact) => fact.message(),
            Self::AndroidLifecycle(fact) => fact.message(),
            Self::Operation(fact) => fact.message(),
            Self::ConcurrencyBoundary(fact) => fact.message(),
            Self::CompletionBoundary(fact) => fact.message(),
            Self::ClientBoundary(fact) => fact.message(),
            Self::DeploymentBoundary(fact) => fact.message(),
        }
    }
}

fn every<const N: usize>(facts: [Option<bool>; N]) -> Option<bool> {
    if facts.contains(&Some(false)) {
        Some(false)
    } else if facts.iter().all(Option::is_some) {
        Some(true)
    } else {
        None
    }
}
