mod database;
mod dispatch;
mod go_service;
mod jvm_deployment;
mod jvm_runtime;
mod kotlin_native;
mod kotlin_ui;
mod messaging;
mod payload;
mod rust_runtime;
mod rust_transport;
mod transport;

use serde::Deserialize;

use crate::analyzers::artifact_policy::Rule;

use super::TOOL;

const CONFIG: &str = "artifactChecks.ecosystemContractsEvidence";

const POST_COMMIT: Rule = Rule {
    id: "java-spring-post-commit-write-reuses-completed-transaction",
    category: "correctness",
    subcategory: "persistence.transaction-boundaries",
    tool: TOOL,
    title: "Spring post-commit listener writes in the completed transaction",
    reference: "https://docs.spring.io/spring-framework/docs/current/javadoc-api/org/springframework/transaction/support/TransactionSynchronization.html#afterCommit()",
    enabled_by: CONFIG,
};

const STALE_ENTITY: Rule = Rule {
    id: "java-jpa-bulk-update-leaves-read-entity-stale",
    category: "correctness",
    subcategory: "persistence.data-integrity",
    tool: TOOL,
    title: "JPA bulk update leaves the managed field stale",
    reference: "https://jakarta.ee/specifications/persistence/",
    enabled_by: CONFIG,
};

const KTOR_REPEAT: Rule = Rule {
    id: "kotlin-ktor-receives-one-shot-body-twice",
    category: "correctness",
    subcategory: "resource.lifecycle",
    tool: TOOL,
    title: "Ktor receives the same one-shot request body twice",
    reference: "https://ktor.io/docs/server-double-receive.html",
    enabled_by: CONFIG,
};

const AXUM_ORDER: Rule = Rule {
    id: "rust-axum-protected-route-added-after-layer",
    category: "security",
    subcategory: "access-control.authorization",
    tool: TOOL,
    title: "Protected Axum route is added after its required layer",
    reference: "https://docs.rs/axum/latest/axum/struct.Router.html#method.route_layer",
    enabled_by: CONFIG,
};

pub(super) const RESOURCE_TIMEOUT: Rule = Rule {
    id: "rust-tokio-timeout-cleans-up-resource-with-worker-active",
    category: "correctness",
    subcategory: "resource.lifecycle",
    tool: TOOL,
    title: "Timeout starts cleanup while the worker can still use the resource",
    reference: "https://docs.rs/tokio/latest/tokio/task/struct.JoinHandle.html",
    enabled_by: CONFIG,
};

pub(in crate::analyzers) const RULES: &[&Rule] = &[
    &POST_COMMIT,
    &STALE_ENTITY,
    &KTOR_REPEAT,
    &AXUM_ORDER,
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
pub(super) enum LifecycleFact {
    SpringPostCommit {
        synchronous: Option<bool>,
        after_commit: Option<bool>,
        write_uses_completed_transaction: Option<bool>,
    },
    JpaBulkUpdate {
        bulk_targets_loaded_row_and_read_field: Option<bool>,
        same_managed_entity_read_after_update: Option<bool>,
        entity_refreshed_before_read: Option<bool>,
    },
    KtorReceive {
        same_server_call: Option<bool>,
        first_receive_consumes_body: Option<bool>,
        second_receive_reads_body: Option<bool>,
        effective_body_cache_supports_repeat: Option<bool>,
    },
    AxumRouteLayer {
        same_router: Option<bool>,
        requires_layer: Option<bool>,
        layer_order: Option<u32>,
        route_order: Option<u32>,
        equivalent_protection_applied: Option<bool>,
    },
    TokioResourceTimeout {
        timeout_owns_join_handle: Option<bool>,
        cleanup_on_timeout: Option<bool>,
        worker_can_use_same_resource: Option<bool>,
        worker_stopped_before_cleanup: Option<bool>,
    },
}

impl LifecycleFact {
    fn rule(&self) -> &'static Rule {
        match self {
            Self::SpringPostCommit { .. } => &POST_COMMIT,
            Self::JpaBulkUpdate { .. } => &STALE_ENTITY,
            Self::KtorReceive { .. } => &KTOR_REPEAT,
            Self::AxumRouteLayer { .. } => &AXUM_ORDER,
            Self::TokioResourceTimeout { .. } => &RESOURCE_TIMEOUT,
        }
    }

    fn verdict(&self) -> Option<bool> {
        match self {
            Self::SpringPostCommit {
                synchronous,
                after_commit,
                write_uses_completed_transaction,
            } => every([
                *synchronous,
                *after_commit,
                *write_uses_completed_transaction,
            ]),
            Self::JpaBulkUpdate {
                bulk_targets_loaded_row_and_read_field,
                same_managed_entity_read_after_update,
                entity_refreshed_before_read,
            } => every([
                *bulk_targets_loaded_row_and_read_field,
                *same_managed_entity_read_after_update,
                entity_refreshed_before_read.map(|value| !value),
            ]),
            Self::KtorReceive {
                same_server_call,
                first_receive_consumes_body,
                second_receive_reads_body,
                effective_body_cache_supports_repeat,
            } => every([
                *same_server_call,
                *first_receive_consumes_body,
                *second_receive_reads_body,
                effective_body_cache_supports_repeat.map(|value| !value),
            ]),
            Self::AxumRouteLayer {
                same_router,
                requires_layer,
                layer_order,
                route_order,
                equivalent_protection_applied,
            } => every([
                *same_router,
                *requires_layer,
                layer_order
                    .zip(*route_order)
                    .map(|(layer, route)| layer < route),
                equivalent_protection_applied.map(|value| !value),
            ]),
            Self::TokioResourceTimeout {
                timeout_owns_join_handle,
                cleanup_on_timeout,
                worker_can_use_same_resource,
                worker_stopped_before_cleanup,
            } => every([
                *timeout_owns_join_handle,
                *cleanup_on_timeout,
                *worker_can_use_same_resource,
                worker_stopped_before_cleanup.map(|value| !value),
            ]),
        }
    }

    fn message(&self) -> &'static str {
        match self {
            Self::SpringPostCommit { .. } => {
                "The synchronous AFTER_COMMIT callback writes through the already committed transaction. Use a separately intercepted transaction for this write."
            }
            Self::JpaBulkUpdate { .. } => {
                "The bulk update changes a field on the loaded row, then the same managed entity supplies its previous value. Refresh the entity or read it in a fresh persistence context."
            }
            Self::KtorReceive { .. } => {
                "The first receive consumes this call's body and the effective receive configuration does not replay it for the second read. Reuse the first decoded value or establish a compatible body cache."
            }
            Self::AxumRouteLayer { .. } => {
                "The required layer covers routes registered before it. This protected route is added later on the same router without equivalent protection."
            }
            Self::TokioResourceTimeout { .. } => {
                "The timeout owns the join handle, and the expiry path begins cleanup while that worker can still use the same resource. Retain the handle and confirm completion before cleanup."
            }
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
