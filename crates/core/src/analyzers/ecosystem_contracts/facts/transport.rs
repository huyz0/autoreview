use serde::Deserialize;

use super::{CONFIG, TOOL, every};
use crate::analyzers::artifact_policy::Rule;

pub(super) const JAXRS_COMMITTED_STATUS: Rule = rule(
    "java-jaxrs-stream-replaces-committed-http-status",
    "JAX-RS stream tries to replace a committed HTTP status",
    "io.protocol-lifecycle",
    "https://jakarta.ee/specifications/restful-ws/",
);
pub(super) const JAVA_GRPC_BACKPRESSURE: Rule = rule(
    "java-grpc-unready-stream-exceeds-pending-budget",
    "gRPC stream exceeds its pending-data budget while unready",
    "reliability.backpressure",
    "https://grpc.io/docs/guides/flow-control/",
);
pub(super) const KTOR_VALIDATION: Rule = rule(
    "kotlin-ktor-validation-skips-wrapper-status-mapping",
    "Ktor validation changes the wrapper's status handling",
    "reliability.error-handling",
    "https://ktor.io/docs/client-response-validation.html",
);
pub(super) const KTOR_ENGINE_DEADLINE: Rule = rule(
    "kotlin-ktor-engine-loses-required-operation-deadline",
    "Ktor engine no longer enforces the operation deadline",
    "reliability.deadlines",
    "https://ktor.io/docs/client-timeout.html",
);
pub(super) const HTTP_UPGRADE_CLEANUP: Rule = rule(
    "go-http-shutdown-cleans-up-with-active-upgrades",
    "HTTP shutdown starts cleanup while upgraded connections remain active",
    "resource.lifecycle",
    "https://pkg.go.dev/net/http#Server.Shutdown",
);
pub(super) const HTTP_RETRY_BODY: Rule = rule(
    "go-http-retry-reuses-consumed-body",
    "HTTP retry sends a request with a consumed body",
    "io.protocol-lifecycle",
    "https://pkg.go.dev/net/http#Request",
);
pub(super) const TOWER_RETRY_DEADLINE: Rule = rule(
    "rust-tower-retries-exceed-overall-deadline",
    "Tower retries exceed an overall deadline",
    "reliability.deadlines",
    "https://docs.rs/tower/latest/tower/builder/struct.ServiceBuilder.html",
);
pub(super) const TONIC_REMOTE_DEADLINE: Rule = rule(
    "rust-tonic-local-timeout-omits-required-remote-deadline",
    "Tonic local timeout does not send the required remote deadline",
    "reliability.deadlines",
    "https://docs.rs/tonic/latest/tonic/transport/struct.Endpoint.html#method.timeout",
);

const fn rule(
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

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(in crate::analyzers::ecosystem_contracts) enum KtorStatusOutcome {
    MappedByWrapper,
    ThrowsBeforeMapping,
    ReachesSuccess,
}

#[derive(Deserialize)]
#[serde(
    tag = "contract",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub(in crate::analyzers::ecosystem_contracts) enum Transport {
    JaxrsCommittedStatus {
        same_response: Option<bool>,
        stream_committed_before_failure: Option<bool>,
        replacement_status_required_and_attempted: Option<bool>,
        replacement_status_reached_client: Option<bool>,
    },
    JavaGrpcBackpressure {
        same_observer: Option<bool>,
        sends_while_transport_unready: Option<bool>,
        pending_message_budget: Option<u64>,
        observed_pending_messages: Option<u64>,
    },
    KtorValidation(KtorValidation),
    KtorEngineDeadline(KtorEngineDeadline),
    GoUpgradedConnections {
        same_server_and_tracked_connections: Option<bool>,
        shutdown_returned_before_cleanup: Option<bool>,
        connections_upgraded_past_server_ownership: Option<bool>,
        upgraded_connection_used_resource_after_cleanup: Option<bool>,
    },
    GoHttpRetryBody {
        same_request_and_body: Option<bool>,
        first_attempt_consumed_body: Option<bool>,
        replay_required_original_payload: Option<bool>,
        retry_rebuilt_or_rewound_body: Option<bool>,
    },
    TowerRetryDeadline {
        same_service_configuration: Option<bool>,
        retry_restarts_inner_timer: Option<bool>,
        total_deadline_ms: Option<u64>,
        observed_elapsed_ms: Option<u64>,
    },
    TonicRemoteDeadline {
        same_outgoing_rpc: Option<bool>,
        local_endpoint_timeout_configured: Option<bool>,
        remote_deadline_required: Option<bool>,
        emitted_remote_deadline: Option<bool>,
    },
}

impl Transport {
    pub(super) fn rule(&self) -> &'static Rule {
        match self {
            Self::JaxrsCommittedStatus { .. } => &JAXRS_COMMITTED_STATUS,
            Self::JavaGrpcBackpressure { .. } => &JAVA_GRPC_BACKPRESSURE,
            Self::KtorValidation(..) => &KTOR_VALIDATION,
            Self::KtorEngineDeadline(..) => &KTOR_ENGINE_DEADLINE,
            Self::GoUpgradedConnections { .. } => &HTTP_UPGRADE_CLEANUP,
            Self::GoHttpRetryBody { .. } => &HTTP_RETRY_BODY,
            Self::TowerRetryDeadline { .. } => &TOWER_RETRY_DEADLINE,
            Self::TonicRemoteDeadline { .. } => &TONIC_REMOTE_DEADLINE,
        }
    }

    pub(super) fn verdict(&self) -> Option<bool> {
        match self {
            Self::JaxrsCommittedStatus {
                same_response,
                stream_committed_before_failure,
                replacement_status_required_and_attempted,
                replacement_status_reached_client,
            } => every([
                *same_response,
                *stream_committed_before_failure,
                *replacement_status_required_and_attempted,
                replacement_status_reached_client.map(|reached| !reached),
            ]),
            Self::JavaGrpcBackpressure {
                same_observer,
                sends_while_transport_unready,
                pending_message_budget,
                observed_pending_messages,
            } => every([
                *same_observer,
                *sends_while_transport_unready,
                observed_pending_messages
                    .zip(*pending_message_budget)
                    .map(|(observed, budget)| observed > budget),
            ]),
            Self::KtorValidation(evidence) => evidence.verdict(),
            Self::KtorEngineDeadline(evidence) => evidence.verdict(),
            Self::GoUpgradedConnections {
                same_server_and_tracked_connections,
                shutdown_returned_before_cleanup,
                connections_upgraded_past_server_ownership,
                upgraded_connection_used_resource_after_cleanup,
            } => every([
                *same_server_and_tracked_connections,
                *shutdown_returned_before_cleanup,
                *connections_upgraded_past_server_ownership,
                *upgraded_connection_used_resource_after_cleanup,
            ]),
            Self::GoHttpRetryBody {
                same_request_and_body,
                first_attempt_consumed_body,
                replay_required_original_payload,
                retry_rebuilt_or_rewound_body,
            } => every([
                *same_request_and_body,
                *first_attempt_consumed_body,
                *replay_required_original_payload,
                retry_rebuilt_or_rewound_body.map(|rebuilt| !rebuilt),
            ]),
            Self::TowerRetryDeadline {
                same_service_configuration,
                retry_restarts_inner_timer,
                total_deadline_ms,
                observed_elapsed_ms,
            } => every([
                *same_service_configuration,
                *retry_restarts_inner_timer,
                observed_elapsed_ms
                    .zip(*total_deadline_ms)
                    .map(|(elapsed, deadline)| elapsed > deadline),
            ]),
            Self::TonicRemoteDeadline {
                same_outgoing_rpc,
                local_endpoint_timeout_configured,
                remote_deadline_required,
                emitted_remote_deadline,
            } => every([
                *same_outgoing_rpc,
                *local_endpoint_timeout_configured,
                *remote_deadline_required,
                emitted_remote_deadline.map(|emitted| !emitted),
            ]),
        }
    }

    pub(super) fn message(&self) -> &'static str {
        match self {
            Self::JaxrsCommittedStatus { .. } => {
                "The streamed response commits before the error path attempts its required status change. Delay committing headers or use an agreed in-stream error contract."
            }
            Self::JavaGrpcBackpressure { .. } => {
                "The producer sends while this observer is unready and exceeds its declared pending-message budget. Use onReady to send only while the transport can accept more."
            }
            Self::KtorValidation(..) => {
                "This status no longer reaches the wrapper's expected mapping under the effective validation policy. Align validation with the wrapper's error contract."
            }
            Self::KtorEngineDeadline(..) => {
                "The effective engine and plugin configuration lets the same request operation exceed its declared deadline. Configure timeout support for that operation."
            }
            Self::GoUpgradedConnections { .. } => {
                "Shutdown returns while this upgraded connection can still use the resource being cleaned up. Track, close, and join upgraded connections before cleanup."
            }
            Self::GoHttpRetryBody { .. } => {
                "The first request consumed this body and its retry needs the original payload. Build a fresh request or use a verified GetBody or rewind operation."
            }
            Self::TowerRetryDeadline { .. } => {
                "The inner timeout starts again on each retry and total latency exceeds the declared deadline. Put the overall deadline outside the retry boundary."
            }
            Self::TonicRemoteDeadline { .. } => {
                "The local endpoint timeout does not propagate the required deadline to the server. Set the timeout on the outgoing request."
            }
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(in crate::analyzers::ecosystem_contracts) struct KtorValidation {
    same_client_request_policy: Option<bool>,
    rejected_status: Option<u16>,
    wrapper_expected_to_map_status: Option<bool>,
    status_outcome: Option<KtorStatusOutcome>,
}

impl KtorValidation {
    fn verdict(&self) -> Option<bool> {
        let Self {
            same_client_request_policy,
            rejected_status,
            wrapper_expected_to_map_status,
            status_outcome,
        } = self;
        every([
            *same_client_request_policy,
            *wrapper_expected_to_map_status,
            rejected_status.map(|code| (400..600).contains(&code)),
            status_outcome
                .as_ref()
                .map(|outcome| !matches!(outcome, KtorStatusOutcome::MappedByWrapper)),
        ])
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(in crate::analyzers::ecosystem_contracts) struct KtorEngineDeadline {
    same_request_operation: Option<bool>,
    effective_engine_and_plugins_resolved: Option<bool>,
    operation_deadline_ms: Option<u64>,
    observed_elapsed_ms: Option<u64>,
    operation_enforced_deadline: Option<bool>,
}

impl KtorEngineDeadline {
    fn verdict(&self) -> Option<bool> {
        let Self {
            same_request_operation,
            effective_engine_and_plugins_resolved,
            operation_deadline_ms,
            observed_elapsed_ms,
            operation_enforced_deadline,
        } = self;
        every([
            *same_request_operation,
            *effective_engine_and_plugins_resolved,
            observed_elapsed_ms
                .zip(*operation_deadline_ms)
                .map(|(elapsed, deadline)| elapsed > deadline),
            operation_enforced_deadline.map(|enforced| !enforced),
        ])
    }
}
