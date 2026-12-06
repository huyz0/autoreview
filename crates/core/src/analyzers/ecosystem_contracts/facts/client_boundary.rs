use serde::Deserialize;

use super::{correctness_rule, every};
use crate::analyzers::artifact_policy::Rule;

pub(super) const AVRO_READER_INTERPRETATION: Rule = correctness_rule(
    "java-avro-compatible-schema-changes-legacy-reader-meaning",
    "An Avro-compatible schema changes a deployed reader's value interpretation",
    "compatibility.wire-format",
    "https://avro.apache.org/docs/1.12.0/specification/#logical-types",
);
pub(super) const RESTORED_COMPOSE_ACTION: Rule = correctness_rule(
    "kotlin-compose-restoration-replays-consumed-action",
    "Compose restoration repeats an already consumed action",
    "state.lifecycle",
    "https://developer.android.com/develop/ui/compose/state-saving",
);
pub(super) const GRPC_REPEATED_EFFECT: Rule = correctness_rule(
    "go-grpc-retry-duplicates-required-single-effect",
    "A gRPC retry repeats an effect that has already committed",
    "reliability.idempotency",
    "https://grpc.io/docs/guides/retry/",
);
pub(super) const REQWEST_CONNECTION_BUDGET: Rule = Rule {
    category: "performance",
    ..correctness_rule(
        "rust-reqwest-client-lifetime-exceeds-connection-budget",
        "reqwest client lifetime exceeds the workload's connection budget",
        "network.connection-reuse",
        "https://docs.rs/reqwest/0.12.28/reqwest/struct.Client.html",
    )
};

#[derive(Deserialize)]
#[serde(
    tag = "contract",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub(in crate::analyzers::ecosystem_contracts) enum ClientBoundary {
    AvroReaderInterpretation {
        same_supported_payload_and_deployed_reader: Option<bool>,
        configured_schema_compatibility_passes: Option<bool>,
        interpretation_required_by_consumer: Option<bool>,
        deployed_reader_observes_changed_meaning: Option<bool>,
    },
    RestoredComposeAction {
        same_restored_ui_and_action_identity: Option<bool>,
        original_action_completed_before_save: Option<bool>,
        action_requires_single_execution: Option<bool>,
        restored_state_causes_second_execution: Option<bool>,
    },
    GrpcRepeatedEffect {
        same_rpc_operation_across_attempts: Option<bool>,
        effect_requires_single_execution: Option<bool>,
        first_effect_commits_before_response_failure: Option<bool>,
        retry_commits_same_effect_again: Option<bool>,
    },
    ReqwestConnectionBudget {
        same_target_transport_and_request_workload: Option<bool>,
        client_lifetime_change_causes_extra_connections: Option<bool>,
        connection_budget: Option<u64>,
        observed_opened_connections: Option<u64>,
    },
}

impl ClientBoundary {
    pub(super) fn rule(&self) -> &'static Rule {
        match self {
            Self::AvroReaderInterpretation { .. } => &AVRO_READER_INTERPRETATION,
            Self::RestoredComposeAction { .. } => &RESTORED_COMPOSE_ACTION,
            Self::GrpcRepeatedEffect { .. } => &GRPC_REPEATED_EFFECT,
            Self::ReqwestConnectionBudget { .. } => &REQWEST_CONNECTION_BUDGET,
        }
    }

    pub(super) fn verdict(&self) -> Option<bool> {
        match self {
            Self::AvroReaderInterpretation {
                same_supported_payload_and_deployed_reader,
                configured_schema_compatibility_passes,
                interpretation_required_by_consumer,
                deployed_reader_observes_changed_meaning,
            } => every([
                *same_supported_payload_and_deployed_reader,
                *configured_schema_compatibility_passes,
                *interpretation_required_by_consumer,
                *deployed_reader_observes_changed_meaning,
            ]),
            Self::RestoredComposeAction {
                same_restored_ui_and_action_identity,
                original_action_completed_before_save,
                action_requires_single_execution,
                restored_state_causes_second_execution,
            } => every([
                *same_restored_ui_and_action_identity,
                *original_action_completed_before_save,
                *action_requires_single_execution,
                *restored_state_causes_second_execution,
            ]),
            Self::GrpcRepeatedEffect {
                same_rpc_operation_across_attempts,
                effect_requires_single_execution,
                first_effect_commits_before_response_failure,
                retry_commits_same_effect_again,
            } => every([
                *same_rpc_operation_across_attempts,
                *effect_requires_single_execution,
                *first_effect_commits_before_response_failure,
                *retry_commits_same_effect_again,
            ]),
            Self::ReqwestConnectionBudget {
                same_target_transport_and_request_workload,
                client_lifetime_change_causes_extra_connections,
                connection_budget,
                observed_opened_connections,
            } => every([
                *same_target_transport_and_request_workload,
                *client_lifetime_change_causes_extra_connections,
                observed_opened_connections.zip(*connection_budget)
                    .map(|(opened, limit)| opened > limit),
            ]),
        }
    }

    pub(super) fn message(&self) -> &'static str {
        match self {
            Self::AvroReaderInterpretation { .. } => {
                "The schema compatibility check accepts the change, but the deployed reader interprets the supported value differently. Preserve its logical meaning or coordinate a reader rollout."
            }
            Self::RestoredComposeAction { .. } => {
                "State restoration replays an action that completed before the saved state was captured. Persist its consumed state or restore the durable UI without replaying the action."
            }
            Self::GrpcRepeatedEffect { .. } => {
                "The first gRPC attempt commits the effect before its response fails. Retrying the same operation commits it again. Use a stable server-verified deduplication key or change the retry contract."
            }
            Self::ReqwestConnectionBudget { .. } => {
                "The effective client lifetime causes the same workload to open more connections than permitted. Reuse a compatible client and verify connection counts under the same transport settings."
            }
        }
    }
}
