use serde::Deserialize;

use super::{CONFIG, TOOL, every};
use crate::analyzers::artifact_policy::Rule;

pub(super) const SPRING_ROLLBACK_RETRY: Rule = rule(
    "java-spring-retry-reuses-rollback-only-transaction",
    "Spring retries a required write in the rollback-only transaction",
    "persistence.transaction-boundary",
    "https://docs.spring.io/spring-framework/reference/data-access/transaction/declarative/tx-propagation.html",
);
pub(super) const ROOM_MIGRATION_INVARIANT: Rule = rule(
    "kotlin-room-schema-valid-migration-breaks-data-invariant",
    "A schema-valid Room migration breaks a required data invariant",
    "persistence.data-integrity",
    "https://developer.android.com/training/data-storage/room/migrating-db-versions",
);
pub(super) const INFORMER_TOMBSTONE: Rule = rule(
    "go-informer-deletion-tombstone-skips-required-cleanup",
    "An informer deletion tombstone skips required cleanup",
    "resource.lifecycle",
    "https://pkg.go.dev/k8s.io/client-go/tools/cache#DeletedFinalStateUnknown",
);
pub(super) const TOWER_READINESS_IDENTITY: Rule = rule(
    "rust-tower-forwarded-call-loses-service-readiness",
    "A forwarded Tower call reaches an instance without readiness",
    "async.backpressure",
    "https://docs.rs/tower/0.5.3/tower/trait.Service.html#be-careful-when-cloning-inner-services",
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
#[serde(
    tag = "contract",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub(in crate::analyzers::ecosystem_contracts) enum Operation {
    SpringRollbackRetry {
        same_transaction_as_failed_attempt: Option<bool>,
        transaction_rollback_only_at_retry: Option<bool>,
        retried_write_required_to_commit: Option<bool>,
        outer_completion_rolls_back_retried_write: Option<bool>,
    },
    RoomMigrationInvariant {
        migration_path_supported: Option<bool>,
        schema_validation_passed: Option<bool>,
        same_legacy_data_and_required_invariant: Option<bool>,
        migrated_data_satisfies_required_invariant: Option<bool>,
    },
    InformerTombstone {
        same_deleted_object_and_dependent_state: Option<bool>,
        effective_handler_receives_tombstone: Option<bool>,
        handler_rejects_tombstone_before_cleanup: Option<bool>,
        required_dependent_state_remains: Option<bool>,
    },
    TowerReadinessIdentity {
        same_request_and_readiness_contract: Option<bool>,
        request_dispatched_across_resolved_boundary: Option<bool>,
        poll_ready_and_call_use_distinct_instances: Option<bool>,
        called_instance_acquired_readiness: Option<bool>,
        request_fails_for_missing_readiness: Option<bool>,
    },
}

impl Operation {
    pub(super) fn rule(&self) -> &'static Rule {
        match self {
            Self::SpringRollbackRetry { .. } => &SPRING_ROLLBACK_RETRY,
            Self::RoomMigrationInvariant { .. } => &ROOM_MIGRATION_INVARIANT,
            Self::InformerTombstone { .. } => &INFORMER_TOMBSTONE,
            Self::TowerReadinessIdentity { .. } => &TOWER_READINESS_IDENTITY,
        }
    }

    pub(super) fn verdict(&self) -> Option<bool> {
        match self {
            Self::SpringRollbackRetry {
                same_transaction_as_failed_attempt,
                transaction_rollback_only_at_retry,
                retried_write_required_to_commit,
                outer_completion_rolls_back_retried_write,
            } => every([
                *same_transaction_as_failed_attempt,
                *transaction_rollback_only_at_retry,
                *retried_write_required_to_commit,
                *outer_completion_rolls_back_retried_write,
            ]),
            Self::RoomMigrationInvariant {
                migration_path_supported,
                schema_validation_passed,
                same_legacy_data_and_required_invariant,
                migrated_data_satisfies_required_invariant,
            } => every([
                *migration_path_supported,
                *schema_validation_passed,
                *same_legacy_data_and_required_invariant,
                migrated_data_satisfies_required_invariant.map(|holds| !holds),
            ]),
            Self::InformerTombstone {
                same_deleted_object_and_dependent_state,
                effective_handler_receives_tombstone,
                handler_rejects_tombstone_before_cleanup,
                required_dependent_state_remains,
            } => every([
                *same_deleted_object_and_dependent_state,
                *effective_handler_receives_tombstone,
                *handler_rejects_tombstone_before_cleanup,
                *required_dependent_state_remains,
            ]),
            Self::TowerReadinessIdentity {
                same_request_and_readiness_contract,
                request_dispatched_across_resolved_boundary,
                poll_ready_and_call_use_distinct_instances,
                called_instance_acquired_readiness,
                request_fails_for_missing_readiness,
            } => every([
                *same_request_and_readiness_contract,
                *request_dispatched_across_resolved_boundary,
                *poll_ready_and_call_use_distinct_instances,
                called_instance_acquired_readiness.map(|ready| !ready),
                *request_fails_for_missing_readiness,
            ]),
        }
    }

    pub(super) fn message(&self) -> &'static str {
        match self {
            Self::SpringRollbackRetry { .. } => {
                "The retry reuses the failed attempt's rollback-only transaction. Its required write is rolled back at completion. Put the transaction boundary inside the retry or prove a fresh attempt transaction."
            }
            Self::RoomMigrationInvariant { .. } => {
                "Room accepts the migrated schema, but the supported upgrade leaves stored values outside the current reader's data contract. Convert and verify the affected values in the migration."
            }
            Self::InformerTombstone { .. } => {
                "The effective delete handler discards the cache tombstone and leaves required dependent state. Resolve the object key through the tombstone-aware path and perform the same cleanup."
            }
            Self::TowerReadinessIdentity { .. } => {
                "The dispatch boundary forwards the request to a different service instance from the one that acquired readiness. Forward the ready instance or acquire readiness on the instance handling the forwarded call."
            }
        }
    }
}
