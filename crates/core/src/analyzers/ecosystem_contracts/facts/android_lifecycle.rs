use serde::Deserialize;

use super::{CONFIG, TOOL, every};
use crate::analyzers::artifact_policy::Rule;

pub(super) const WORKMANAGER_COMPLETION: Rule = rule(
    "kotlin-workmanager-reports-success-before-required-callback",
    "WorkManager receives success before a required callback finishes",
    "resource.lifecycle",
    "https://developer.android.com/reference/androidx/work/ListenableWorker",
);
pub(super) const ROOM_INVALIDATION: Rule = rule(
    "kotlin-room-observer-misses-required-external-write",
    "Room observation misses a required external write",
    "persistence.data-integrity",
    "https://developer.android.com/reference/androidx/room/RoomDatabase.Builder#enableMultiInstanceInvalidation()",
);
pub(super) const HILT_RETAINED_ACTIVITY: Rule = rule(
    "kotlin-hilt-retained-wrapper-keeps-destroyed-activity",
    "A Hilt-retained wrapper keeps a destroyed activity",
    "resource.lifecycle",
    "https://dagger.dev/hilt/components.html",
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
pub(in crate::analyzers::ecosystem_contracts) enum AndroidLifecycle {
    WorkmanagerCompletion {
        same_work_and_required_result: Option<bool>,
        workmanager_reports_success: Option<bool>,
        required_callback_pending_at_success: Option<bool>,
        required_callback_failed_after_success: Option<bool>,
        verified_durable_handoff_before_success: Option<bool>,
    },
    RoomInvalidation {
        same_database_file_and_observed_table: Option<bool>,
        write_from_separate_live_database_instance: Option<bool>,
        required_observation_depends_on_external_write: Option<bool>,
        effective_path_invalidates_observer_after_external_write: Option<bool>,
        verified_observation_missing_under_declared_window: Option<bool>,
    },
    HiltRetainedActivity {
        same_retained_component_and_wrapper: Option<bool>,
        effective_wrapper_scope_outlives_activity: Option<bool>,
        original_activity_destroyed_after_recreation: Option<bool>,
        wrapper_still_reaches_destroyed_activity: Option<bool>,
    },
}

impl AndroidLifecycle {
    pub(super) fn rule(&self) -> &'static Rule {
        match self {
            Self::WorkmanagerCompletion { .. } => &WORKMANAGER_COMPLETION,
            Self::RoomInvalidation { .. } => &ROOM_INVALIDATION,
            Self::HiltRetainedActivity { .. } => &HILT_RETAINED_ACTIVITY,
        }
    }

    pub(super) fn verdict(&self) -> Option<bool> {
        match self {
            Self::WorkmanagerCompletion {
                same_work_and_required_result,
                workmanager_reports_success,
                required_callback_pending_at_success,
                required_callback_failed_after_success,
                verified_durable_handoff_before_success,
            } => every([
                *same_work_and_required_result,
                *workmanager_reports_success,
                *required_callback_pending_at_success,
                *required_callback_failed_after_success,
                verified_durable_handoff_before_success.map(|verified| !verified),
            ]),
            Self::RoomInvalidation {
                same_database_file_and_observed_table,
                write_from_separate_live_database_instance,
                required_observation_depends_on_external_write,
                effective_path_invalidates_observer_after_external_write,
                verified_observation_missing_under_declared_window,
            } => every([
                *same_database_file_and_observed_table,
                *write_from_separate_live_database_instance,
                *required_observation_depends_on_external_write,
                effective_path_invalidates_observer_after_external_write
                    .map(|invalidates| !invalidates),
                *verified_observation_missing_under_declared_window,
            ]),
            Self::HiltRetainedActivity {
                same_retained_component_and_wrapper,
                effective_wrapper_scope_outlives_activity,
                original_activity_destroyed_after_recreation,
                wrapper_still_reaches_destroyed_activity,
            } => every([
                *same_retained_component_and_wrapper,
                *effective_wrapper_scope_outlives_activity,
                *original_activity_destroyed_after_recreation,
                *wrapper_still_reaches_destroyed_activity,
            ]),
        }
    }

    pub(super) fn message(&self) -> &'static str {
        match self {
            Self::WorkmanagerCompletion { .. } => {
                "WorkManager records success while work required for that result remains in flight, and its later failure cannot change the completed result. Await the callback or use a verified durable handoff."
            }
            Self::RoomInvalidation { .. } => {
                "The effective invalidation path misses a write to the observed table from another database instance. Verify multi-instance invalidation or a supported explicit refresh for the same observation."
            }
            Self::HiltRetainedActivity { .. } => {
                "The retained component reaches this destroyed activity through its wrapper after recreation. Use a reference that belongs to the retained lifetime or release the activity reference."
            }
        }
    }
}
