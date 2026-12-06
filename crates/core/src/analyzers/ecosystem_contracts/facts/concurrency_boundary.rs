use serde::Deserialize;

use super::{correctness_rule, every};
use crate::analyzers::artifact_policy::Rule;

pub(super) const REACTOR_GROUP_STARVATION: Rule = correctness_rule(
    "java-reactor-bounded-group-consumption-stalls",
    "Reactor group consumption stalls below the required concurrency",
    "reliability.backpressure",
    "https://projectreactor.io/docs/core/release/reference/advancedFeatures/advanced-three-sorts-batching.html",
);
pub(super) const UNDELIVERED_CHANNEL_RESOURCE: Rule = correctness_rule(
    "kotlin-channel-cancellation-leaves-undelivered-resource-open",
    "Coroutine channel cancellation leaves an undelivered resource open",
    "resource.lifecycle",
    "https://kotlinlang.org/api/kotlinx.coroutines/kotlinx-coroutines-core/kotlinx.coroutines.channels/-channel/",
);
pub(super) const POOL_BUFFER_ESCAPE: Rule = correctness_rule(
    "go-sync-pool-reuse-overwrites-escaping-bytes",
    "Pool reuse overwrites bytes a caller still owns",
    "concurrency.shared-state",
    "https://pkg.go.dev/sync#Pool",
);
pub(super) const INTERVAL_CATCH_UP: Rule = correctness_rule(
    "rust-tokio-interval-catch-up-exceeds-workload-budget",
    "Tokio interval catch-up exceeds the workload's tick budget",
    "concurrency.scheduling",
    "https://docs.rs/tokio/1.54.1/tokio/time/enum.MissedTickBehavior.html",
);

#[derive(Deserialize)]
#[serde(
    tag = "contract",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub(in crate::analyzers::ecosystem_contracts) enum ConcurrencyBoundary {
    ReactorGroupStarvation {
        same_required_input_and_grouping: Option<bool>,
        effective_active_group_limit: Option<u64>,
        distinct_groups_in_required_input: Option<u64>,
        group_backpressure_prevents_required_completion: Option<bool>,
    },
    UndeliveredChannelResource {
        same_cleanup_required_resource: Option<bool>,
        channel_accepted_ownership: Option<bool>,
        cancelled_before_receiver_claimed_resource: Option<bool>,
        resource_still_open_after_delivery_terminates: Option<bool>,
    },
    PoolBufferEscape {
        caller_requires_stable_bytes: Option<bool>,
        caller_retains_slice_after_put: Option<bool>,
        same_backing_buffer_reissued: Option<bool>,
        later_checkout_changes_retained_bytes: Option<bool>,
    },
    IntervalCatchUp {
        same_job_and_delay_profile: Option<bool>,
        catch_up_tick_limit: Option<u64>,
        observed_immediate_catch_up_ticks: Option<u64>,
    },
}

impl ConcurrencyBoundary {
    pub(super) fn rule(&self) -> &'static Rule {
        match self {
            Self::ReactorGroupStarvation { .. } => &REACTOR_GROUP_STARVATION,
            Self::UndeliveredChannelResource { .. } => &UNDELIVERED_CHANNEL_RESOURCE,
            Self::PoolBufferEscape { .. } => &POOL_BUFFER_ESCAPE,
            Self::IntervalCatchUp { .. } => &INTERVAL_CATCH_UP,
        }
    }

    pub(super) fn verdict(&self) -> Option<bool> {
        match self {
            Self::ReactorGroupStarvation {
                same_required_input_and_grouping,
                effective_active_group_limit,
                distinct_groups_in_required_input,
                group_backpressure_prevents_required_completion,
            } => every([
                *same_required_input_and_grouping,
                effective_active_group_limit.zip(*distinct_groups_in_required_input)
                    .map(|(active, groups)| active < groups),
                *group_backpressure_prevents_required_completion,
            ]),
            Self::UndeliveredChannelResource {
                same_cleanup_required_resource,
                channel_accepted_ownership,
                cancelled_before_receiver_claimed_resource,
                resource_still_open_after_delivery_terminates,
            } => every([
                *same_cleanup_required_resource,
                *channel_accepted_ownership,
                *cancelled_before_receiver_claimed_resource,
                *resource_still_open_after_delivery_terminates,
            ]),
            Self::PoolBufferEscape {
                caller_requires_stable_bytes,
                caller_retains_slice_after_put,
                same_backing_buffer_reissued,
                later_checkout_changes_retained_bytes,
            } => every([
                *caller_requires_stable_bytes,
                *caller_retains_slice_after_put,
                *same_backing_buffer_reissued,
                *later_checkout_changes_retained_bytes,
            ]),
            Self::IntervalCatchUp {
                same_job_and_delay_profile,
                catch_up_tick_limit,
                observed_immediate_catch_up_ticks,
            } => every([
                *same_job_and_delay_profile,
                observed_immediate_catch_up_ticks.zip(*catch_up_tick_limit)
                    .map(|(ticks, limit)| ticks > limit),
            ]),
        }
    }

    pub(super) fn message(&self) -> &'static str {
        match self {
            Self::ReactorGroupStarvation { .. } => {
                "Under the required input, the active group limit prevents enough groups from draining. The stream fails to complete. Change the grouping or consumption strategy and replay the same input."
            }
            Self::UndeliveredChannelResource { .. } => {
                "The channel accepted ownership of this resource before cancellation. No receiver claimed it, and cleanup did not close it. Release undelivered elements or use a transfer protocol with a verified owner."
            }
            Self::PoolBufferEscape { .. } => {
                "A subsequent checkout overwrites bytes still held by the caller. Return separately owned bytes or defer returning the backing buffer until the caller releases it."
            }
            Self::IntervalCatchUp { .. } => {
                "The effective interval produces more immediate catch-up ticks than this workload permits after the verified delay. Set a missed-tick policy that meets the same workload budget."
            }
        }
    }
}
