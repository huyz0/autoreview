use serde::Deserialize;

use super::{correctness_rule, every};
use crate::analyzers::artifact_policy::Rule;

pub(super) const SPRING_TRANSACTIONAL_TEST: Rule = correctness_rule(
    "java-spring-test-rollback-hides-required-commit-effect",
    "Spring test rollback skips the required commit-time effect",
    "testing.behavior-coverage",
    "https://docs.spring.io/spring-framework/reference/testing/testcontext-framework/tx.html",
);
pub(super) const STALE_STATE_REPLAY: Rule = correctness_rule(
    "kotlin-state-in-replay-drives-stale-resubscription-decision",
    "A stale stateIn replay drives a decision after resubscription",
    "state.freshness",
    "https://kotlinlang.org/api/kotlinx.coroutines/kotlinx-coroutines-core/kotlinx.coroutines.flow/-sharing-started/-companion/-while-subscribed.html",
);
pub(super) const HTTP_FLUSH_CAPABILITY: Rule = correctness_rule(
    "go-http-response-wrapper-blocks-required-stream-flush",
    "An HTTP response wrapper hides the flush required by a stream",
    "io.streaming",
    "https://pkg.go.dev/net/http#ResponseController",
);
pub(super) const CHANNEL_WORKER_BOUND: Rule = correctness_rule(
    "rust-tokio-bounded-channel-spawns-work-over-budget",
    "Bounded Tokio channel feeds active work beyond the budget",
    "concurrency.task-lifecycle",
    "https://docs.rs/tokio/1.54.1/tokio/sync/mpsc/index.html",
);

#[derive(Deserialize)]
#[serde(
    tag = "contract",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub(in crate::analyzers::ecosystem_contracts) enum CompletionBoundary {
    SpringTransactionalTest {
        same_passing_test_and_effect: Option<bool>,
        test_requires_commit_time_effect: Option<bool>,
        effective_test_transaction_rolls_back: Option<bool>,
        required_commit_effect_was_exercised: Option<bool>,
        commit_control_observes_required_effect: Option<bool>,
    },
    StaleStateReplay {
        same_state_stream_and_decision: Option<bool>,
        decision_requires_current_state: Option<bool>,
        resubscription_replays_superseded_value: Option<bool>,
        decision_acts_on_replay_before_refresh: Option<bool>,
    },
    HttpFlushCapability {
        same_streaming_route_and_client_contract: Option<bool>,
        effective_wrapper_hides_flush_capability: Option<bool>,
        first_event_misses_required_delivery_window: Option<bool>,
        preserving_flush_meets_same_window: Option<bool>,
    },
    ChannelWorkerBound {
        same_worker_workload: Option<bool>,
        channel_retains_effective_capacity: Option<bool>,
        consumer_spawns_overlapping_work_after_receive: Option<bool>,
        active_worker_limit: Option<u64>,
        observed_peak_active_workers: Option<u64>,
    },
}

impl CompletionBoundary {
    pub(super) fn rule(&self) -> &'static Rule {
        match self {
            Self::SpringTransactionalTest { .. } => &SPRING_TRANSACTIONAL_TEST,
            Self::StaleStateReplay { .. } => &STALE_STATE_REPLAY,
            Self::HttpFlushCapability { .. } => &HTTP_FLUSH_CAPABILITY,
            Self::ChannelWorkerBound { .. } => &CHANNEL_WORKER_BOUND,
        }
    }

    pub(super) fn verdict(&self) -> Option<bool> {
        match self {
            Self::SpringTransactionalTest {
                same_passing_test_and_effect,
                test_requires_commit_time_effect,
                effective_test_transaction_rolls_back,
                required_commit_effect_was_exercised,
                commit_control_observes_required_effect,
            } => every([
                *same_passing_test_and_effect,
                *test_requires_commit_time_effect,
                *effective_test_transaction_rolls_back,
                required_commit_effect_was_exercised.map(|exercised| !exercised),
                *commit_control_observes_required_effect,
            ]),
            Self::StaleStateReplay {
                same_state_stream_and_decision,
                decision_requires_current_state,
                resubscription_replays_superseded_value,
                decision_acts_on_replay_before_refresh,
            } => every([
                *same_state_stream_and_decision,
                *decision_requires_current_state,
                *resubscription_replays_superseded_value,
                *decision_acts_on_replay_before_refresh,
            ]),
            Self::HttpFlushCapability {
                same_streaming_route_and_client_contract,
                effective_wrapper_hides_flush_capability,
                first_event_misses_required_delivery_window,
                preserving_flush_meets_same_window,
            } => every([
                *same_streaming_route_and_client_contract,
                *effective_wrapper_hides_flush_capability,
                *first_event_misses_required_delivery_window,
                *preserving_flush_meets_same_window,
            ]),
            Self::ChannelWorkerBound {
                same_worker_workload,
                channel_retains_effective_capacity,
                consumer_spawns_overlapping_work_after_receive,
                active_worker_limit,
                observed_peak_active_workers,
            } => every([
                *same_worker_workload,
                *channel_retains_effective_capacity,
                *consumer_spawns_overlapping_work_after_receive,
                observed_peak_active_workers.zip(*active_worker_limit)
                    .map(|(workers, limit)| workers > limit),
            ]),
        }
    }

    pub(super) fn message(&self) -> &'static str {
        match self {
            Self::SpringTransactionalTest { .. } => {
                "The passing test rolls back before the required commit effect can run. Exercise and assert the effect from a test transaction that actually commits."
            }
            Self::StaleStateReplay { .. } => {
                "Resubscription replays a superseded value before refresh, and the decision uses it where current state is required. Expire that replay or wait for a value proved current."
            }
            Self::HttpFlushCapability { .. } => {
                "The effective response wrapper hides flush from ResponseController and the first event misses its required delivery window. Preserve the streaming flush capability through the wrapper chain."
            }
            Self::ChannelWorkerBound { .. } => {
                "Channel capacity limits queued items while active workers exceed the workload budget after dequeue. Limit admission to running workers and replay the same workload."
            }
        }
    }
}
