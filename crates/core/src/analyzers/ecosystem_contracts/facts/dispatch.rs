use serde::Deserialize;

use super::{CONFIG, TOOL, every};
use crate::analyzers::artifact_policy::Rule;

pub(super) const SCOPED_VALUE_HANDOFF: Rule = rule(
    "java-scoped-value-binding-lost-at-executor-handoff",
    "Executor work loses the caller's ScopedValue binding",
    "concurrency.task-lifecycle",
    "https://docs.oracle.com/en/java/javase/25/docs/api/java.base/java/lang/ScopedValue.html",
);
pub(super) const BLOCKED_EVENT_LOOP: Rule = rule(
    "java-reactive-route-performs-blocking-event-loop-operation",
    "Reactive route runs blocking work on its event loop",
    "concurrency.scheduling",
    "https://quarkus.io/guides/rest#execution-model-blocking-non-blocking",
);
pub(super) const INTERRUPTED_FLOW_EFFECT: Rule = rule(
    "kotlin-flow-collect-latest-leaves-required-effect-incomplete",
    "collectLatest interrupts a required effect after it starts",
    "reliability.event-delivery",
    "https://kotlinlang.org/api/kotlinx.coroutines/kotlinx-coroutines-core/kotlinx.coroutines.flow/collect-latest.html",
);
pub(super) const SUPERVISED_DEFERRED: Rule = rule(
    "kotlin-supervised-deferred-join-masks-failure",
    "Joining a supervised Deferred hides its failed result",
    "reliability.error-handling",
    "https://kotlinlang.org/api/kotlinx.coroutines/kotlinx-coroutines-core/kotlinx.coroutines/-deferred/await.html",
);
pub(super) const SINGLEFLIGHT_CANCELLATION: Rule = rule(
    "go-singleflight-first-waiter-cancels-shared-work",
    "The first singleflight waiter cancels work another waiter needs",
    "reliability.cancellation",
    "https://pkg.go.dev/golang.org/x/sync/singleflight",
);
pub(super) const BROADCAST_LAG: Rule = rule(
    "rust-tokio-broadcast-lag-ends-required-subscription",
    "Tokio broadcast lag ends a subscription that must resume",
    "concurrency.channel-lifecycle",
    "https://docs.rs/tokio/latest/tokio/sync/broadcast/index.html#lagging",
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
pub(in crate::analyzers::ecosystem_contracts) enum RouteDispatch {
    EventLoop,
    Worker,
    VirtualThread,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(in crate::analyzers::ecosystem_contracts) enum RouteFramework {
    Quarkus,
    Micronaut,
}

#[derive(Deserialize)]
#[serde(
    tag = "contract",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub(in crate::analyzers::ecosystem_contracts) enum Dispatch {
    ScopedValueHandoff {
        same_scoped_key: Option<bool>,
        caller_binding_active: Option<bool>,
        executor_handoff: Option<bool>,
        worker_read_has_no_compatible_binding: Option<bool>,
    },
    ReactiveRoute {
        framework: Option<RouteFramework>,
        same_route_and_profile: Option<bool>,
        effective_dispatch: Option<RouteDispatch>,
        blocking_operation_reached: Option<bool>,
        offloaded_before_operation: Option<bool>,
    },
    CollectLatestEffect {
        replacement_cancelled_previous_item: Option<bool>,
        effect_required_by_delivery_contract: Option<bool>,
        effect_left_partly_completed: Option<bool>,
        compensated_or_resumed: Option<bool>,
    },
    SupervisedDeferred {
        same_supervised_deferred: Option<bool>,
        computation_failed: Option<bool>,
        joined_without_observing_result: Option<bool>,
        required_result_reported_as_success: Option<bool>,
    },
    SingleflightWaiter {
        same_inflight_group_and_key: Option<bool>,
        shared_work_uses_first_waiter_context: Option<bool>,
        first_waiter_cancellation_aborts_shared_work: Option<bool>,
        later_waiter_still_eligible: Option<bool>,
    },
    BroadcastLag {
        same_receiver_and_channel: Option<bool>,
        lag_occurred_while_channel_open: Option<bool>,
        resume_required_by_policy: Option<bool>,
        lag_caused_permanent_exit: Option<bool>,
    },
}

impl Dispatch {
    pub(super) fn rule(&self) -> &'static Rule {
        match self {
            Self::ScopedValueHandoff { .. } => &SCOPED_VALUE_HANDOFF,
            Self::ReactiveRoute { .. } => &BLOCKED_EVENT_LOOP,
            Self::CollectLatestEffect { .. } => &INTERRUPTED_FLOW_EFFECT,
            Self::SupervisedDeferred { .. } => &SUPERVISED_DEFERRED,
            Self::SingleflightWaiter { .. } => &SINGLEFLIGHT_CANCELLATION,
            Self::BroadcastLag { .. } => &BROADCAST_LAG,
        }
    }

    pub(super) fn verdict(&self) -> Option<bool> {
        match self {
            Self::ScopedValueHandoff {
                same_scoped_key,
                caller_binding_active,
                executor_handoff,
                worker_read_has_no_compatible_binding,
            } => every([
                *same_scoped_key,
                *caller_binding_active,
                *executor_handoff,
                *worker_read_has_no_compatible_binding,
            ]),
            Self::ReactiveRoute {
                framework,
                same_route_and_profile,
                effective_dispatch,
                blocking_operation_reached,
                offloaded_before_operation,
            } => every([
                framework.as_ref().map(|_| true),
                *same_route_and_profile,
                effective_dispatch
                    .as_ref()
                    .map(|dispatch| matches!(dispatch, RouteDispatch::EventLoop)),
                *blocking_operation_reached,
                offloaded_before_operation.map(|offloaded| !offloaded),
            ]),
            Self::CollectLatestEffect {
                replacement_cancelled_previous_item,
                effect_required_by_delivery_contract,
                effect_left_partly_completed,
                compensated_or_resumed,
            } => every([
                *replacement_cancelled_previous_item,
                *effect_required_by_delivery_contract,
                *effect_left_partly_completed,
                compensated_or_resumed.map(|handled| !handled),
            ]),
            Self::SupervisedDeferred {
                same_supervised_deferred,
                computation_failed,
                joined_without_observing_result,
                required_result_reported_as_success,
            } => every([
                *same_supervised_deferred,
                *computation_failed,
                *joined_without_observing_result,
                *required_result_reported_as_success,
            ]),
            Self::SingleflightWaiter {
                same_inflight_group_and_key,
                shared_work_uses_first_waiter_context,
                first_waiter_cancellation_aborts_shared_work,
                later_waiter_still_eligible,
            } => every([
                *same_inflight_group_and_key,
                *shared_work_uses_first_waiter_context,
                *first_waiter_cancellation_aborts_shared_work,
                *later_waiter_still_eligible,
            ]),
            Self::BroadcastLag {
                same_receiver_and_channel,
                lag_occurred_while_channel_open,
                resume_required_by_policy,
                lag_caused_permanent_exit,
            } => every([
                *same_receiver_and_channel,
                *lag_occurred_while_channel_open,
                *resume_required_by_policy,
                *lag_caused_permanent_exit,
            ]),
        }
    }

    pub(super) fn message(&self) -> &'static str {
        match self {
            Self::ScopedValueHandoff { .. } => {
                "The worker reads the same key after an executor handoff that drops the caller's binding. Pass the value explicitly or establish the binding in the worker."
            }
            Self::ReactiveRoute { .. } => {
                "The route reaches blocking work on its effective event-loop dispatcher. Offload the work or choose a worker dispatcher for this route."
            }
            Self::CollectLatestEffect { .. } => {
                "Cancellation by the next item leaves this required effect partly complete. Serialize these effects or ensure cancellation rolls back or resumes the interrupted work."
            }
            Self::SupervisedDeferred { .. } => {
                "Joining this supervised Deferred waits for completion without observing its failed computation. Await the result or map the failure before reporting success."
            }
            Self::SingleflightWaiter { .. } => {
                "The first waiter cancels the shared work even though another waiter can still use the result. Give shared work its own bounded context."
            }
            Self::BroadcastLag { .. } => {
                "The channel remains open after this lag error, but the receiver exits despite a resume requirement. Handle lag explicitly and resume or resynchronize according to the subscriber contract."
            }
        }
    }
}
