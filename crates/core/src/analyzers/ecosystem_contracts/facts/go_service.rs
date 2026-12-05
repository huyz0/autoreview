use serde::Deserialize;

use super::{CONFIG, TOOL, every};
use crate::analyzers::artifact_policy::Rule;

pub(super) const REDIS_WATCH: Rule = rule(
    "go-redis-watch-retry-reuses-stale-value",
    "Redis WATCH retry writes from a stale external read",
    "persistence.data-integrity",
    "https://redis.io/docs/latest/develop/interact/transactions/#watch-explained",
);
pub(super) const CONTROLLER_FINALIZER: Rule = rule(
    "go-controller-removes-finalizer-after-failed-cleanup",
    "Controller removes a finalizer after required cleanup fails",
    "resource.lifecycle",
    "https://kubernetes.io/docs/concepts/overview/working-with-objects/finalizers/",
);
pub(super) const CONTROLLER_CACHE_INDEX: Rule = rule(
    "go-controller-uncached-client-uses-cache-only-index",
    "Uncached controller client queries a cache-only index",
    "reliability.error-handling",
    "https://pkg.go.dev/sigs.k8s.io/controller-runtime/pkg/client#MatchingFields",
);
pub(super) const FIBER_LIFETIME: Rule = rule(
    "go-fiber-request-backed-data-outlives-handler",
    "Fiber consumer retains request-backed data after the handler",
    "resource.lifecycle",
    "https://docs.gofiber.io/v2.x/api/ctx#bodyraw",
);
pub(super) const SQS_BATCH: Rule = rule(
    "go-sqs-batch-acknowledges-failed-entry",
    "SQS batch acknowledgement loses a failed entry",
    "reliability.event-delivery",
    "https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_SendMessageBatch.html",
);
pub(super) const S3_MULTIPART: Rule = rule(
    "go-s3-multipart-failure-leaves-unowned-parts",
    "S3 multipart failure leaves parts outside the cleanup contract",
    "resource.lifecycle",
    "https://docs.aws.amazon.com/AmazonS3/latest/userguide/mpu-abort-incomplete-mpu-lifecycle-config.html",
);
pub(super) const METRIC_CARDINALITY: Rule = rule(
    "go-otel-metric-attributes-exceed-cardinality-budget",
    "OpenTelemetry instrument exceeds its cardinality budget",
    "performance.observability",
    "https://opentelemetry.io/docs/specs/otel/metrics/sdk/#cardinality-limits",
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
pub(in crate::analyzers::ecosystem_contracts) enum GoService {
    RedisWatch {
        same_watched_key: Option<bool>,
        retried_conflicted_attempt: Option<bool>,
        retry_reuses_external_value: Option<bool>,
        committed_write_loses_concurrent_update: Option<bool>,
    },
    ControllerFinalizer {
        same_deletion_and_finalizer: Option<bool>,
        required_cleanup_failed: Option<bool>,
        finalizer_removal_persisted: Option<bool>,
        cleanup_recovered_before_removal: Option<bool>,
    },
    ControllerCacheIndex {
        same_resource_and_selector: Option<bool>,
        registered_local_index_exists: Option<bool>,
        effective_client_bypasses_index: Option<bool>,
        api_rejects_field_selector: Option<bool>,
    },
    FiberLifetime {
        same_request_backed_data: Option<bool>,
        effective_configuration_copies_data: Option<bool>,
        consumer_runs_after_request_returns: Option<bool>,
        retained_data_changes_on_reuse: Option<bool>,
    },
    SqsBatch {
        same_batch_entry: Option<bool>,
        top_level_error_is_nil: Option<bool>,
        result_reports_failed_entry: Option<bool>,
        failed_entry_loses_retry_eligibility: Option<bool>,
    },
    S3Multipart(S3Multipart),
    MetricCardinality {
        same_instrument_and_workload: Option<bool>,
        new_attribute_participates_in_series_identity: Option<bool>,
        observed_distinct_series: Option<u64>,
        series_budget: Option<u64>,
    },
}

impl GoService {
    pub(super) fn rule(&self) -> &'static Rule {
        match self {
            Self::RedisWatch { .. } => &REDIS_WATCH,
            Self::ControllerFinalizer { .. } => &CONTROLLER_FINALIZER,
            Self::ControllerCacheIndex { .. } => &CONTROLLER_CACHE_INDEX,
            Self::FiberLifetime { .. } => &FIBER_LIFETIME,
            Self::SqsBatch { .. } => &SQS_BATCH,
            Self::S3Multipart(..) => &S3_MULTIPART,
            Self::MetricCardinality { .. } => &METRIC_CARDINALITY,
        }
    }

    pub(super) fn verdict(&self) -> Option<bool> {
        match self {
            Self::RedisWatch {
                same_watched_key,
                retried_conflicted_attempt,
                retry_reuses_external_value,
                committed_write_loses_concurrent_update,
            } => every([
                *same_watched_key,
                *retried_conflicted_attempt,
                *retry_reuses_external_value,
                *committed_write_loses_concurrent_update,
            ]),
            Self::ControllerFinalizer {
                same_deletion_and_finalizer,
                required_cleanup_failed,
                finalizer_removal_persisted,
                cleanup_recovered_before_removal,
            } => every([
                *same_deletion_and_finalizer,
                *required_cleanup_failed,
                *finalizer_removal_persisted,
                cleanup_recovered_before_removal.map(|value| !value),
            ]),
            Self::ControllerCacheIndex {
                same_resource_and_selector,
                registered_local_index_exists,
                effective_client_bypasses_index,
                api_rejects_field_selector,
            } => every([
                *same_resource_and_selector,
                *registered_local_index_exists,
                *effective_client_bypasses_index,
                *api_rejects_field_selector,
            ]),
            Self::FiberLifetime {
                same_request_backed_data,
                effective_configuration_copies_data,
                consumer_runs_after_request_returns,
                retained_data_changes_on_reuse,
            } => every([
                *same_request_backed_data,
                effective_configuration_copies_data.map(|value| !value),
                *consumer_runs_after_request_returns,
                *retained_data_changes_on_reuse,
            ]),
            Self::SqsBatch {
                same_batch_entry,
                top_level_error_is_nil,
                result_reports_failed_entry,
                failed_entry_loses_retry_eligibility,
            } => every([
                *same_batch_entry,
                *top_level_error_is_nil,
                *result_reports_failed_entry,
                *failed_entry_loses_retry_eligibility,
            ]),
            Self::S3Multipart(evidence) => evidence.verdict(),
            Self::MetricCardinality {
                same_instrument_and_workload,
                new_attribute_participates_in_series_identity,
                observed_distinct_series,
                series_budget,
            } => every([
                *same_instrument_and_workload,
                *new_attribute_participates_in_series_identity,
                observed_distinct_series
                    .zip(*series_budget)
                    .map(|(observed, budget)| observed > budget),
            ]),
        }
    }

    pub(super) fn message(&self) -> &'static str {
        match self {
            Self::RedisWatch { .. } => {
                "The retried update commits a value computed from the read made before the watch. Read the same key again within each watched attempt."
            }
            Self::ControllerFinalizer { .. } => {
                "The deletion removes its guarding finalizer after the required external cleanup fails. Keep the finalizer until cleanup succeeds so reconciliation can retry."
            }
            Self::ControllerCacheIndex { .. } => {
                "The resolved client sends the local-only selector to the API server and receives a rejection. Use the indexed cache or an API-supported field selector."
            }
            Self::FiberLifetime { .. } => {
                "The asynchronous consumer reads request-backed data after Fiber releases the request. Copy the value before it leaves the handler or enable verified immutable mode."
            }
            Self::SqsBatch { .. } => {
                "The SDK returns success for the batch operation while reporting this entry as failed. Use the per-entry result before acknowledging work and retain the failed entry for retry."
            }
            Self::S3Multipart(..) => {
                "The uploader leaves partial data after a failed multipart upload and the declared cleanup window has no eligible abort path. Abort on failure or verify that the bucket lifecycle covers this upload."
            }
            Self::MetricCardinality { .. } => {
                "The new metric attribute contributes to more live series than the declared budget for this instrument. Use a bounded attribute or establish a passing metric profile."
            }
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(in crate::analyzers::ecosystem_contracts) struct S3Multipart {
    same_upload_in_bucket: Option<bool>,
    partial_upload_failed_with_stored_parts: Option<bool>,
    effective_uploader_leaves_parts_on_error: Option<bool>,
    bucket_aborts_within_cleanup_window: Option<bool>,
    owner_aborts_within_cleanup_window: Option<bool>,
}

impl S3Multipart {
    fn verdict(&self) -> Option<bool> {
        let Self {
            same_upload_in_bucket,
            partial_upload_failed_with_stored_parts,
            effective_uploader_leaves_parts_on_error,
            bucket_aborts_within_cleanup_window,
            owner_aborts_within_cleanup_window,
        } = self;
        every([
            *same_upload_in_bucket,
            *partial_upload_failed_with_stored_parts,
            *effective_uploader_leaves_parts_on_error,
            bucket_aborts_within_cleanup_window.map(|value| !value),
            owner_aborts_within_cleanup_window.map(|value| !value),
        ])
    }
}
