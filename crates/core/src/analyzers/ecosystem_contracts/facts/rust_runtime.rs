use serde::Deserialize;

use super::{CONFIG, TOOL, every};
use crate::analyzers::artifact_policy::Rule;

pub(super) const MAPPED_RANGE: Rule = rule(
    "rust-mapped-input-consumes-unvalidated-format-range",
    "Mapped input consumes a range that violates its format contract",
    "validation.input",
    "https://docs.rs/memmap2/latest/memmap2/struct.Mmap.html",
);
pub(super) const CRITERION_BOUNDARY: Rule = rule(
    "rust-criterion-times-excluded-setup",
    "Criterion times setup outside the operation contract",
    "performance.measurement",
    "https://docs.rs/criterion/latest/criterion/struct.Bencher.html",
);
pub(super) const MOKA_WEIGHT: Rule = rule(
    "rust-moka-cache-retained-weight-exceeds-budget",
    "Moka cache exceeds its retained-weight budget",
    "performance.memory",
    "https://docs.rs/moka/latest/moka/sync/struct.CacheBuilder.html#method.weigher",
);
pub(super) const FFI_CALLBACK_DRAIN: Rule = rule(
    "rust-ffi-callback-context-released-before-drain",
    "FFI callback loses its context before registration drain",
    "resource.lifecycle",
    "https://doc.rust-lang.org/nomicon/ffi.html#asynchronous-callbacks",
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
pub(in crate::analyzers::ecosystem_contracts) enum RustRuntime {
    MappedRange {
        same_mapping_and_format: Option<bool>,
        malformed_header_reaches_input_consumer: Option<bool>,
        consumed_range_violates_header_bounds: Option<bool>,
        exact_format_range_validated_before_use: Option<bool>,
    },
    CriterionBoundary {
        same_benchmark_and_operation: Option<bool>,
        operation_excludes_setup_or_teardown: Option<bool>,
        effective_measurement_boundary_resolved: Option<bool>,
        excluded_work_measured_per_iteration: Option<bool>,
    },
    MokaWeight {
        same_cache_and_workload: Option<bool>,
        retained_weight_budget: Option<u64>,
        observed_retained_weight: Option<u64>,
        effective_capacity_counts_entries: Option<bool>,
    },
    FfiCallbackDrain {
        same_registration_and_context: Option<bool>,
        native_contract_allows_inflight_callback_during_unregister: Option<bool>,
        unregister_has_started: Option<bool>,
        context_released_before_callback_finishes: Option<bool>,
        callback_has_no_compatible_retained_context: Option<bool>,
    },
}

impl RustRuntime {
    pub(super) fn rule(&self) -> &'static Rule {
        match self {
            Self::MappedRange { .. } => &MAPPED_RANGE,
            Self::CriterionBoundary { .. } => &CRITERION_BOUNDARY,
            Self::MokaWeight { .. } => &MOKA_WEIGHT,
            Self::FfiCallbackDrain { .. } => &FFI_CALLBACK_DRAIN,
        }
    }

    pub(super) fn verdict(&self) -> Option<bool> {
        match self {
            Self::MappedRange {
                same_mapping_and_format,
                malformed_header_reaches_input_consumer,
                consumed_range_violates_header_bounds,
                exact_format_range_validated_before_use,
            } => every([
                *same_mapping_and_format,
                *malformed_header_reaches_input_consumer,
                *consumed_range_violates_header_bounds,
                exact_format_range_validated_before_use.map(|checked| !checked),
            ]),
            Self::CriterionBoundary {
                same_benchmark_and_operation,
                operation_excludes_setup_or_teardown,
                effective_measurement_boundary_resolved,
                excluded_work_measured_per_iteration,
            } => every([
                *same_benchmark_and_operation,
                *operation_excludes_setup_or_teardown,
                *effective_measurement_boundary_resolved,
                *excluded_work_measured_per_iteration,
            ]),
            Self::MokaWeight {
                same_cache_and_workload,
                retained_weight_budget,
                observed_retained_weight,
                effective_capacity_counts_entries,
            } => every([
                *same_cache_and_workload,
                *effective_capacity_counts_entries,
                observed_retained_weight
                    .zip(*retained_weight_budget)
                    .map(|(observed, budget)| observed > budget),
            ]),
            Self::FfiCallbackDrain {
                same_registration_and_context,
                native_contract_allows_inflight_callback_during_unregister,
                unregister_has_started,
                context_released_before_callback_finishes,
                callback_has_no_compatible_retained_context,
            } => every([
                *same_registration_and_context,
                *native_contract_allows_inflight_callback_during_unregister,
                *unregister_has_started,
                *context_released_before_callback_finishes,
                *callback_has_no_compatible_retained_context,
            ]),
        }
    }

    pub(super) fn message(&self) -> &'static str {
        match self {
            Self::MappedRange { .. } => {
                "The mapped parser consumes bytes for a malformed range before proving the format's bounds. Check the arithmetic and validate the exact mapped range before reading it."
            }
            Self::CriterionBoundary { .. } => {
                "The Criterion measurement includes per-iteration work outside this benchmark's operation contract. Move that work outside the timer or declare an end-to-end benchmark."
            }
            Self::MokaWeight { .. } => {
                "The cache's effective capacity counts entries and retained weight exceeds the workload's budget. Provide the intended weight function and verify the eviction outcome."
            }
            Self::FfiCallbackDrain { .. } => {
                "Unregistration starts while a native invocation can still access this context. Keep the context alive until the native API confirms all callbacks are finished."
            }
        }
    }
}
