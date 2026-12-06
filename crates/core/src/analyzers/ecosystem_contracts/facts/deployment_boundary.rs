use serde::Deserialize;

use super::{correctness_rule, every};
use crate::analyzers::artifact_policy::Rule;

pub(super) const VIRTUAL_THREAD_FAN_OUT: Rule = Rule {
    category: "performance",
    ..correctness_rule(
        "java-virtual-thread-fan-out-exceeds-downstream-budget",
        "Virtual-thread fan-out exceeds downstream admission capacity",
        "resource.concurrency-budget",
        "https://docs.oracle.com/en/java/javase/21/core/virtual-threads.html",
    )
};
pub(super) const DECODED_ROUTE_BUDGET: Rule = Rule {
    category: "security",
    ..correctness_rule(
        "go-http-wire-guard-leaves-decoded-route-over-budget",
        "An HTTP wire guard leaves the decoded route over its byte budget",
        "resource-limits.decompression",
        "https://pkg.go.dev/net/http#MaxBytesHandler",
    )
};
pub(super) const TELEMETRY_EXPORT_DRAIN: Rule = correctness_rule(
    "rust-telemetry-shutdown-reports-success-with-pending-exports",
    "Telemetry shutdown reports success with required exports pending",
    "resource.lifecycle",
    "https://docs.rs/opentelemetry_sdk/0.31.0/opentelemetry_sdk/trace/struct.SdkTracerProvider.html",
);

#[derive(Deserialize)]
#[serde(
    tag = "contract",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub(in crate::analyzers::ecosystem_contracts) enum DeploymentBoundary {
    VirtualThreadFanOut {
        same_workload_and_downstream_pool: Option<bool>,
        virtual_thread_fan_out_causes_extra_outstanding_requests: Option<bool>,
        downstream_outstanding_request_budget: Option<u64>,
        observed_peak_outstanding_requests: Option<u64>,
    },
    DecodedRouteBudget {
        wire_guard_reaches_same_resolved_route: Option<bool>,
        decoder_runs_across_middleware_boundary: Option<bool>,
        route_accepts_measured_decoded_payload: Option<bool>,
        wire_bytes: Option<u64>,
        wire_byte_limit: Option<u64>,
        decoded_bytes: Option<u64>,
        decoded_byte_budget: Option<u64>,
    },
    TelemetryExportDrain {
        same_exporter_and_accepted_record_batch: Option<bool>,
        shutdown_contract_requires_export: Option<bool>,
        application_reports_shutdown_complete: Option<bool>,
        verified_exported_records_at_report: Option<u64>,
        required_export_count: Option<u64>,
    },
}

impl DeploymentBoundary {
    pub(super) fn rule(&self) -> &'static Rule {
        match self {
            Self::VirtualThreadFanOut { .. } => &VIRTUAL_THREAD_FAN_OUT,
            Self::DecodedRouteBudget { .. } => &DECODED_ROUTE_BUDGET,
            Self::TelemetryExportDrain { .. } => &TELEMETRY_EXPORT_DRAIN,
        }
    }

    pub(super) fn verdict(&self) -> Option<bool> {
        match self {
            Self::VirtualThreadFanOut {
                same_workload_and_downstream_pool,
                virtual_thread_fan_out_causes_extra_outstanding_requests,
                downstream_outstanding_request_budget,
                observed_peak_outstanding_requests,
            } => every([
                *same_workload_and_downstream_pool,
                *virtual_thread_fan_out_causes_extra_outstanding_requests,
                observed_peak_outstanding_requests.zip(*downstream_outstanding_request_budget)
                    .map(|(peak, budget)| peak > budget),
            ]),
            Self::DecodedRouteBudget {
                wire_guard_reaches_same_resolved_route,
                decoder_runs_across_middleware_boundary,
                route_accepts_measured_decoded_payload,
                wire_bytes,
                wire_byte_limit,
                decoded_bytes,
                decoded_byte_budget,
            } => every([
                *wire_guard_reaches_same_resolved_route,
                *decoder_runs_across_middleware_boundary,
                *route_accepts_measured_decoded_payload,
                wire_bytes.zip(*wire_byte_limit).map(|(wire, limit)| wire <= limit),
                decoded_bytes.zip(*decoded_byte_budget).map(|(decoded, budget)| decoded > budget),
            ]),
            Self::TelemetryExportDrain {
                same_exporter_and_accepted_record_batch,
                shutdown_contract_requires_export,
                application_reports_shutdown_complete,
                verified_exported_records_at_report,
                required_export_count,
            } => every([
                *same_exporter_and_accepted_record_batch,
                *shutdown_contract_requires_export,
                *application_reports_shutdown_complete,
                verified_exported_records_at_report.zip(*required_export_count)
                    .map(|(exported, required)| exported < required),
            ]),
        }
    }

    pub(super) fn message(&self) -> &'static str {
        match self {
            Self::VirtualThreadFanOut { .. } => {
                "The virtual-thread fan-out sends more outstanding requests to this downstream pool than the workload allows. Bound admission and verify the same workload and pool."
            }
            Self::DecodedRouteBudget { .. } => {
                "The route accepts a decoded payload above its budget even though the request fits the effective wire limit. Apply a separate decoded limit at the consumer boundary and reject over-budget input."
            }
            Self::TelemetryExportDrain { .. } => {
                "The application reports shutdown complete before the exporter delivers the required accepted records. Await a bounded exporter drain and check its result before reporting completion."
            }
        }
    }
}
