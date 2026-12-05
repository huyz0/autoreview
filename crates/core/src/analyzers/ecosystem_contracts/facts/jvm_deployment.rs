use serde::Deserialize;

use super::{CONFIG, TOOL, every};
use crate::analyzers::artifact_policy::Rule;

pub(super) const NATIVE_RESOURCE: Rule = Rule {
    id: "java-native-image-loses-required-handler-resource",
    title: "Native image loses a required handler resource",
    category: "correctness",
    subcategory: "packaging.runtime-dependencies",
    reference: "https://www.graalvm.org/latest/reference-manual/native-image/metadata/#resources",
    tool: TOOL,
    enabled_by: CONFIG,
};

pub(super) const DURABLE_REPLACEMENT: Rule = Rule {
    id: "java-file-replacement-reports-success-before-required-durability",
    title: "File replacement reports success before its required durability boundary",
    category: "correctness",
    subcategory: "persistence.data-integrity",
    reference: "https://man7.org/linux/man-pages/man2/fsync.2.html",
    tool: TOOL,
    enabled_by: CONFIG,
};

#[derive(Deserialize)]
#[serde(
    tag = "contract",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub(in crate::analyzers::ecosystem_contracts) enum JvmDeployment {
    NativeResource {
        same_native_release_target_and_handler: Option<bool>,
        native_artifact_builds_for_target: Option<bool>,
        baseline_handler_reads_required_resource: Option<bool>,
        equivalent_runtime_resource_lookup_resolved: Option<bool>,
        head_handler_fails_to_read_required_resource: Option<bool>,
    },
    DurableReplacement {
        same_operation_and_supported_filesystem_profile: Option<bool>,
        replacement_contract_requires_durability: Option<bool>,
        replacement_returns_success: Option<bool>,
        required_persistence_barrier_missing: Option<bool>,
        fault_recovery_loses_replacement: Option<bool>,
    },
}

impl JvmDeployment {
    pub(super) fn rule(&self) -> &'static Rule {
        match self {
            Self::NativeResource { .. } => &NATIVE_RESOURCE,
            Self::DurableReplacement { .. } => &DURABLE_REPLACEMENT,
        }
    }

    pub(super) fn verdict(&self) -> Option<bool> {
        match self {
            Self::NativeResource {
                same_native_release_target_and_handler,
                native_artifact_builds_for_target,
                baseline_handler_reads_required_resource,
                equivalent_runtime_resource_lookup_resolved,
                head_handler_fails_to_read_required_resource,
            } => every([
                *same_native_release_target_and_handler,
                *native_artifact_builds_for_target,
                *baseline_handler_reads_required_resource,
                *equivalent_runtime_resource_lookup_resolved,
                *head_handler_fails_to_read_required_resource,
            ]),
            Self::DurableReplacement {
                same_operation_and_supported_filesystem_profile,
                replacement_contract_requires_durability,
                replacement_returns_success,
                required_persistence_barrier_missing,
                fault_recovery_loses_replacement,
            } => every([
                *same_operation_and_supported_filesystem_profile,
                *replacement_contract_requires_durability,
                *replacement_returns_success,
                *required_persistence_barrier_missing,
                *fault_recovery_loses_replacement,
            ]),
        }
    }

    pub(super) fn message(&self) -> &'static str {
        match self {
            Self::NativeResource { .. } => {
                "The built native release cannot read the required resource that the same handler used before. Register the resource for the native target and verify it in the resulting executable."
            }
            Self::DurableReplacement { .. } => {
                "The replacement reports success before a required persistence barrier and the fault replay loses the new state. Complete the applicable file and directory barriers before returning success."
            }
        }
    }
}
