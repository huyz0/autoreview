use serde::Deserialize;

use super::{CONFIG, TOOL, every};
use crate::analyzers::artifact_policy::Rule;

pub(super) const SWIFT_CANCELLATION: Rule = Rule {
    id: "kotlin-native-swift-cancellation-leaves-required-job-running",
    title: "Swift cancellation leaves the Kotlin Native job running",
    category: "correctness",
    subcategory: "reliability.cancellation",
    reference: "https://kotlinlang.org/docs/native-objc-interop.html#suspending-functions",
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
pub(in crate::analyzers::ecosystem_contracts) enum KotlinNative {
    SwiftCancellation {
        same_swift_wrapper_and_returned_native_job: Option<bool>,
        cancellation_required_by_bridge_contract: Option<bool>,
        caller_cancellation_observed_by_wrapper: Option<bool>,
        native_job_remains_active_after_wrapper_returns: Option<bool>,
    },
}

impl KotlinNative {
    pub(super) fn rule(&self) -> &'static Rule {
        &SWIFT_CANCELLATION
    }

    pub(super) fn verdict(&self) -> Option<bool> {
        let Self::SwiftCancellation {
            same_swift_wrapper_and_returned_native_job,
            cancellation_required_by_bridge_contract,
            caller_cancellation_observed_by_wrapper,
            native_job_remains_active_after_wrapper_returns,
        } = self;
        every([
            *same_swift_wrapper_and_returned_native_job,
            *cancellation_required_by_bridge_contract,
            *caller_cancellation_observed_by_wrapper,
            *native_job_remains_active_after_wrapper_returns,
        ])
    }

    pub(super) fn message(&self) -> &'static str {
        "The Swift wrapper finishes handling cancellation while its Kotlin Native job is still active. Connect caller cancellation to that job and verify the required cleanup boundary."
    }
}
