use serde::Deserialize;

use super::{CONFIG, TOOL, every};
use crate::analyzers::artifact_policy::Rule;

pub(super) const PROTECTED_REDIRECT_HEADER: Rule = rule(
    "rust-reqwest-redirect-forwards-protected-header-beyond-origin",
    "reqwest forwards a protected header beyond its permitted origin",
    "security.data-exposure",
    "https://docs.rs/reqwest/latest/reqwest/redirect/index.html",
);
pub(super) const TLS_INTERMEDIATE: Rule = rule(
    "rust-rustls-deployed-chain-loses-required-intermediate",
    "Deployed rustls chain loses a required intermediate",
    "io.tls",
    "https://docs.rs/rustls/latest/rustls/struct.ConfigBuilder.html#method.with_single_cert",
);
pub(super) const CARGO_FEATURE_CONTRACT: Rule = rule(
    "rust-cargo-feature-change-regresses-deployed-adapter-contract",
    "Cargo feature change regresses a deployed adapter contract",
    "security.configuration",
    "https://doc.rust-lang.org/cargo/reference/features.html#inspecting-resolved-features",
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
pub(in crate::analyzers::ecosystem_contracts) enum RustTransport {
    ReqwestRedirect {
        same_client_and_redirect: Option<bool>,
        effective_forwarding_policy_resolved: Option<bool>,
        header_protected_by_origin_contract: Option<bool>,
        destination_outside_permitted_origin: Option<bool>,
        header_received_by_destination: Option<bool>,
    },
    RustlsChain {
        same_deployed_listener_and_expected_trust: Option<bool>,
        baseline_served_required_chain: Option<bool>,
        configured_chain_contains_required_intermediate: Option<bool>,
        runtime_presents_intermediate: Option<bool>,
        handshake_fails_for_missing_intermediate: Option<bool>,
    },
    CargoFeatureContract {
        same_deployed_target_profile_and_adapter: Option<bool>,
        cargo_resolved_features_compared: Option<bool>,
        effective_feature_change_controls_adapter: Option<bool>,
        baseline_enforced_declared_trust_or_timeout: Option<bool>,
        observed_adapter_breaks_declared_contract: Option<bool>,
    },
}

impl RustTransport {
    pub(super) fn rule(&self) -> &'static Rule {
        match self {
            Self::ReqwestRedirect { .. } => &PROTECTED_REDIRECT_HEADER,
            Self::RustlsChain { .. } => &TLS_INTERMEDIATE,
            Self::CargoFeatureContract { .. } => &CARGO_FEATURE_CONTRACT,
        }
    }

    pub(super) fn verdict(&self) -> Option<bool> {
        match self {
            Self::ReqwestRedirect {
                same_client_and_redirect,
                effective_forwarding_policy_resolved,
                header_protected_by_origin_contract,
                destination_outside_permitted_origin,
                header_received_by_destination,
            } => every([
                *same_client_and_redirect,
                *effective_forwarding_policy_resolved,
                *header_protected_by_origin_contract,
                *destination_outside_permitted_origin,
                *header_received_by_destination,
            ]),
            Self::RustlsChain {
                same_deployed_listener_and_expected_trust,
                baseline_served_required_chain,
                configured_chain_contains_required_intermediate,
                runtime_presents_intermediate,
                handshake_fails_for_missing_intermediate,
            } => every([
                *same_deployed_listener_and_expected_trust,
                *baseline_served_required_chain,
                *configured_chain_contains_required_intermediate,
                runtime_presents_intermediate.map(|present| !present),
                *handshake_fails_for_missing_intermediate,
            ]),
            Self::CargoFeatureContract {
                same_deployed_target_profile_and_adapter,
                cargo_resolved_features_compared,
                effective_feature_change_controls_adapter,
                baseline_enforced_declared_trust_or_timeout,
                observed_adapter_breaks_declared_contract,
            } => every([
                *same_deployed_target_profile_and_adapter,
                *cargo_resolved_features_compared,
                *effective_feature_change_controls_adapter,
                *baseline_enforced_declared_trust_or_timeout,
                *observed_adapter_breaks_declared_contract,
            ]),
        }
    }

    pub(super) fn message(&self) -> &'static str {
        match self {
            Self::ReqwestRedirect { .. } => {
                "The effective redirect policy forwards this application-protected header outside its permitted origin. Drop it before following the redirect or require an origin allowed by the contract."
            }
            Self::RustlsChain { .. } => {
                "The deployed rustls listener no longer presents the required intermediate from its configured chain. Preserve the chain supplied to the listener and verify a handshake with the intended trust store."
            }
            Self::CargoFeatureContract { .. } => {
                "The resolved feature change alters this deployed adapter's runtime behavior enough to violate the declared trust or timeout policy. Restore the required feature configuration and verify it on the deployed profile."
            }
        }
    }
}
