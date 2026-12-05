use serde::Deserialize;

use super::{CONFIG, TOOL, every};
use crate::analyzers::artifact_policy::Rule;

pub(super) const STALE_COMPOSE_CALLBACK: Rule = rule(
    "kotlin-compose-effect-invokes-stale-callback",
    "A Compose effect invokes a stale callback after recomposition",
    "resource.lifecycle",
    "https://developer.android.com/develop/ui/compose/side-effects#rememberupdatedstate",
);
pub(super) const COMPOSE_ITEM_STATE: Rule = rule(
    "kotlin-compose-reorder-moves-state-to-different-item",
    "Compose list reorder transfers interaction state to a different item",
    "reliability.state-management",
    "https://developer.android.com/develop/ui/compose/lists#item-keys",
);
pub(super) const COMPOSE_STATE_BUDGET: Rule = rule(
    "kotlin-compose-saved-state-exceeds-screen-budget",
    "Compose saved state exceeds the screen's payload budget",
    "performance.memory",
    "https://developer.android.com/develop/ui/compose/state-saving",
);
pub(super) const KOIN_SCOPE_CAPTURE: Rule = rule(
    "kotlin-koin-singleton-retains-shorter-lived-scope",
    "Koin singleton retains a shorter-lived scoped instance",
    "resource.lifecycle",
    "https://insert-koin.io/docs/reference/koin-core/scopes/",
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
pub(in crate::analyzers::ecosystem_contracts) enum KotlinUi {
    ComposeCallback {
        same_effect_and_parent: Option<bool>,
        effect_keys_deliberately_unchanged: Option<bool>,
        parent_recomposed_with_replacement_callback: Option<bool>,
        effect_invokes_old_callback: Option<bool>,
    },
    ComposeItemState {
        same_list_and_interaction: Option<bool>,
        reordered_items_use_positional_identity: Option<bool>,
        interaction_state_persists_across_reorder: Option<bool>,
        state_observed_on_different_item: Option<bool>,
    },
    ComposeSavedState {
        same_screen_and_navigation_profile: Option<bool>,
        effective_registry_includes_remember_saveable_payload: Option<bool>,
        saved_state_budget_bytes: Option<u64>,
        observed_saved_state_bytes: Option<u64>,
    },
    KoinScopeCapture {
        same_singleton_and_resolved_scope: Option<bool>,
        effective_owner_lifetime_exceeds_scope: Option<bool>,
        shorter_lived_instance_replaced_or_closed: Option<bool>,
        singleton_still_reaches_old_instance: Option<bool>,
    },
}

impl KotlinUi {
    pub(super) fn rule(&self) -> &'static Rule {
        match self {
            Self::ComposeCallback { .. } => &STALE_COMPOSE_CALLBACK,
            Self::ComposeItemState { .. } => &COMPOSE_ITEM_STATE,
            Self::ComposeSavedState { .. } => &COMPOSE_STATE_BUDGET,
            Self::KoinScopeCapture { .. } => &KOIN_SCOPE_CAPTURE,
        }
    }

    pub(super) fn verdict(&self) -> Option<bool> {
        match self {
            Self::ComposeCallback {
                same_effect_and_parent,
                effect_keys_deliberately_unchanged,
                parent_recomposed_with_replacement_callback,
                effect_invokes_old_callback,
            } => every([
                *same_effect_and_parent,
                *effect_keys_deliberately_unchanged,
                *parent_recomposed_with_replacement_callback,
                *effect_invokes_old_callback,
            ]),
            Self::ComposeItemState {
                same_list_and_interaction,
                reordered_items_use_positional_identity,
                interaction_state_persists_across_reorder,
                state_observed_on_different_item,
            } => every([
                *same_list_and_interaction,
                *reordered_items_use_positional_identity,
                *interaction_state_persists_across_reorder,
                *state_observed_on_different_item,
            ]),
            Self::ComposeSavedState {
                same_screen_and_navigation_profile,
                effective_registry_includes_remember_saveable_payload,
                saved_state_budget_bytes,
                observed_saved_state_bytes,
            } => every([
                *same_screen_and_navigation_profile,
                *effective_registry_includes_remember_saveable_payload,
                observed_saved_state_bytes
                    .zip(*saved_state_budget_bytes)
                    .map(|(observed, budget)| observed > budget),
            ]),
            Self::KoinScopeCapture {
                same_singleton_and_resolved_scope,
                effective_owner_lifetime_exceeds_scope,
                shorter_lived_instance_replaced_or_closed,
                singleton_still_reaches_old_instance,
            } => every([
                *same_singleton_and_resolved_scope,
                *effective_owner_lifetime_exceeds_scope,
                *shorter_lived_instance_replaced_or_closed,
                *singleton_still_reaches_old_instance,
            ]),
        }
    }

    pub(super) fn message(&self) -> &'static str {
        match self {
            Self::ComposeCallback { .. } => {
                "The existing effect calls the earlier callback after the parent supplies a replacement. Read the latest callback through rememberUpdatedState or restart the effect when intended."
            }
            Self::ComposeItemState { .. } => {
                "The reorder leaves this persistent interaction state attached to its former position, now occupied by a different item. Use stable domain identities for the affected items."
            }
            Self::ComposeSavedState { .. } => {
                "The saved payload exceeds the declared byte budget for the same screen and navigation profile. Save the stable identity needed to restore the value or verify a smaller payload budget."
            }
            Self::KoinScopeCapture { .. } => {
                "The application singleton keeps reaching a scoped instance after its scope is closed or replaced. Resolve the active scope when used or align the owner's lifetime with the instance."
            }
        }
    }
}
