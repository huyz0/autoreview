use serde::Deserialize;

use super::{CONFIG, TOOL, every};
use crate::analyzers::artifact_policy::Rule;

pub(super) const SHADED_PROVIDER: Rule = rule(
    "java-shaded-jar-loses-required-service-provider",
    "Shaded JAR loses a required ServiceLoader provider",
    "packaging.runtime-dependencies",
    "https://maven.apache.org/plugins/maven-shade-plugin/examples/resource-transformers.html",
);
pub(super) const KOTLIN_SUBTYPE: Rule = rule(
    "kotlin-serialization-subtype-breaks-legacy-decoder",
    "New polymorphic subtype breaks a supported Kotlin decoder",
    "compatibility.serialization",
    "https://kotlinlang.org/api/kotlinx.serialization/kotlinx-serialization-json/",
);
pub(super) const KOTLIN_COERCION: Rule = rule(
    "kotlin-serialization-coercion-accepts-invalid-domain-input",
    "Kotlin JSON coercion accepts input that must be rejected",
    "validation.input",
    "https://kotlinlang.org/api/kotlinx.serialization/kotlinx-serialization-json/kotlinx.serialization.json/-json-builder/coerce-input-values.html",
);
pub(super) const SERDE_UNTAGGED: Rule = rule(
    "rust-serde-untagged-change-reinterprets-supported-payload",
    "Serde untagged change reinterprets a supported payload",
    "compatibility.serialization",
    "https://serde.rs/enum-representations.html#untagged",
);
pub(super) const MERGE_PATCH_CLEAR: Rule = rule(
    "rust-json-merge-patch-omits-required-null",
    "JSON Merge Patch omits a required clear operation",
    "persistence.data-integrity",
    "https://www.rfc-editor.org/rfc/rfc7396.html",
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
pub(in crate::analyzers::ecosystem_contracts) enum Payload {
    ShadedProvider {
        packaged_classpath_valid: Option<bool>,
        baseline_consumer_resolves_required_provider: Option<bool>,
        same_consumer_expected_after_shading: Option<bool>,
        packaged_descriptor_loses_provider: Option<bool>,
        required_provider_resolves_after_shading: Option<bool>,
    },
    KotlinSubtype {
        legacy_decoder_in_supported_release: Option<bool>,
        effective_polymorphic_settings_resolved: Option<bool>,
        new_discriminator_reaches_legacy_decoder: Option<bool>,
        legacy_decoder_rejects_supported_payload: Option<bool>,
    },
    KotlinCoercion {
        effective_coercion_enabled: Option<bool>,
        exact_input_must_be_rejected: Option<bool>,
        invalid_value_coerced_to_domain_default: Option<bool>,
        boundary_accepts_coerced_default: Option<bool>,
    },
    SerdeUntagged {
        same_supported_payload: Option<bool>,
        old_variant: Option<String>,
        new_variant: Option<String>,
        variant_change_alters_required_interpretation: Option<bool>,
    },
    MergePatchClear {
        same_resource_and_field: Option<bool>,
        operation_requires_clearing_existing_field: Option<bool>,
        serde_omits_null_field: Option<bool>,
        merge_patch_preserves_prior_field: Option<bool>,
    },
}

impl Payload {
    pub(super) fn rule(&self) -> &'static Rule {
        match self {
            Self::ShadedProvider { .. } => &SHADED_PROVIDER,
            Self::KotlinSubtype { .. } => &KOTLIN_SUBTYPE,
            Self::KotlinCoercion { .. } => &KOTLIN_COERCION,
            Self::SerdeUntagged { .. } => &SERDE_UNTAGGED,
            Self::MergePatchClear { .. } => &MERGE_PATCH_CLEAR,
        }
    }

    pub(super) fn verdict(&self) -> Option<bool> {
        match self {
            Self::ShadedProvider {
                packaged_classpath_valid,
                baseline_consumer_resolves_required_provider,
                same_consumer_expected_after_shading,
                packaged_descriptor_loses_provider,
                required_provider_resolves_after_shading,
            } => every([
                *packaged_classpath_valid,
                *baseline_consumer_resolves_required_provider,
                *same_consumer_expected_after_shading,
                *packaged_descriptor_loses_provider,
                required_provider_resolves_after_shading.map(|resolves| !resolves),
            ]),
            Self::KotlinSubtype {
                legacy_decoder_in_supported_release,
                effective_polymorphic_settings_resolved,
                new_discriminator_reaches_legacy_decoder,
                legacy_decoder_rejects_supported_payload,
            } => every([
                *legacy_decoder_in_supported_release,
                *effective_polymorphic_settings_resolved,
                *new_discriminator_reaches_legacy_decoder,
                *legacy_decoder_rejects_supported_payload,
            ]),
            Self::KotlinCoercion {
                effective_coercion_enabled,
                exact_input_must_be_rejected,
                invalid_value_coerced_to_domain_default,
                boundary_accepts_coerced_default,
            } => every([
                *effective_coercion_enabled,
                *exact_input_must_be_rejected,
                *invalid_value_coerced_to_domain_default,
                *boundary_accepts_coerced_default,
            ]),
            Self::SerdeUntagged {
                same_supported_payload,
                old_variant,
                new_variant,
                variant_change_alters_required_interpretation,
            } => every([
                *same_supported_payload,
                old_variant
                    .as_ref()
                    .zip(new_variant.as_ref())
                    .map(|(old, new)| old != new),
                *variant_change_alters_required_interpretation,
            ]),
            Self::MergePatchClear {
                same_resource_and_field,
                operation_requires_clearing_existing_field,
                serde_omits_null_field,
                merge_patch_preserves_prior_field,
            } => every([
                *same_resource_and_field,
                *operation_requires_clearing_existing_field,
                *serde_omits_null_field,
                *merge_patch_preserves_prior_field,
            ]),
        }
    }

    pub(super) fn message(&self) -> &'static str {
        match self {
            Self::ShadedProvider { .. } => {
                "The packaged classpath loses the provider required by this consumer. Merge the service descriptor and verify the provider on the packaged classpath."
            }
            Self::KotlinSubtype { .. } => {
                "The supported older decoder rejects this new discriminator under its effective polymorphic configuration. Provide a compatible fallback or coordinate the release."
            }
            Self::KotlinCoercion { .. } => {
                "The effective JSON decoder coerces the invalid input to a default that passes the application boundary. Enforce the rejection before applying the default."
            }
            Self::SerdeUntagged { .. } => {
                "The same supported payload decodes into a different variant with a different required interpretation. Preserve the variant identity or coordinate a migration."
            }
            Self::MergePatchClear { .. } => {
                "The serializer omits the field that this operation needs to clear. The merge patch preserves the old value. Emit an explicit JSON null for that field."
            }
        }
    }
}
