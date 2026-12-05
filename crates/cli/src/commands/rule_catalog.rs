use std::{collections::BTreeMap, sync::OnceLock};

use anyhow::Context;
use autoreview_core::find_rule_definition;
use serde::{Deserialize, Serialize};

pub(super) fn subcategory_matches(label: &str, selector: &str) -> bool {
    let selector = selector.trim();
    label == selector
        || label
            .strip_prefix(selector)
            .is_some_and(|suffix| suffix.starts_with('.'))
}

pub fn list_builtin(subcategories: &[String], json: bool) -> anyhow::Result<()> {
    let rules: Vec<_> = autoreview_core::list_builtin_rules()
        .into_iter()
        .filter(|rule| {
            subcategories.is_empty()
                || rule.subcategories.iter().any(|label| {
                    subcategories
                        .iter()
                        .any(|selector| subcategory_matches(label, selector))
                })
        })
        .collect();
    if json {
        println!("{}", serde_json::to_string_pretty(&rules)?);
    } else {
        for rule in rules {
            println!(
                "{}\t{}\t{}\t{}",
                rule.id,
                rule.category,
                rule.kind,
                rule.subcategories.join(", ")
            );
        }
    }
    Ok(())
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct GuidanceFields {
    #[serde(skip_serializing_if = "Option::is_none")]
    language: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    message: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    note: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    severity: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    enabled_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    metric: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    threshold: Option<usize>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    files: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    ignores: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    references: Vec<String>,
    #[serde(default, skip_serializing)]
    metadata: ReferenceMetadata,
}

#[derive(Default, Deserialize)]
struct ReferenceMetadata {
    #[serde(default)]
    references: Vec<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RuleGuidance {
    id: String,
    kind: String,
    category: String,
    semantic: bool,
    #[serde(flatten)]
    fields: GuidanceFields,
    settings: Vec<&'static str>,
}

fn native_notes() -> anyhow::Result<&'static BTreeMap<String, String>> {
    static NOTES: OnceLock<Result<BTreeMap<String, String>, serde_yaml::Error>> = OnceLock::new();
    NOTES
        .get_or_init(|| serde_yaml::from_str(include_str!("../../rule-guidance/native.yml")))
        .as_ref()
        .map_err(|error| anyhow::anyhow!("{error}"))
        .context("Failed to load built-in guidance for native rules")
}

fn builtin_guidance(rule_id: &str) -> anyhow::Result<RuleGuidance> {
    let rule = find_rule_definition(rule_id, &[]).ok_or_else(|| {
        anyhow::anyhow!(
            "Unknown built-in rule '{rule_id}'. Use `autoreview rules list` to find its ID."
        )
    })?;
    let mut fields: GuidanceFields = serde_yaml::from_str(&rule.yaml)?;
    if matches!(rule.kind.as_str(), "artifact" | "framework" | "rust") && fields.note.is_none() {
        fields.note = native_notes()?.get(rule_id).cloned();
    }
    for reference in std::mem::take(&mut fields.metadata.references) {
        if !fields.references.contains(&reference) {
            fields.references.push(reference);
        }
    }
    let mut settings = Vec::new();
    match rule.kind.as_str() {
        "pattern" => settings.push("For a local variant, pattern YAML controls severity, constraints, files, and ignores. Built-in definitions are selected at build time."),
        "threshold" => settings.push("To change this limit, register a threshold rule in a local pack using the same metric. Include the design aspect when filtering a review."),
        "taint" => settings.push("A local taint rule can define sources, sinks, and sanitizers. Verify its behavior on safe and unsafe flows before enabling a pack."),
        "call-sequence" => settings.push("A local call-sequence rule can define the initiating call and which later calls or guards satisfy the requirement."),
        "artifact" if fields.enabled_by.as_deref().is_some_and(|value| value.starts_with("artifactChecks.goReview")) =>
            settings.push("Go build contexts are discovered automatically. Set artifactChecks.goReview in .autoreview/config.yaml to override the build contexts. See docs/go-review.md for setup."),
        "artifact" if fields.enabled_by.as_deref() == Some("artifactChecks.ecosystemContractsEvidence") =>
            settings.push("Reads .autoreview/ecosystem-contracts.json when present. Use artifactChecks.ecosystemContractsEvidence for a custom path. See docs/ecosystem-contract-evidence.md."),
        "artifact" | "framework" if fields.enabled_by.as_deref().is_some_and(|value| value.starts_with("artifactChecks.")) =>
            settings.push("Set the artifactChecks option in .autoreview/config.yaml. See docs/rule-settings.md for examples."),
        "framework" | "rust" => settings.push("This check runs as part of built-in analysis for supported files. Pack configuration has no parameter for this check."),
        _ => {}
    }
    if rule.semantic {
        settings.push("A normal review can use model verification to confirm matches. Use --static-only to inspect raw findings.");
    }
    Ok(RuleGuidance {
        id: rule.id,
        kind: rule.kind,
        category: rule.category,
        semantic: rule.semantic,
        fields,
        settings,
    })
}

pub fn describe_builtin(rule_id: &str, json: bool) -> anyhow::Result<()> {
    let rule = builtin_guidance(rule_id)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&rule)?);
        return Ok(());
    }
    let fields = &rule.fields;
    println!("{} ({}, {})", rule.id, rule.category, rule.kind);
    if let Some(language) = &fields.language {
        println!("Language: {language}");
    }
    for line in [&fields.title, &fields.message, &fields.note]
        .into_iter()
        .flatten()
    {
        println!("\n{}", line.trim());
    }
    if let Some(enabled_by) = &fields.enabled_by {
        println!("\nEnabled by {enabled_by}");
    }
    if let Some(severity) = &fields.severity {
        println!("\nDeclared severity: {severity}");
    }
    if let (Some(metric), Some(threshold)) = (&fields.metric, fields.threshold) {
        println!("\nBuilt-in threshold for {metric}: {threshold}");
    }
    for (label, globs) in [("Files", &fields.files), ("Ignores", &fields.ignores)] {
        if !globs.is_empty() {
            println!("\n{label}: {}", globs.join(", "));
        }
    }
    for setting in rule.settings {
        println!("\n{setting}");
    }
    for reference in &fields.references {
        println!("\n{reference}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_catalog_entries_have_a_description_fix_and_settings() {
        for entry in autoreview_core::list_builtin_rules() {
            let rule =
                builtin_guidance(&entry.id).unwrap_or_else(|error| panic!("{}: {error}", entry.id));
            assert!(
                [&rule.fields.message, &rule.fields.title]
                    .into_iter()
                    .flatten()
                    .any(|description| !description.trim().is_empty()),
                "{} is missing a description",
                entry.id
            );
            assert!(
                rule.fields
                    .note
                    .as_deref()
                    .is_some_and(|note| !note.trim().is_empty()),
                "{} is missing a fix explanation",
                entry.id
            );
            assert!(
                rule.fields.enabled_by.is_some() || !rule.settings.is_empty(),
                "{} is missing settings guidance",
                entry.id
            );
        }
    }

    #[test]
    fn policy_enabled_framework_guidance_names_repository_configuration() {
        let rule = builtin_guidance("openai-chat-completion-output-budget-required").unwrap();
        assert_eq!(
            rule.fields.enabled_by.as_deref(),
            Some("artifactChecks.openAiChatCompletionBudget")
        );
        assert!(rule.settings.iter().any(|setting| setting.contains(".autoreview/config.yaml")));
        assert!(!rule.settings.iter().any(|setting| setting.contains("no parameter")));
    }

    #[test]
    fn threshold_guidance_reports_the_effective_builtin_value() {
        let rule = builtin_guidance("cyclomatic-complexity").unwrap();
        assert_eq!(rule.fields.metric.as_deref(), Some("cyclomatic-complexity"));
        assert_eq!(rule.fields.threshold, Some(10));
        assert!(rule
            .settings
            .iter()
            .any(|setting| setting.contains("same metric")));
    }

    #[test]
    fn go_project_guidance_reports_discovery_and_explicit_contexts() {
        let rule = builtin_guidance("go-review-mutex-channel-deadlock").unwrap();
        assert!(rule.settings.iter().any(|setting| {
            setting.contains("discovered automatically") && setting.contains("artifactChecks.goReview")
        }));
    }

    #[test]
    fn compiled_rule_family_variants_keep_shared_fix_guidance() {
        for id in [
            "js-prom-client-high-cardinality-label",
            "ts-prom-client-high-cardinality-label",
            "go-prometheus-high-cardinality-label",
        ] {
            let rule = builtin_guidance(id).unwrap();
            assert!(rule
                .fields
                .note
                .as_deref()
                .unwrap()
                .contains("route template"));
        }
    }

    #[test]
    fn native_guidance_covers_the_catalog_and_has_no_stale_ids() {
        let entries: Vec<_> = autoreview_core::list_builtin_rules()
            .into_iter()
            .filter(|entry| matches!(entry.kind.as_str(), "artifact" | "framework" | "rust"))
            .collect();
        let notes = native_notes().unwrap();
        assert_eq!(notes.len(), entries.len());
        for entry in entries {
            assert!(
                notes
                    .get(&entry.id)
                    .is_some_and(|note| !note.trim().is_empty()),
                "{}",
                entry.id
            );
            let rule = builtin_guidance(&entry.id).unwrap();
            assert_eq!(rule.fields.note.as_ref(), notes.get(&entry.id));
        }
    }
}
