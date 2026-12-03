use super::{finding, has_matching_formula, valid_languages, Node, Rule, SINGLE_CHILD};
use autoreview_schema::AgentFinding;

pub(super) const EMPTY_MESSAGE: Rule = Rule {
    id: "semgrep-config-empty-rule-message",
    title: "Semgrep rule has an empty finding message",
    enabled_by: "Semgrep rule declaration",
    ..SINGLE_CHILD
};

pub(super) const FUSED_LIST_ITEM: Rule = Rule {
    id: "semgrep-config-missing-pattern-list-separator",
    title: "Semgrep list item is missing a space after the dash",
    enabled_by: "Semgrep rule declaration",
    ..SINGLE_CHILD
};

pub(super) fn inspect(path: &str, rule: &Node, id_key: &Node, findings: &mut Vec<AgentFinding>) {
    if let Some((_, languages)) = rule.field("languages") {
        if !valid_languages(languages) {
            return;
        }
        inspect_pattern_groups(path, rule, id_key, findings);
    }
    if let Some((key, value)) = rule.field("message") {
        if !value.is_null()
            && value
                .string_text()
                .is_some_and(|text| text.trim().is_empty())
            && has_matching_formula(rule)
        {
            findings.push(finding(
                &EMPTY_MESSAGE,
                path,
                key,
                id_key,
                "Describe what the finding means and how to address it in the rule message.",
            ));
        }
    }
}

fn inspect_pattern_groups(
    path: &str,
    mapping: &Node,
    id_key: &Node,
    findings: &mut Vec<AgentFinding>,
) {
    if !mapping.has_unique_direct_fields() {
        return;
    }
    for (key, group) in mapping.fields() {
        if !matches!(
            key.text(),
            Some(
                "patterns"
                    | "pattern-either"
                    | "pattern-sources"
                    | "pattern-sinks"
                    | "pattern-sanitizers"
                    | "pattern-propagators"
            )
        ) || group.is_tagged()
        {
            continue;
        }
        if group.has_unique_direct_fields() {
            for (entry, _) in group.fields() {
                if entry.is_plain_scalar() && entry.text().is_some_and(is_fused_operator) {
                    findings.push(finding(
                        &FUSED_LIST_ITEM,
                        path,
                        entry,
                        id_key,
                        "Add a space after the dash so this pattern becomes a YAML list item.",
                    ));
                }
            }
        }
        for item in group.sequence() {
            inspect_pattern_groups(path, item, id_key, findings);
        }
    }
}

fn is_fused_operator(text: &str) -> bool {
    matches!(
        text,
        "-pattern"
            | "-patterns"
            | "-pattern-either"
            | "-pattern-regex"
            | "-pattern-not"
            | "-pattern-not-regex"
            | "-pattern-inside"
            | "-pattern-not-inside"
            | "-focus-metavariable"
            | "-metavariable-pattern"
            | "-metavariable-regex"
            | "-metavariable-comparison"
    )
}
