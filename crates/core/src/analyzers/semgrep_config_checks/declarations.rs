use super::{
    finding, search_formula, valid_languages, yaml_string, Formula, Node, Rule, SINGLE_CHILD,
};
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

pub(super) const MISSING_LANGUAGES: Rule = Rule {
    id: "semgrep-config-missing-rule-languages",
    title: "Semgrep rule is missing its languages declaration",
    ..EMPTY_MESSAGE
};

pub(super) const MISSING_MESSAGE: Rule = Rule {
    id: "semgrep-config-missing-rule-message",
    title: "Semgrep rule is missing its finding message",
    ..EMPTY_MESSAGE
};

pub(super) fn inspect(
    path: &str,
    rule: &Node,
    id_key: &Node,
    matching_formula: bool,
    findings: &mut Vec<AgentFinding>,
) {
    let languages = rule.field("languages");
    if let Some((_, languages)) = languages {
        if !valid_languages(languages) {
            return;
        }
        inspect_pattern_groups(path, rule, id_key, findings);
    }
    if !matching_formula {
        return;
    }
    let message = rule.field("message");
    let inferred_header = if languages.is_none() && message.is_none() {
        distinctive_formula(rule)
    } else {
        None
    };
    if languages.is_none() {
        let message_key = message
            .filter(|(_, value)| !value.is_tagged() && value.string_text().is_some())
            .map(|(key, _)| key);
        if let Some(key) = message_key.or(inferred_header) {
            findings.push(finding(
                &MISSING_LANGUAGES,
                path,
                id_key,
                key,
                "Declare the target languages for this rule.",
            ));
        }
    }
    match message {
        Some((key, value)) if !value.is_tagged() && !value.is_null() => {
            let Some(message) = value.string_text() else {
                return;
            };
            if message.trim().is_empty() {
                findings.push(finding(
                    &EMPTY_MESSAGE,
                    path,
                    key,
                    id_key,
                    "Describe what the finding means and how to address it in the rule message.",
                ));
            }
        }
        None => {
            if let Some(key) = languages.map(|(key, _)| key).or(inferred_header) {
                findings.push(finding(
                    &MISSING_MESSAGE,
                    path,
                    id_key,
                    key,
                    "Describe what the finding means and how to address it in the rule message.",
                ));
            }
        }
        _ => {}
    }
}

fn distinctive_formula(rule: &Node) -> Option<&Node> {
    let root = search_formula(rule, yaml_string)?;
    let Formula::Group { clauses, .. } = &root.formula else {
        return None;
    };
    clauses
        .iter()
        .any(|clause| {
            matches!(
                clause.formula,
                Formula::RangeExclusion | Formula::Constraint
            )
        })
        .then_some(root.key)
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
