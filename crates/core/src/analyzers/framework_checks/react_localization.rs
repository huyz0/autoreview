use std::path::Path;

use autoreview_schema::artifact_config::{ReactLocalizationCheck, ReactLocalizationScope};
use autoreview_schema::{AgentFinding, LocationRange};
use tree_sitter::Node;

use super::super::artifact_policy::Rule;
use super::web::node_calls::{string_literal, NodeCalls};
use super::web::scoped_policy::{self, Scope};
use super::{children, descendants, text};

const I18NEXT: &[&str] = &["i18next"];
const REACT_I18NEXT: &[&str] = &["react-i18next"];
const MUI: &[&str] = &[
    "@mui/material",
    "@mui/material/TextField",
    "@mui/material/Tab",
];

pub(in crate::analyzers) const KEY: Rule = Rule {
    id: "react-i18next-key-format",
    category: "correctness",
    subcategory: "localization.translation-key",
    tool: "autoreview-react-localization",
    title: "i18next key does not use the repository format",
    reference: "https://www.i18next.com/translation-function/essentials",
    enabled_by: "artifactChecks.reactLocalization i18nextKeyFormat",
};

pub(in crate::analyzers) const TEXT: Rule = Rule {
    id: "react-unlocalized-user-text",
    subcategory: "localization.user-text",
    title: "User-facing React text is not localized",
    reference: "https://react.i18next.com/latest/trans-component",
    enabled_by: "artifactChecks.reactLocalization unlocalizedUserText",
    ..KEY
};

pub fn run_react_localization(
    root: &Path,
    changed: &[String],
    scopes: &[ReactLocalizationScope],
) -> anyhow::Result<Vec<AgentFinding>> {
    scoped_policy::run(
        root,
        changed,
        scopes.iter().map(|scope| Scope::new(&scope.paths, scope)),
        inspect,
    )
}

fn inspect(
    path: &str,
    source: &str,
    root: Node<'_>,
    scopes: &[Scope<'_, ReactLocalizationScope>],
) -> Vec<AgentFinding> {
    let scopes: Vec<_> = scopes.iter().filter(|scope| scope.matches(path)).collect();
    let enabled = |check| {
        scopes
            .iter()
            .any(|scope| scope.config.checks.contains(&check))
    };
    let keys = enabled(ReactLocalizationCheck::I18nextKeyFormat);
    let strings = enabled(ReactLocalizationCheck::UnlocalizedUserText);
    let hooks: Vec<_> = scopes
        .iter()
        .filter(|scope| {
            scope
                .config
                .checks
                .contains(&ReactLocalizationCheck::UnlocalizedUserText)
        })
        .flat_map(|scope| &scope.config.selection_label_hooks)
        .collect();
    let calls = NodeCalls::new(root, source);
    let mut findings = Vec::new();
    for node in descendants(root) {
        let hit = match node.kind() {
            "call_expression" if keys && is_translation_call(node, &calls, source) => {
                invalid_key(node, source).then_some((
                    &KEY,
                    node,
                    "Use a translation key of the form module.feature.key.",
                ))
            }
            "call_expression" if strings => {
                call_label(node, &calls, &hooks).and_then(|label| unlocalized(label, source))
            }
            "jsx_text" if strings && !excluded_text(node, &calls, source) => {
                human_text(text(node, source)).then_some((
                    &TEXT,
                    node,
                    "Pass visible text through the configured translation function.",
                ))
            }
            "jsx_opening_element" | "jsx_self_closing_element" if strings => {
                component_label(node, &calls, source).and_then(|label| unlocalized(label, source))
            }
            _ => None,
        };
        if let Some((rule, node, message)) = hit {
            let excerpt = text(node, source);
            let leading = &excerpt[..excerpt.len() - excerpt.trim_start().len()];
            let line = node.start_position().row as u32
                + leading.bytes().filter(|byte| *byte == b'\n').count() as u32
                + 1;
            findings.push(rule.finding(
                path,
                LocationRange {
                    start_line: line,
                    end_line: Some(line),
                    ..Default::default()
                },
                excerpt,
                message.into(),
            ));
        }
    }
    findings
}

fn arguments(call: Node<'_>) -> Option<Vec<Node<'_>>> {
    let args = call.child_by_field_name("arguments")?;
    (args.kind() == "arguments").then(|| {
        children(args)
            .filter(|node| node.kind() != "comment")
            .collect()
    })
}

fn is_translation_call<'tree>(
    call: Node<'tree>,
    calls: &NodeCalls<'tree, '_>,
    source: &str,
) -> bool {
    if calls.resolve(call, I18NEXT) == Some(("i18next", "t")) {
        return true;
    }
    let Some(callee) = call.child_by_field_name("function") else {
        return false;
    };
    let Some(binding) = calls.unique_binding(callee) else {
        return false;
    };
    let Some(parent) = binding.parent() else {
        return false;
    };
    let (pattern, name) = match parent.kind() {
        "object_pattern" => (parent, text(binding, source)),
        "pair_pattern" => {
            let Some(object) = parent.parent() else {
                return false;
            };
            let Some(key) = parent.child_by_field_name("key") else {
                return false;
            };
            (object, text(key, source))
        }
        _ => return false,
    };
    if name != "t" || pattern.kind() != "object_pattern" {
        return false;
    }
    pattern
        .parent()
        .filter(|parent| parent.kind() == "variable_declarator")
        .and_then(|declaration| declaration.child_by_field_name("value"))
        .is_some_and(|init| {
            calls.resolve(init, REACT_I18NEXT) == Some(("react-i18next", "useTranslation"))
        })
}

fn invalid_key(call: Node<'_>, source: &str) -> bool {
    let Some(args) = arguments(call) else {
        return false;
    };
    let ([argument] | [argument, _]) = args.as_slice() else {
        return false;
    };
    if let Some(key) = string_literal(*argument, source) {
        return key_tail(key).is_none_or(|tail| {
            !tail
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
        });
    }
    if argument.kind() != "array" {
        return false;
    }
    let items: Vec<_> = children(*argument)
        .filter(|child| child.kind() != "comment")
        .collect();
    let [first, second] = items.as_slice() else {
        return false;
    };
    let Some(fallback) = string_literal(*second, source) else {
        return false;
    };
    let fallback_valid = key_tail(fallback).is_some_and(|tail| {
        tail.bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
    });
    let dynamic_valid = first.kind() == "template_string"
        && text(*first, source).strip_prefix('`').is_some_and(|value| {
            key_tail(value).is_some_and(|tail| !tail.chars().any(char::is_whitespace))
        });
    !fallback_valid || !dynamic_valid
}

fn key_tail(value: &str) -> Option<&str> {
    let mut fields = value.splitn(3, '.');
    for _ in 0..2 {
        let field = fields.next()?.as_bytes();
        if field.is_empty()
            || !field
                .iter()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-')
        {
            return None;
        }
    }
    fields.next().filter(|tail| !tail.is_empty())
}

fn call_label<'tree>(
    call: Node<'tree>,
    calls: &NodeCalls<'tree, '_>,
    hooks: &[&autoreview_schema::artifact_config::ReactLocalizationImport],
) -> Option<Node<'tree>> {
    let args = arguments(call)?;
    match args.as_slice() {
        [label, _]
            if calls.resolve(call, &["notistack"]) == Some(("notistack", "enqueueSnackbar")) =>
        {
            Some(*label)
        }
        [_, _, label, _]
            if hooks.iter().any(|hook| {
                calls.resolve(call, &[hook.module.as_str()])
                    == Some((hook.module.as_str(), hook.name.as_str()))
            }) =>
        {
            Some(*label)
        }
        _ => None,
    }
}

fn component_label<'tree>(
    opening: Node<'tree>,
    calls: &NodeCalls<'tree, '_>,
    source: &str,
) -> Option<Node<'tree>> {
    let tag = opening.child_by_field_name("name")?;
    if !matches!(
        calls.resolve_reference(tag, MUI),
        Some(
            ("@mui/material", "TextField" | "Tab")
                | ("@mui/material/TextField" | "@mui/material/Tab", "default")
        )
    ) {
        return None;
    }
    let attribute = children(opening).find(|node| {
        node.kind() == "jsx_attribute"
            && node
                .named_child(0)
                .is_some_and(|key| text(key, source) == "label")
    })?;
    let value = attribute.named_child(1)?;
    if value.kind() == "jsx_expression" {
        return children(value).find(|child| child.kind() != "comment");
    }
    Some(value)
}

fn unlocalized<'tree>(
    label: Node<'tree>,
    source: &str,
) -> Option<(&'static Rule, Node<'tree>, &'static str)> {
    human_text(string_literal(label, source)?).then_some((
        &TEXT,
        label,
        "Pass the visible label through the configured translation function.",
    ))
}

fn human_text(value: &str) -> bool {
    let value = value.trim();
    if value.starts_with("//") {
        return false;
    }
    (value.chars().any(char::is_lowercase)
        || value.chars().any(|ch| !ch.is_ascii() && ch.is_alphabetic()))
        && !value.contains("://")
        && (value.chars().any(char::is_whitespace) || !value.contains(['_', '/', '#', ':', '.']))
}

fn excluded_text<'tree>(node: Node<'tree>, calls: &NodeCalls<'tree, '_>, source: &str) -> bool {
    let mut ancestor = node.parent();
    while let Some(parent) = ancestor {
        if parent.kind() == "jsx_element" {
            let tag = parent
                .child_by_field_name("open_tag")
                .and_then(|opening| opening.child_by_field_name("name"));
            if tag.is_some_and(|tag| {
                matches!(text(tag, source), "pre" | "code" | "script" | "style")
                    || calls.resolve_reference(tag, REACT_I18NEXT)
                        == Some(("react-i18next", "Trans"))
            }) {
                return true;
            }
        }
        ancestor = parent.parent();
    }
    false
}
