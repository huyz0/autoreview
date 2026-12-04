use std::path::Path;

use autoreview_schema::artifact_config::{ReactLocalizationCheck, ReactLocalizationScope};
use autoreview_schema::{AgentFinding, LocationRange};
use tree_sitter::Node;

use super::super::artifact_policy::Rule;
use super::web::node_calls::{
    literal_property, string_literal, unparenthesized, BindingWrites, NodeCalls,
};
use super::web::scoped_policy::{self, Scope};
use super::{children, descendants, text};

const I18NEXT: &[&str] = &["i18next"];
const REACT_I18NEXT: &[&str] = &["react-i18next"];
const NOTISTACK: &[&str] = &["notistack"];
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
    let writes = BindingWrites::new(root, &calls, &["i18next", "react-i18next", "notistack"]);
    let mut findings = Vec::new();
    for node in descendants(root) {
        let hit = match node.kind() {
            "call_expression" if keys && is_translation_call(node, &calls, &writes, source) => {
                invalid_key(node, &calls, &writes, source).then_some((
                    &KEY,
                    node,
                    "Use a translation key of the form module.feature.key.",
                ))
            }
            "call_expression" if strings => call_label(node, &calls, &writes, &hooks, source)
                .and_then(|(label, anchor)| unlocalized(label, anchor, &calls, &writes, source)),
            "jsx_text" if strings && !excluded_text(node, &calls, source) => {
                human_text(text(node, source)).then_some((
                    &TEXT,
                    node,
                    "Pass visible text through the configured translation function.",
                ))
            }
            "jsx_opening_element" | "jsx_self_closing_element" if strings => {
                component_label(node, &calls, source)
                    .and_then(|(label, anchor)| unlocalized(label, anchor, &calls, &writes, source))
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
    writes: &BindingWrites<'_>,
    source: &str,
) -> bool {
    calls.stable_api_method(call, I18NEXT, writes) == Some(("i18next", "t"))
        || hook_method(call, calls, writes, "t", source, |init| {
            calls.stable_api_method(init, REACT_I18NEXT, writes)
                == Some(("react-i18next", "useTranslation"))
        })
}

fn hook_method<'tree>(
    call: Node<'tree>,
    calls: &NodeCalls<'tree, '_>,
    writes: &BindingWrites<'_>,
    method: &str,
    source: &str,
    hook_matches: impl Fn(Node<'tree>) -> bool,
) -> bool {
    let Some(callee) = call
        .child_by_field_name("function")
        .and_then(unparenthesized)
    else {
        return false;
    };
    if let Some((receiver, name)) = calls.member(callee) {
        return name == method
            && calls
                .unique_binding(receiver)
                .is_none_or(|binding| !writes.member_changed(binding, |member| member == method))
            && (hook_matches(receiver)
                || calls
                    .stable_initializer(receiver, writes)
                    .is_some_and(hook_matches));
    }
    let Some(binding) = calls.unique_binding(callee) else {
        return false;
    };
    if writes.reassigned(binding) {
        return false;
    }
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
    if name != method || pattern.kind() != "object_pattern" {
        return false;
    }
    pattern
        .parent()
        .filter(|parent| parent.kind() == "variable_declarator")
        .and_then(|declaration| declaration.child_by_field_name("value"))
        .is_some_and(hook_matches)
}

fn invalid_key<'tree>(
    call: Node<'tree>,
    calls: &NodeCalls<'tree, '_>,
    writes: &BindingWrites<'_>,
    source: &str,
) -> bool {
    let Some(args) = arguments(call) else {
        return false;
    };
    let ([argument] | [argument, _]) = args.as_slice() else {
        return false;
    };
    let bad_string = |node| {
        calls.string_value(node, writes).is_some_and(|value| {
            string_literal(value, source).is_some_and(|value| !valid_key(value))
        })
    };
    let Some(argument) = unparenthesized(*argument) else {
        return false;
    };
    if argument.kind() != "array" {
        return bad_string(argument);
    }
    children(argument).any(|item| {
        bad_string(item)
            || calls
                .string_value(item, writes)
                .is_some_and(|template| invalid_template_key(template, source))
    })
}

fn invalid_template_key(template: Node<'_>, source: &str) -> bool {
    if template.kind() != "template_string" || text(template, source).contains('\\') {
        return false;
    }
    let value = text(template, source).trim_matches('`');
    let Some((prefix, _)) = value.split_once("${") else {
        return !valid_key(value);
    };
    let mut fields = prefix.split('.');
    let (Some(first), Some(second), Some(tail)) = (fields.next(), fields.next(), fields.next())
    else {
        return true;
    };
    !valid_prefix(first)
        || !valid_prefix(second)
        || !std::iter::once(tail).chain(fields).all(|part| {
            part.bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte))
        })
}

fn valid_key(value: &str) -> bool {
    key_tail(value).is_some_and(|tail| {
        tail.bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
    })
}

fn key_tail(value: &str) -> Option<&str> {
    let mut fields = value.splitn(3, '.');
    for _ in 0..2 {
        if !valid_prefix(fields.next()?) {
            return None;
        }
    }
    fields.next().filter(|tail| !tail.is_empty())
}

fn valid_prefix(field: &str) -> bool {
    !field.is_empty()
        && field
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

fn call_label<'tree>(
    call: Node<'tree>,
    calls: &NodeCalls<'tree, '_>,
    writes: &BindingWrites<'_>,
    hooks: &[&autoreview_schema::artifact_config::ReactLocalizationImport],
    source: &str,
) -> Option<(Node<'tree>, Node<'tree>)> {
    let args = arguments(call)?;
    let snackbar = || {
        calls.stable_api_method(call, NOTISTACK, writes) == Some(("notistack", "enqueueSnackbar"))
            || hook_method(call, calls, writes, "enqueueSnackbar", source, |init| {
                calls.stable_api_method(init, NOTISTACK, writes)
                    == Some(("notistack", "useSnackbar"))
            })
    };
    match args.as_slice() {
        [label] if snackbar() => {
            let value = unparenthesized(*label)?;
            if let Some(options) = calls.options_object(value, call) {
                return literal_property(options, "message", source)?.map(|message| {
                    let anchor = if options == value { message } else { *label };
                    (message, anchor)
                });
            }
            Some((*label, *label))
        }
        [label, _] if snackbar() => Some((*label, *label)),
        [_, _, label, _]
            if hooks.iter().any(|hook| {
                calls.stable_api_method(call, &[hook.module.as_str()], writes)
                    == Some((hook.module.as_str(), hook.name.as_str()))
            }) =>
        {
            Some((*label, *label))
        }
        _ => None,
    }
}

fn component_label<'tree>(
    opening: Node<'tree>,
    calls: &NodeCalls<'tree, '_>,
    source: &str,
) -> Option<(Node<'tree>, Node<'tree>)> {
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
    for attribute in children(opening).rev().filter(|child| *child != tag) {
        if attribute.kind() == "jsx_expression" {
            let spread = children(attribute).find(|child| child.kind() != "comment")?;
            if spread.kind() != "spread_element" {
                return None;
            }
            let value = children(spread).find(|child| child.kind() != "comment")?;
            let options = calls.options_object(unparenthesized(value)?, opening)?;
            if let Some(label) = literal_property(options, "label", source)? {
                return Some((label, attribute));
            }
        } else if attribute.kind() == "jsx_attribute"
            && attribute
                .named_child(0)
                .is_some_and(|key| text(key, source) == "label")
        {
            let value = attribute.named_child(1)?;
            let label = if value.kind() == "jsx_expression" {
                children(value).find(|child| child.kind() != "comment")?
            } else {
                value
            };
            return Some((label, label));
        }
    }
    None
}

fn unlocalized<'tree>(
    label: Node<'tree>,
    anchor: Node<'tree>,
    calls: &NodeCalls<'tree, '_>,
    writes: &BindingWrites<'_>,
    source: &str,
) -> Option<(&'static Rule, Node<'tree>, &'static str)> {
    let value = calls.string_value(label, writes)?;
    human_text(string_literal(value, source)?).then_some((
        &TEXT,
        anchor,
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
