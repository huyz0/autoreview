use std::{collections::BTreeSet, path::Path};

use autoreview_langsupport::Language;
use autoreview_schema::{
    artifact_config::{AiSdkAttributionCheck as Check, AiSdkAttributionScope},
    AgentFinding, AnalysisCoverageIssue,
};
use tree_sitter::Node;

use super::ai_output_budget::{
    node_request, object_fields, SdkRequest, ANTHROPIC, OPENAI_RESPONSES,
};
use super::web::node_calls::{string_literal, BindingWrites, NodeCalls};
use super::{children, descendants, location, python, run_sources, Rule};
use crate::analyzers::artifact_policy::compile_policy_paths;

pub(super) const POLICY_SETTING: &str = "artifactChecks.aiSdkAttribution";

pub(super) const OPENAI_SAFETY_IDENTIFIER: Rule = Rule {
    id: "openai-responses-safety-identifier-required",
    category: "correctness",
    subcategories: &["api.required-arguments"],
    title: "OpenAI Responses request lacks its required safety identifier",
    message: "Supply a stable, opaque safety_identifier for the end user in this scope.",
    reference: "https://developers.openai.com/api/docs/guides/safety-best-practices",
};

pub(super) const ANTHROPIC_USER_ID: Rule = Rule {
    id: "anthropic-messages-user-id-required",
    title: "Anthropic Messages request lacks its required user identifier",
    message: "Supply an opaque metadata.user_id for the end user in this scope.",
    reference: "https://platform.claude.com/docs/en/api/messages/create",
    ..OPENAI_SAFETY_IDENTIFIER
};

pub(super) fn checks_rule(id: &str) -> bool {
    id == OPENAI_SAFETY_IDENTIFIER.id || id == ANTHROPIC_USER_ID.id
}

fn rule(check: Check) -> &'static Rule {
    match check {
        Check::OpenAiResponsesSafetyIdentifier => &OPENAI_SAFETY_IDENTIFIER,
        Check::AnthropicMessagesUserId => &ANTHROPIC_USER_ID,
    }
}

pub(super) fn request(check: Check) -> &'static SdkRequest {
    match check {
        Check::OpenAiResponsesSafetyIdentifier => &OPENAI_RESPONSES,
        Check::AnthropicMessagesUserId => &ANTHROPIC,
    }
}

pub(super) fn default_provider_url(check: Check, url: &str) -> bool {
    let host = match check {
        Check::OpenAiResponsesSafetyIdentifier => "https://api.openai.com/v1",
        Check::AnthropicMessagesUserId => "https://api.anthropic.com",
    };
    url.trim_end_matches('/') == host
}

pub(super) fn finding(check: Check, path: &str, source: &str, call: Node<'_>) -> AgentFinding {
    let mut anchor = location(path, call, source);
    anchor.snippet = "Provider SDK request lacks its configured attribution field".into();
    rule(check).finding(anchor, Vec::new())
}

pub(super) fn run(
    root: &Path,
    paths: &[String],
    scopes: &[AiSdkAttributionScope],
    coverage: &mut Vec<AnalysisCoverageIssue>,
) -> Vec<AgentFinding> {
    let compiled: Vec<_> = scopes
        .iter()
        .filter(|scope| !scope.checks.is_empty())
        .filter_map(|scope| match compile_policy_paths(&scope.paths) {
            Ok(matcher) => Some((matcher, &scope.checks)),
            Err(error) => {
                coverage.extend(
                    scope
                        .checks
                        .iter()
                        .copied()
                        .collect::<BTreeSet<_>>()
                        .into_iter()
                        .map(|check| AnalysisCoverageIssue {
                            analyzer: "autoreview-frameworks".into(),
                            reason: "invalid_policy_glob".into(),
                            scope: "rule".into(),
                            path: Some(".autoreview/config.yaml".into()),
                            line: None,
                            rule: Some(rule(check).id.into()),
                            detail: format!(
                                "{POLICY_SETTING} contains an invalid path glob ({error})."
                            ),
                        }),
                );
                None
            }
        })
        .collect();
    let selected: Vec<_> = paths
        .iter()
        .filter(|path| compiled.iter().any(|(matcher, _)| matcher.is_match(path)))
        .cloned()
        .collect();
    run_sources(
        root,
        &selected,
        |language| {
            matches!(
                language,
                Language::Python | Language::JavaScript | Language::TypeScript | Language::Tsx
            )
        },
        |path, source, tree, language| {
            let checks = compiled
                .iter()
                .filter(|(matcher, _)| matcher.is_match(path))
                .flat_map(|(_, checks)| checks.iter().copied())
                .collect();
            if tree.has_error() {
                return Vec::new();
            }
            if language == Language::Python {
                python::inspect_sdk_attribution(root, path, source, tree, &checks)
            } else {
                inspect_node(path, source, tree, &checks)
            }
        },
    )
}

fn inspect_node(
    path: &str,
    source: &str,
    root: Node<'_>,
    checks: &BTreeSet<Check>,
) -> Vec<AgentFinding> {
    let calls = NodeCalls::new(root, source);
    let mut findings = Vec::new();
    for &check in checks {
        let sdk = request(check);
        let writes = BindingWrites::new(root, &calls, sdk.module);
        findings.extend(
            descendants(root)
                .filter(|node| node.kind() == "call_expression")
                .filter_map(|call| {
                    let (initializer, options) =
                        node_request(sdk, &calls, &writes, call, |name| name == "baseURL")?;
                    if !uses_provider_constructor(check, &calls, initializer, source)? {
                        return None;
                    }
                    missing_node_value(check, &calls, options, call, source)?
                        .then(|| finding(check, path, source, call))
                }),
        );
    }
    findings
}

fn uses_provider_constructor<'tree>(
    check: Check,
    calls: &NodeCalls<'tree, '_>,
    initializer: Node<'tree>,
    source: &str,
) -> Option<bool> {
    let Some(args) = initializer.child_by_field_name("arguments") else {
        return Some(true);
    };
    let mut args = children(args).filter(|arg| !arg.is_extra());
    let Some(arg) = args.next() else {
        return Some(true);
    };
    if args.next().is_some() {
        return None;
    }
    let options = object_fields(calls.options_object(arg, initializer)?, source)?;
    match options.get("baseURL") {
        Some(base) => Some(default_provider_url(check, string_literal(*base, source)?)),
        None => Some(true),
    }
}

fn missing_node_value<'tree>(
    check: Check,
    calls: &NodeCalls<'tree, '_>,
    options: Node<'tree>,
    call: Node<'tree>,
    source: &str,
) -> Option<bool> {
    let fields = object_fields(options, source)?;
    let value = match check {
        Check::OpenAiResponsesSafetyIdentifier => fields.get("safety_identifier").copied(),
        Check::AnthropicMessagesUserId => match fields.get("metadata") {
            Some(metadata) if metadata.kind() != "null" => {
                object_fields(calls.options_object(*metadata, call)?, source)?
                    .get("user_id")
                    .copied()
            }
            _ => None,
        },
    };
    Some(value.is_none_or(|node| {
        node.kind() == "null"
            || (node.kind() == "string" && matches!(super::text(node, source), "\"\"" | "''"))
            || string_literal(node, source).is_some_and(|text| text.trim().is_empty())
    }))
}
