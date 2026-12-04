use std::path::Path;

use autoreview_langsupport::Language;
use autoreview_schema::{AgentFinding, AnalysisCoverageIssue, Severity};
use tree_sitter::Node;

mod openai_chat;

pub(super) use openai_chat::RULE as OPENAI_CHAT_INSTRUCTION;

use super::ai_output_budget::{node_client_initializer, node_receiver_origin, ANTHROPIC, OPENAI};
use super::web::node_calls::{
    blank_string_literal, literal_property, string_literal, BindingWrites, NodeCalls,
};
use super::{descendants, location, run_sources, Rule};
use crate::analyzers::artifact_policy::compile_policy_paths;

pub(super) const ANTHROPIC_INSTRUCTION: Rule = Rule {
    id: "anthropic-messages-system-instruction-required",
    category: "correctness",
    subcategories: &["api.required-arguments"],
    title: "Selected Anthropic Messages request lacks a system instruction",
    message: "Supply the system instruction required for this request role in the top-level system field.",
    reference: "https://platform.claude.com/docs/en/api/messages/create",
};
pub(super) const GEMINI_INSTRUCTION: Rule = Rule {
    id: "gemini-system-instruction-required",
    title: "Selected Gemini request lacks a system instruction",
    message: "Supply the system instruction required for this request role in the SDK generation configuration.",
    reference: "https://ai.google.dev/gemini-api/docs/migrate",
    ..ANTHROPIC_INSTRUCTION
};

const POLICY: &str = "artifactChecks.aiSystemInstructionPaths";
const GEMINI_LEGACY: &[&str] = &["@google/generative-ai"];
const GEMINI_CURRENT: &[&str] = &["@google/genai"];

pub(super) fn run(
    project: &Path,
    paths: &[String],
    configured: &[String],
    coverage: &mut Vec<AnalysisCoverageIssue>,
) -> Vec<AgentFinding> {
    if configured.is_empty() {
        return Vec::new();
    }
    let matcher = match compile_policy_paths(configured) {
        Ok(matcher) => matcher,
        Err(error) => {
            coverage.push(AnalysisCoverageIssue {
                analyzer: "autoreview-frameworks".into(),
                reason: "invalid_policy_glob".into(),
                scope: "rule".into(),
                path: Some(".autoreview/config.yaml".into()),
                line: None,
                rule: None,
                detail: format!("Could not apply {POLICY}: {error}"),
            });
            return Vec::new();
        }
    };
    let selected: Vec<_> = paths
        .iter()
        .filter(|path| matcher.is_match(path))
        .cloned()
        .collect();
    run_sources(
        project,
        &selected,
        |language| {
            matches!(
                language,
                Language::Python | Language::JavaScript | Language::TypeScript | Language::Tsx
            )
        },
        |path, source, tree, language| {
            if tree.has_error() {
                return Vec::new();
            }
            if language == Language::Python {
                let mut findings =
                    super::python::inspect_sdk_system_instructions(project, path, source, tree);
                findings.extend(super::python::inspect_openai_chat_system_roles(
                    project,
                    path,
                    source,
                    tree,
                    &OPENAI_CHAT_INSTRUCTION,
                ));
                findings
            } else {
                inspect_node(path, source, tree)
            }
        },
    )
}

fn inspect_node(path: &str, source: &str, root: Node<'_>) -> Vec<AgentFinding> {
    let modules: Vec<_> = [
        ANTHROPIC.module,
        OPENAI.module,
        GEMINI_LEGACY,
        GEMINI_CURRENT,
    ]
    .into_iter()
    .flatten()
    .copied()
    .filter(|module| source.contains(module))
    .collect();
    if modules.is_empty() {
        return Vec::new();
    }
    let calls = NodeCalls::new(root, source);
    let writes = BindingWrites::new(root, &calls, &modules);
    descendants(root)
        .filter(|node| node.kind() == "call_expression")
        .filter_map(|call| {
            if modules.contains(&OPENAI.module[0]) {
                if let Some(finding) = openai_chat::inspect(path, source, &calls, &writes, call) {
                    return Some(finding);
                }
            }
            let (rule, anchor, supplied) = if modules.contains(&ANTHROPIC.module[0]) {
                anthropic_request(call, source, &calls, &writes)
                    .map(|supplied| (&ANTHROPIC_INSTRUCTION, call, supplied))
            } else {
                None
            }
            .or_else(|| {
                modules
                    .contains(&GEMINI_CURRENT[0])
                    .then(|| {
                        gemini_current_request(call, source, &calls, &writes)
                            .map(|supplied| (&GEMINI_INSTRUCTION, call, supplied))
                    })
                    .flatten()
            })
            .or_else(|| {
                modules
                    .contains(&GEMINI_LEGACY[0])
                    .then(|| {
                        gemini_legacy_request(call, source, &calls, &writes)
                            .map(|(builder, supplied)| (&GEMINI_INSTRUCTION, builder, supplied))
                    })
                    .flatten()
            })?;
            supplied
                .is_none_or(|value| empty_instruction(value, source, &calls, &writes))
                .then(|| finding(rule, path, source, anchor, supplied))
        })
        .collect()
}

fn anthropic_request<'tree>(
    call: Node<'tree>,
    source: &str,
    calls: &NodeCalls<'tree, '_>,
    writes: &BindingWrites<'_>,
) -> Option<Option<Node<'tree>>> {
    let (client, options) =
        super::ai_output_budget::node_request(&ANTHROPIC, calls, writes, call, |name| {
            name == "baseURL"
        })?;
    if let Some(settings) = super::web::first_argument(client) {
        let settings = calls.options_object(settings, client)?;
        if let Some(url) = literal_property(settings, "baseURL", source)? {
            let url = calls.string_value(url, writes)?;
            if string_literal(url, source)?.trim_end_matches('/') != "https://api.anthropic.com" {
                return None;
            }
        }
    }
    literal_property(options, "system", source)
}

fn gemini_current_request<'tree>(
    call: Node<'tree>,
    source: &str,
    calls: &NodeCalls<'tree, '_>,
    writes: &BindingWrites<'_>,
) -> Option<Option<Node<'tree>>> {
    node_client_initializer(
        GEMINI_CURRENT,
        &["GoogleGenAI"],
        &["models", "generateContent"],
        calls,
        writes,
        call,
        |name| name == "httpOptions",
    )?;
    let options = calls.options_object(super::web::first_argument(call)?, call)?;
    match literal_property(options, "config", source)? {
        Some(config) => {
            let config = calls.options_object(config, call)?;
            if literal_property(config, "cachedContent", source)?.is_some() {
                return None;
            }
            literal_property(config, "systemInstruction", source)
        }
        None => Some(None),
    }
}

fn gemini_legacy_request<'tree>(
    call: Node<'tree>,
    source: &str,
    calls: &NodeCalls<'tree, '_>,
    writes: &BindingWrites<'_>,
) -> Option<(Node<'tree>, Option<Node<'tree>>)> {
    let builder = node_receiver_origin(&["generateContent"], calls, writes, call, |name| {
        name == "systemInstruction"
    })?;
    if builder.kind() != "call_expression" {
        return None;
    }
    node_client_initializer(
        GEMINI_LEGACY,
        &["GoogleGenerativeAI"],
        &["getGenerativeModel"],
        calls,
        writes,
        builder,
        |_| false,
    )?;
    let options = calls.options_object(super::web::first_argument(builder)?, builder)?;
    Some((
        builder,
        literal_property(options, "systemInstruction", source)?,
    ))
}

fn empty_instruction<'tree>(
    value: Node<'tree>,
    source: &str,
    calls: &NodeCalls<'tree, '_>,
    writes: &BindingWrites<'_>,
) -> bool {
    let Some(value) = super::web::node_calls::unparenthesized(value) else {
        return false;
    };
    let mut cursor = value.walk();
    value.kind() == "null"
        || (value.kind() == "array"
            && value
                .children(&mut cursor)
                .all(|item| item.is_extra() || matches!(item.kind(), "[" | "]")))
        || calls
            .string_value(value, writes)
            .is_some_and(|node| blank_string_literal(node, source))
}

pub(super) fn finding(
    rule: &Rule,
    path: &str,
    source: &str,
    anchor: Node<'_>,
    supplied: Option<Node<'_>>,
) -> AgentFinding {
    let mut primary = location(path, anchor, source);
    primary.snippet = "Provider SDK option for a required system instruction".into();
    let related = supplied
        .filter(|value| *value != anchor)
        .map(|value| {
            let mut evidence = location(path, value, source);
            evidence.snippet = "Explicit empty instruction".into();
            evidence
        })
        .into_iter()
        .collect();
    let mut finding = rule.finding(primary, related);
    finding.severity = Severity::Info;
    finding
}
