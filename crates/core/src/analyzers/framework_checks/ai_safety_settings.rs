use std::path::Path;

use autoreview_langsupport::Language;
use autoreview_schema::{
    artifact_config::{AiSafetyProvider as Provider, AiSafetySettingScope},
    AgentFinding, AnalysisCoverageIssue,
};
use tree_sitter::Node;

use super::ai_output_budget::{node_client_initializer, node_receiver_origin};
use super::web::node_calls::{literal_property, string_literal, BindingWrites, NodeCalls};
use super::{children, descendants, location, python, run_sources, Rule};
use crate::analyzers::artifact_policy::compile_policy_paths;

pub(super) const SETTING: &str = "artifactChecks.aiSafetySettingScopes";

pub(super) const COHERE: Rule = Rule {
    id: "cohere-safety-mode-required",
    category: "correctness",
    subcategories: &["api.required-arguments"],
    title: "Selected Cohere chat request lacks a safety mode",
    message: "Set the repository-approved safety mode on this Cohere request.",
    reference: "https://docs.cohere.com/docs/safety-modes",
};
pub(super) const GEMINI: Rule = Rule {
    id: "gemini-safety-settings-required",
    title: "Selected Gemini request lacks safety settings",
    message: "Supply the required safety settings on the Gemini model or generation request.",
    reference: "https://ai.google.dev/gemini-api/docs/safety-settings",
    ..COHERE
};
pub(super) const MISTRAL: Rule = Rule {
    id: "mistral-safe-prompt-required",
    title: "Selected Mistral chat request lacks a safe prompt option",
    message: "Enable the safe prompt option required by repository policy.",
    reference: "https://docs.mistral.ai/capabilities/guardrailing/",
    ..COHERE
};

pub(super) fn checks_rule(id: &str) -> bool {
    [COHERE.id, GEMINI.id, MISTRAL.id].contains(&id)
}

fn rule(provider: Provider) -> &'static Rule {
    match provider {
        Provider::Cohere => &COHERE,
        Provider::Gemini => &GEMINI,
        Provider::Mistral => &MISTRAL,
    }
}

pub(super) fn run(
    project: &Path,
    paths: &[String],
    scopes: &[AiSafetySettingScope],
    coverage: &mut Vec<AnalysisCoverageIssue>,
) -> Vec<AgentFinding> {
    let compiled: Vec<_> = scopes
        .iter()
        .filter(|scope| !scope.models.is_empty())
        .filter_map(|scope| match compile_policy_paths(&scope.paths) {
            Ok(paths) => Some((paths, scope)),
            Err(error) => {
                coverage.push(AnalysisCoverageIssue {
                    analyzer: "autoreview-frameworks".into(),
                    reason: "invalid_policy_glob".into(),
                    scope: "rule".into(),
                    path: Some(".autoreview/config.yaml".into()),
                    line: None,
                    rule: Some(rule(scope.provider).id.into()),
                    detail: format!("{SETTING} contains an invalid path glob ({error})."),
                });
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
        project,
        &selected,
        |lang| {
            matches!(
                lang,
                Language::Python | Language::JavaScript | Language::TypeScript | Language::Tsx
            )
        },
        |path, source, tree, lang| {
            if tree.has_error() {
                return Vec::new();
            }
            let applies = |provider, model: &str| {
                compiled.iter().any(|(matcher, scope)| {
                    scope.provider == provider
                        && matcher.is_match(path)
                        && scope.models.iter().any(|configured| configured == model)
                })
            };
            if lang == Language::Python {
                python::inspect_ai_safety_settings(project, path, source, tree, applies)
            } else {
                inspect_node(path, source, tree, applies)
            }
        },
    )
}

pub(super) fn finding(
    provider: Provider,
    path: &str,
    source: &str,
    call: Node<'_>,
) -> AgentFinding {
    let mut anchor = location(path, call, source);
    anchor.snippet =
        "Provider SDK request governed by the repository safety settings policy".into();
    rule(provider).finding(anchor, Vec::new())
}

fn inspect_node(
    path: &str,
    source: &str,
    root: Node<'_>,
    applies: impl Fn(Provider, &str) -> bool,
) -> Vec<AgentFinding> {
    let modules: Vec<_> = [
        "cohere-ai",
        "@mistralai/mistralai",
        "@google/genai",
        "@google/generative-ai",
    ]
    .into_iter()
    .filter(|name| source.contains(name))
    .collect();
    if modules.is_empty() {
        return Vec::new();
    }
    let calls = NodeCalls::new(root, source);
    let writes = BindingWrites::new(root, &calls, &modules);
    descendants(root)
        .filter(|node| node.kind() == "call_expression")
        .filter_map(|call| {
            let request = only_argument(call)?;
            let options = calls.options_object(request, call)?;
            let (provider, model, missing) = node_request(call, options, source, &calls, &writes)?;
            let model = string_literal(calls.string_value(model, &writes)?, source)?;
            (missing && applies(provider, model)).then(|| finding(provider, path, source, call))
        })
        .collect()
}

fn node_request<'tree>(
    call: Node<'tree>,
    options: Node<'tree>,
    source: &str,
    calls: &NodeCalls<'tree, '_>,
    writes: &BindingWrites<'_>,
) -> Option<(Provider, Node<'tree>, bool)> {
    for (provider, modules, constructors, members, setting) in [
        (
            Provider::Cohere,
            &["cohere-ai"][..],
            &["CohereClient", "CohereClientV2"][..],
            &["chat"][..],
            "safetyMode",
        ),
        (
            Provider::Mistral,
            &["@mistralai/mistralai"][..],
            &["Mistral"][..],
            &["chat", "complete"][..],
            "safePrompt",
        ),
        (
            Provider::Gemini,
            &["@google/genai"][..],
            &["GoogleGenAI"][..],
            &["models", "generateContent"][..],
            "safetySettings",
        ),
    ] {
        let Some(initializer) = node_client_initializer(
            modules,
            constructors,
            members,
            calls,
            writes,
            call,
            |name| ENDPOINTS.contains(&name),
        ) else {
            continue;
        };
        if !stock_node_client(initializer, source, calls)? {
            return None;
        }
        let model = literal_property(options, "model", source)??;
        let missing = if provider == Provider::Gemini {
            match literal_property(options, "config", source)? {
                Some(config) if config.kind() != "null" => {
                    let config = calls.options_object(config, call)?;
                    if literal_property(config, "cachedContent", source)?.is_some()
                        || literal_property(config, "httpOptions", source)?.is_some()
                    {
                        return None;
                    }
                    literal_property(config, setting, source)?.is_none()
                }
                _ => true,
            }
        } else {
            literal_property(options, setting, source)?.is_none()
        };
        return Some((provider, model, missing));
    }
    let builder = node_receiver_origin(&["generateContent"], calls, writes, call, |name| {
        matches!(name, "safetySettings" | "model")
    })?;
    if builder.kind() != "call_expression" {
        return None;
    }
    node_client_initializer(
        &["@google/generative-ai"],
        &["GoogleGenerativeAI"],
        &["getGenerativeModel"],
        calls,
        writes,
        builder,
        |_| false,
    )?;
    let builder_options = calls.options_object(only_argument(builder)?, builder)?;
    let model = literal_property(builder_options, "model", source)??;
    let missing = literal_property(builder_options, "safetySettings", source)?.is_none()
        && literal_property(options, "safetySettings", source)?.is_none();
    Some((Provider::Gemini, model, missing))
}

const ENDPOINTS: &[&str] = &[
    "baseURL",
    "baseUrl",
    "environment",
    "serverURL",
    "serverUrl",
    "httpOptions",
    "vertexai",
];

fn stock_node_client(
    initializer: Node<'_>,
    source: &str,
    calls: &NodeCalls<'_, '_>,
) -> Option<bool> {
    let Some(args) = initializer.child_by_field_name("arguments") else {
        return Some(true);
    };
    if children(args).all(|child| child.is_extra()) {
        return Some(true);
    }
    let object = calls.options_object(only_argument(initializer)?, initializer)?;
    for key in ENDPOINTS {
        if literal_property(object, key, source)?.is_some() {
            return Some(false);
        }
    }
    Some(true)
}

fn only_argument(node: Node<'_>) -> Option<Node<'_>> {
    let mut args = children(node.child_by_field_name("arguments")?).filter(|arg| !arg.is_extra());
    let first = args.next()?;
    args.next().is_none().then_some(first)
}
