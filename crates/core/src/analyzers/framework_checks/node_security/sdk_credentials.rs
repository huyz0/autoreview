use super::{
    argument, children, literal_property, string_literal, AgentFinding, BindingWrites, CallSite,
    NodeCalls, SensitiveExcerpts,
};
use crate::analyzers::framework_checks::sdk_credentials::{finding, Provider, NODE};

pub(super) const MODULES: &[&str] = &[
    "@anthropic-ai/sdk",
    "@huggingface/inference",
    "@google/genai",
    "@google/generative-ai",
    "openai",
    "cohere-ai",
    "@mistralai/mistralai",
];

pub(super) fn inspect<'tree>(
    site: &CallSite<'tree, '_>,
    calls: &NodeCalls<'tree, '_>,
    writes: &BindingWrites<'_>,
    sensitive: &mut SensitiveExcerpts,
) -> Option<AgentFinding> {
    let (module, factory) = calls.stable_api_method(site.call, MODULES, writes)?;
    let (provider, credential_property) = match (module, factory) {
        ("@anthropic-ai/sdk", "default" | "Anthropic") => (Provider::Anthropic, Some("apiKey")),
        ("@huggingface/inference", "InferenceClient" | "HfInference") => {
            (Provider::HuggingFace, None)
        }
        ("@google/genai", "GoogleGenAI") => (Provider::Gemini, Some("apiKey")),
        ("@google/generative-ai", "GoogleGenerativeAI") => (Provider::Gemini, None),
        ("openai", "default" | "OpenAI") => (Provider::OpenAi, Some("apiKey")),
        ("cohere-ai", "CohereClient" | "CohereClientV2") => (Provider::Cohere, Some("token")),
        ("@mistralai/mistralai", "Mistral") => (Provider::Mistral, Some("apiKey")),
        _ => return None,
    };
    if children(site.call.child_by_field_name("arguments")?)
        .any(|argument| argument.kind() == "spread_element")
    {
        return None;
    }
    let first = argument(site.call, 0)?;
    let credential = if let Some(property) = credential_property {
        let options = calls.options_object(first, site.call)?;
        literal_property(options, property, site.source)??
    } else {
        first
    };
    let origin = calls.string_value(credential, writes)?;
    let value = string_literal(origin, site.source)?;
    provider
        .matches_key(value)
        .then(|| finding(&NODE, site.path, site.source, site.call, origin, sensitive))
}
