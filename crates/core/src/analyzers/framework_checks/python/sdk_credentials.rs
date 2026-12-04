use tree_sitter::Node;

use super::arguments::{argument_at, plain_string, Argument};
use super::{calls, unparenthesized, AgentFinding, PythonBindings};
use crate::analyzers::framework_checks::sdk_credentials::{finding, Provider, PYTHON};
use crate::analyzers::sensitive_excerpts::SensitiveExcerpts;

pub(super) fn inspect<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
    sensitive: &mut SensitiveExcerpts,
) -> Option<AgentFinding> {
    let callee = file
        .bindings
        .resolve_aliases(call.child_by_field_name("function")?)?;
    let (provider, keywords): (Provider, &[_]) = match callee.name.as_str() {
        "anthropic.Anthropic" | "anthropic.AsyncAnthropic" => (Provider::Anthropic, &["api_key"]),
        "huggingface_hub.InferenceClient" | "huggingface_hub.AsyncInferenceClient" => {
            (Provider::HuggingFace, &["token", "api_key"])
        }
        "transformers.AutoModel.from_pretrained" | "transformers.AutoTokenizer.from_pretrained" => {
            (Provider::HuggingFace, &["token"])
        }
        "google.genai.Client" | "google.generativeai.configure" => (Provider::Gemini, &["api_key"]),
        "openai.OpenAI"
        | "openai.AsyncOpenAI"
        | "openai.AzureOpenAI"
        | "openai.AsyncAzureOpenAI" => (Provider::OpenAi, &["api_key"]),
        "cohere.Client" | "cohere.ClientV2" | "cohere.AsyncClient" | "cohere.AsyncClientV2" => {
            (Provider::Cohere, &["api_key"])
        }
        "mistralai.Mistral"
        | "mistralai.client.MistralClient"
        | "mistralai.async_client.MistralAsyncClient" => (Provider::Mistral, &["api_key"]),
        _ => return None,
    };
    if calls::local_module(file.project, file.path, &callee.name) {
        return None;
    }
    // Check the effective named credential argument, including literal keyword unpacking.
    let mut effective_arg = None;
    for keyword in keywords {
        if let Argument::Value(value) = argument_at(call, usize::MAX, keyword, file.source)? {
            if effective_arg.replace(value).is_some() {
                return None;
            }
        }
    }
    let mut value = unparenthesized(effective_arg?);
    for _ in 0..12 {
        if let Some(literal) = plain_string(value, file.source) {
            return provider
                .matches_key(literal)
                .then(|| finding(&PYTHON, file.path, file.source, call, value, sensitive));
        }
        value = file.bindings.value_with_module_scope(value)?.0;
    }
    None
}
