use std::path::Path;

use autoreview_schema::artifact_config::AiSafetyProvider as Provider;

use super::super::ai_safety_settings::finding;
use super::ai_output_budget::sdk_initializer;
use super::ai_system_instructions::{
    arguments_with_literal_unpack, literal_dictionary, private_literal_dictionary,
};
use super::arguments::{plain_string, static_value};
use super::{descendants, AgentFinding, Node, PythonBindings};

pub(in crate::analyzers::framework_checks) fn inspect(
    project: &Path,
    path: &str,
    source: &str,
    root: Node<'_>,
    applies: impl Fn(Provider, &str) -> bool,
) -> Vec<AgentFinding> {
    if path.ends_with(".pyi")
        || !["cohere", "genai", "generativeai", "mistralai"]
            .iter()
            .any(|part| source.contains(part))
    {
        return Vec::new();
    }
    let file = PythonBindings::new(root, source, project, path);
    descendants(root)
        .filter(|node| node.kind() == "call")
        .filter_map(|call| {
            let (provider, model, missing) = request(&file, call)?;
            let model = plain_string(static_value(&file.bindings, model).0, source)?;
            (missing && applies(provider, model)).then(|| finding(provider, path, source, call))
        })
        .collect()
}

fn request<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
) -> Option<(Provider, Node<'tree>, bool)> {
    for (provider, members, constructors, setting) in [
        (
            Provider::Cohere,
            &["chat"][..],
            &[
                "cohere.Client",
                "cohere.ClientV2",
                "cohere.AsyncClient",
                "cohere.AsyncClientV2",
            ][..],
            "safety_mode",
        ),
        (
            Provider::Mistral,
            &["chat", "complete"][..],
            &["mistralai.Mistral"][..],
            "safe_prompt",
        ),
        (
            Provider::Mistral,
            &["chat", "complete_async"][..],
            &["mistralai.Mistral"][..],
            "safe_prompt",
        ),
        (
            Provider::Gemini,
            &["models", "generate_content"][..],
            &["google.genai.Client"][..],
            "safety_settings",
        ),
        (
            Provider::Gemini,
            &["aio", "models", "generate_content"][..],
            &["google.genai.Client"][..],
            "safety_settings",
        ),
    ] {
        let Some(initializer) = sdk_initializer(members, constructors, file, call, true) else {
            continue;
        };
        let (constructor_positional, constructor_options) =
            arguments_with_literal_unpack(file, initializer)?;
        if !constructor_positional.is_empty()
            || [
                "base_url",
                "environment",
                "server_url",
                "server",
                "http_options",
                "vertexai",
            ]
            .iter()
            .any(|key| constructor_options.contains_key(key))
        {
            return None;
        }
        let (positional, options) = arguments_with_literal_unpack(file, call)?;
        if !positional.is_empty() {
            return None;
        }
        let model = *options.get("model")?;
        let missing = if provider == Provider::Gemini {
            if let Some(config) = options
                .get("config")
                .filter(|config| config.kind() != "none")
            {
                let config = private_literal_dictionary(file, *config)?;
                let fields = literal_dictionary(file, config)?;
                if [
                    "cached_content",
                    "cachedContent",
                    "http_options",
                    "httpOptions",
                ]
                .iter()
                .any(|key| fields.contains_key(key))
                {
                    return None;
                }
                !fields.contains_key(setting) && !fields.contains_key("safetySettings")
            } else {
                true
            }
        } else {
            !options.contains_key(setting)
        };
        return Some((provider, model, missing));
    }

    let builder = sdk_initializer(
        &["generate_content"],
        &["google.generativeai.GenerativeModel"],
        file,
        call,
        true,
    )?;
    let (constructor_positional, constructor_options) =
        arguments_with_literal_unpack(file, builder)?;
    let model = match (
        constructor_positional.as_slice(),
        constructor_options.get("model_name"),
    ) {
        ([model], None) => *model,
        ([], Some(model)) => *model,
        _ => return None,
    };
    let (positional, options) = arguments_with_literal_unpack(file, call)?;
    if positional.len() > 1 || constructor_options.contains_key("cached_content") {
        return None;
    }
    let missing = !constructor_options.contains_key("safety_settings")
        && !options.contains_key("safety_settings");
    Some((Provider::Gemini, model, missing))
}
