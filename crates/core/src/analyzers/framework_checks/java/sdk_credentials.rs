use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::super::sdk_credentials::{assignment_finding, finding, SourceKey, JAVA};
use super::{descendants, jdk, transport, Hierarchy, Java};
use crate::analyzers::sensitive_excerpts::SensitiveExcerpts;

const BUILDER_TYPES: &[(&str, SourceKey)] = &[
    (
        "com.anthropic.client.okhttp.AnthropicOkHttpClient",
        SourceKey::Anthropic,
    ),
    ("com.google.genai.Client", SourceKey::Google),
    (
        "com.openai.client.okhttp.OpenAIOkHttpClient",
        SourceKey::OpenAi,
    ),
];
const LEGACY_OPENAI: &str = "com.theokanning.openai.service.OpenAiService";

pub(super) fn findings(
    java: &Java<'_>,
    types: &Hierarchy,
    sensitive: &mut SensitiveExcerpts,
) -> Vec<AgentFinding> {
    if !["sk-", "AIza", "hf_"]
        .iter()
        .any(|prefix| java.source.contains(prefix))
    {
        return Vec::new();
    }
    descendants(java.root)
        .filter_map(|site| match site.kind() {
            "variable_declarator" => {
                let origin = site.child_by_field_name("value")?;
                SourceKey::literal(jdk::literal(java, origin)?, false)?;
                let declared_type = site.parent()?.child_by_field_name("type")?;
                jdk::type_name_is(java, types, declared_type, "java.lang.String")
                    .then(|| assignment_finding(java.path, java.source, site, origin, sensitive))
            }
            "method_invocation" | "object_creation_expression" => {
                let provider = sdk_parameter(java, types, site)?;
                let origin = transport::one_argument(site)?;
                let literal = jdk::literal(java, origin)?;
                (SourceKey::literal(literal, true) == Some(provider))
                    .then(|| finding(&JAVA, java.path, java.source, site, origin, sensitive))
            }
            _ => None,
        })
        .collect()
}

fn sdk_parameter(java: &Java<'_>, types: &Hierarchy, site: Node<'_>) -> Option<SourceKey> {
    match site.kind() {
        "object_creation_expression" => jdk::type_name_is(
            java,
            types,
            site.child_by_field_name("type")?,
            LEGACY_OPENAI,
        )
        .then_some(SourceKey::OpenAi),
        "method_invocation" if java.field(site, "name") == Some("apiKey") => {
            let builder = site.child_by_field_name("object")?;
            if builder.kind() != "method_invocation"
                || java.field(builder, "name") != Some("builder")
                || transport::arguments(builder)?.next().is_some()
            {
                return None;
            }
            let owner = builder.child_by_field_name("object")?;
            BUILDER_TYPES.iter().find_map(|(qualified, provider)| {
                jdk::standard_receiver(java, types, owner, qualified).then_some(*provider)
            })
        }
        _ => None,
    }
}
