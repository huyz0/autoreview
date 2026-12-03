use std::{collections::BTreeSet, path::Path};

use autoreview_schema::{artifact_config::AiSdkAttributionCheck as Check, AgentFinding};
use tree_sitter::Node;

use super::super::ai_attribution::{default_provider_url, finding, request};
use super::ai_output_budget::sdk_initializer;
use super::arguments::{call_arguments, literal_has_content, plain_string, static_value};
use super::{children, descendants, PythonBindings};

pub(in crate::analyzers::framework_checks) fn inspect(
    project: &Path,
    path: &str,
    source: &str,
    root: Node<'_>,
    checks: &BTreeSet<Check>,
) -> Vec<AgentFinding> {
    if path.ends_with(".pyi") {
        return Vec::new();
    }
    let file = PythonBindings::new(root, source, project, path);
    descendants(root)
        .filter(|node| node.kind() == "call")
        .flat_map(|call| {
            checks
                .iter()
                .filter_map(|&check| inspect_call(&file, call, check))
                .collect::<Vec<_>>()
        })
        .collect()
}

fn inspect_call<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
    check: Check,
) -> Option<AgentFinding> {
    let sdk = request(check);
    let initializer = sdk_initializer(sdk.members, sdk.python_constructors, file, call, true)?;
    let (constructor_args, constructor_options) = call_arguments(file.source, initializer)?;
    if !constructor_args.is_empty() {
        return None;
    }
    if let Some(base) = constructor_options.get("base_url") {
        let base = static_value(&file.bindings, *base).0;
        if base.kind() != "none" && !default_provider_url(check, plain_string(base, file.source)?) {
            return None;
        }
    }
    let (args, options) = call_arguments(file.source, call)?;
    if !args.is_empty() {
        return None;
    }
    let value = match check {
        Check::OpenAiResponsesSafetyIdentifier => options.get("safety_identifier").copied(),
        Check::AnthropicMessagesUserId => match options.get("metadata") {
            Some(metadata) => user_id(file, *metadata)?,
            None => None,
        },
    };
    let missing = value.is_none_or(|node| {
        let value = static_value(&file.bindings, node).0;
        value.kind() == "none"
            || literal_has_content(value, file.source) == Some(false)
            || plain_string(value, file.source).is_some_and(|text| text.trim().is_empty())
    });
    missing.then(|| finding(check, file.path, file.source, call))
}

fn user_id<'tree>(
    file: &PythonBindings<'_, 'tree>,
    metadata: Node<'tree>,
) -> Option<Option<Node<'tree>>> {
    let value = static_value(&file.bindings, metadata).0;
    if value.kind() == "none" {
        return Some(None);
    }
    if value.kind() != "dictionary" {
        return None;
    }
    let mut user = None;
    for entry in children(value).filter(|part| !part.is_extra()) {
        if entry.kind() != "pair" {
            return None;
        }
        let key = plain_string(entry.child_by_field_name("key")?, file.source)?;
        if key == "user_id" {
            user = Some(entry.child_by_field_name("value")?);
        }
    }
    Some(user)
}
