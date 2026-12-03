use tree_sitter::Node;

use super::arguments::call_arguments;
use super::{calls, text, AgentFinding, PythonBindings};

pub(super) fn inspect<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
) -> Option<AgentFinding> {
    let method = call.child_by_field_name("function")?;
    if text(method.child_by_field_name("attribute")?, file.source) != "create" {
        return None;
    }
    let messages = method.child_by_field_name("object")?;
    if text(messages.child_by_field_name("attribute")?, file.source) != "messages" {
        return None;
    }
    let client = messages.child_by_field_name("object")?;
    let (initializer, _) = file.bindings.call_origin(client)?;
    let target = file
        .bindings
        .resolve_aliases(initializer.child_by_field_name("function")?)?;
    if target.import.is_none()
        || !matches!(
            target.name.as_str(),
            "anthropic.Anthropic" | "anthropic.AsyncAnthropic"
        )
        || calls::local_module(file.project, file.path, &target.name)
    {
        return None;
    }
    let (positional, keywords) = call_arguments(file.source, call)?;
    (positional.is_empty() && !keywords.contains_key("max_tokens"))
        .then(|| super::super::anthropic::finding(file.path, file.source, call))
}
