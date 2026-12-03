use tree_sitter::Node;

use super::super::ai_output_budget::SdkRequest;
use super::arguments::call_arguments;
use super::{calls, text, AgentFinding, PythonBindings};

pub(super) fn inspect<'tree>(
    sdk: &SdkRequest,
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
) -> Option<AgentFinding> {
    let mut client = call.child_by_field_name("function")?;
    for expected in sdk.members.iter().rev() {
        let name = text(client.child_by_field_name("attribute")?, file.source);
        if name != *expected {
            return None;
        }
        client = client.child_by_field_name("object")?;
    }
    let (initializer, _) = file.bindings.call_origin(client)?;
    let target = file
        .bindings
        .resolve_aliases(initializer.child_by_field_name("function")?)?;
    if target.import.is_none()
        || !sdk.python_constructors.contains(&target.name.as_str())
        || calls::local_module(file.project, file.path, &target.name)
    {
        return None;
    }
    let (positional, keywords) = call_arguments(file.source, call)?;
    (positional.is_empty() && !sdk.budget_keys.iter().any(|key| keywords.contains_key(key)))
        .then(|| sdk.finding(file.path, file.source, call))
}
