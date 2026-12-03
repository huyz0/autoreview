use tree_sitter::Node;

use super::arguments::call_arguments;
use super::bindings::Target;
use super::calls::local_module;
use super::PythonBindings;

pub(super) fn salt<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
) -> Option<(Node<'tree>, Target<'tree>)> {
    let function = call.child_by_field_name("function")?;
    let target = file.bindings.resolve_aliases(function)?;
    if target.name != "hashids.Hashids"
        || local_module(file.project, file.path, &target.name)
        || file.bindings.has_alias_member_write(function)
    {
        return None;
    }
    let (positionals, keywords) = call_arguments(file.source, call)?;
    let names = ["salt", "min_length", "alphabet"];
    if positionals.len() > names.len()
        || keywords
            .keys()
            .any(|key| !names[positionals.len()..].contains(key))
    {
        return None;
    }
    let salt = positionals
        .first()
        .copied()
        .or_else(|| keywords.get("salt").copied())?;
    Some((salt, target))
}
