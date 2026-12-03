use tree_sitter::Node;

use super::arguments::call_arguments;
use super::{location, unparenthesized, AgentFinding, PythonBindings, Rule};

pub(super) const DYNAMIC_MARK_SAFE: Rule = Rule {
    id: "python-django-mark-safe-dynamic-html",
    category: "security",
    subcategories: &["output.html"],
    title: "Django mark_safe disables escaping for dynamic HTML",
    message: "Do not pass dynamically formatted HTML to Django mark_safe. Use format_html for values embedded in markup or render the data through an autoescaping template.",
    reference: "https://docs.djangoproject.com/en/5.2/ref/utils/#django.utils.safestring.mark_safe",
};

pub(super) fn inspect<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
) -> Option<AgentFinding> {
    let callee = unparenthesized(call.child_by_field_name("function")?);
    let resolved = file.bindings.resolve_aliases(callee)?;
    if resolved.name != "django.utils.safestring.mark_safe"
        || resolved.import.is_none()
        || file.bindings.has_alias_member_write(callee)
    {
        return None;
    }
    let (positionals, keywords) = call_arguments(file.source, call)?;
    let argument = match positionals.as_slice() {
        [value] if keywords.is_empty() => *value,
        [] if keywords.len() == 1 => *keywords.get("s")?,
        _ => return None,
    };
    if !super::strings::dynamic(file, unparenthesized(argument)) {
        return None;
    }
    let import = resolved.import?;
    Some(DYNAMIC_MARK_SAFE.finding(
        location(file.path, call, file.source),
        vec![location(file.path, import, file.source)],
    ))
}
