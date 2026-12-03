use tree_sitter::Node;

use super::arguments::call_arguments;
use super::calls::local_module;
use super::{children, location, unparenthesized, AgentFinding, PythonBindings, Rule};

pub(super) const GLOBALS_CONTEXT: Rule = Rule {
    id: "django-template-context-globals",
    category: "security",
    subcategories: &["data-protection.disclosure"],
    title: "Django render context comes from globals()",
    message: "Pass an explicit context dictionary containing the values this template needs. The global namespace can include configuration, credentials and imported objects.",
    reference: "https://docs.djangoproject.com/en/5.2/topics/templates/",
};

pub(super) const LOCALS_CONTEXT: Rule = Rule {
    id: "django-template-context-locals",
    title: "Django render context comes from locals()",
    message: "Pass an explicit context dictionary containing the values this template needs. The local namespace can include request data, temporary values and credentials.",
    ..GLOBALS_CONTEXT
};

pub(super) const AUTOESCAPE_DISABLED: Rule = Rule {
    id: "django-template-context-autoescape-disabled",
    subcategories: &["output.html"],
    title: "Django template context explicitly disables HTML escaping",
    message: "Keep autoescaping enabled when this context is used to render HTML. Disabling it can be appropriate for non-HTML output.",
    reference: "https://docs.djangoproject.com/en/5.2/ref/templates/api/#django.template.Context",
    ..GLOBALS_CONTEXT
};

pub(super) fn inspect<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
) -> Option<AgentFinding> {
    let source = file.source;
    let callee = call.child_by_field_name("function")?;
    let target = file.bindings.resolve_aliases(callee)?;
    let import = target.import?;
    let (names, required, setting_index, is_context) = match target.name.as_str() {
        "django.shortcuts.render" => (
            &[
                "request",
                "template_name",
                "context",
                "content_type",
                "status",
                "using",
            ][..],
            2,
            2,
            false,
        ),
        "django.template.loader.render_to_string" => (
            &["template_name", "context", "request", "using"][..],
            1,
            1,
            false,
        ),
        "django.template.Context" | "django.template.context.Context" => (
            &["dict_", "autoescape", "use_l10n", "use_tz"][..],
            0,
            1,
            true,
        ),
        _ => return None,
    };
    if local_module(file.project, file.path, &target.name)
        || file.bindings.has_alias_member_write(callee)
    {
        return None;
    }
    let (positionals, keywords) = call_arguments(source, call)?;
    if positionals.len() > names.len()
        || keywords
            .keys()
            .any(|key| !names[positionals.len()..].contains(key))
    {
        return None;
    }
    let argument = |index: usize| {
        positionals
            .get(index)
            .copied()
            .or_else(|| keywords.get(names[index]).copied())
    };
    if (0..required).any(|index| argument(index).is_none()) {
        return None;
    }
    let value = unparenthesized(argument(setting_index)?);
    let mut related = vec![location(file.path, import, source)];
    let rule = if is_context {
        if value.kind() != "false" {
            return None;
        }
        &AUTOESCAPE_DISABLED
    } else {
        let origin = if value.kind() == "call" {
            value
        } else {
            let (initializer, declaration) = file
                .bindings
                .private_local_binding(value, call.end_byte())?;
            related.push(location(file.path, declaration, source));
            unparenthesized(initializer)
        };
        if origin.kind() != "call" {
            return None;
        }
        let arguments = origin.child_by_field_name("arguments")?;
        if arguments.kind() != "argument_list"
            || arguments.has_error()
            || children(arguments).any(|item| !item.is_extra())
        {
            return None;
        }
        let callee = origin.child_by_field_name("function")?;
        if file.bindings.has_alias_member_write(callee) {
            return None;
        }
        let builtin = file.bindings.resolve_aliases(callee)?;
        match (builtin.import, builtin.name.as_str()) {
            (None, "globals") | (Some(_), "builtins.globals") => &GLOBALS_CONTEXT,
            (None, "locals") | (Some(_), "builtins.locals") => &LOCALS_CONTEXT,
            _ => return None,
        }
    };
    let mut primary = location(file.path, call, source);
    primary.snippet = rule.title.into();
    Some(rule.finding(primary, related))
}
