use tree_sitter::Node;

use super::arguments::{argument_at, plain_string, static_value, Argument};
use super::{
    calls, children, descendants, location, scopes, text, unparenthesized, AgentFinding,
    PythonBindings, Rule, Scope,
};

pub(super) const WILDCARD_ASGI_ORIGINS: Rule = Rule {
    id: "python-asgi-cors-wildcard-origins",
    category: "security",
    subcategories: &["web.cors"],
    title: "ASGI CORS middleware allows every origin",
    message: "Use an explicit list of trusted origins unless this API is intended for unrestricted cross-origin access.",
    reference: "https://fastapi.tiangolo.com/tutorial/cors/#use-corsmiddleware",
};

pub(super) fn has_literal_origin_member<'tree>(
    file: &PythonBindings<'_, 'tree>,
    argument: Node<'tree>,
    value: Node<'tree>,
    matches: impl FnMut(Node<'tree>) -> bool,
) -> bool {
    matches!(value.kind(), "list" | "tuple" | "set")
        && (value == unparenthesized(argument)
            || file
                .bindings
                .private_expression(argument, argument.end_byte())
                == Some(value))
        && children(value).any(matches)
}

pub(super) fn inspect_asgi<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
) -> Option<AgentFinding> {
    let function = unparenthesized(call.child_by_field_name("function")?);
    if text(function.child_by_field_name("attribute")?, file.source) != "add_middleware" {
        return None;
    }
    let receiver = function.child_by_field_name("object")?;
    let (factory, receiver_aliases) = file.bindings.call_origin(receiver)?;
    let app = file
        .bindings
        .resolve_aliases(factory.child_by_field_name("function")?)?;
    if !matches!(
        app.name.as_str(),
        "fastapi.FastAPI" | "fastapi.applications.FastAPI" | "starlette.applications.Starlette"
    ) || app.import.is_none()
        || calls::local_module(file.project, file.path, &app.name)
        || file.bindings.has_alias_member_write(receiver)
    {
        return None;
    }

    let Argument::Value(middleware) = argument_at(call, 0, "middleware_class", file.source)? else {
        return None;
    };
    let middleware = file.bindings.resolve_aliases(middleware)?;
    if !matches!(
        middleware.name.as_str(),
        "fastapi.middleware.cors.CORSMiddleware" | "starlette.middleware.cors.CORSMiddleware"
    ) || middleware.import.is_none()
        || calls::local_module(file.project, file.path, &middleware.name)
    {
        return None;
    }

    let Argument::Value(origins) = argument_at(call, usize::MAX, "allow_origins", file.source)?
    else {
        return None;
    };
    let (value, declarations) = static_value(&file.bindings, origins);
    let wildcard = |entry| plain_string(entry, file.source) == Some("*");
    if !matches!(value.kind(), "list" | "tuple")
        || !(has_literal_origin_member(file, origins, value, wildcard)
            || (untouched_module_collection(file, origins, &declarations)
                && children(value).any(wildcard)))
    {
        return None;
    }

    let related = declarations
        .into_iter()
        .chain(receiver_aliases)
        .chain(app.import)
        .chain(middleware.import)
        .map(|node| location(file.path, node, file.source))
        .collect();
    let mut finding =
        WILDCARD_ASGI_ORIGINS.finding(location(file.path, origins, file.source), related);
    if let Some(meta) = &mut finding.meta {
        meta.insert("cwe".into(), serde_json::json!(["CWE-942"]));
    }
    Some(finding)
}

fn untouched_module_collection<'tree>(
    file: &PythonBindings<'_, 'tree>,
    use_site: Node<'tree>,
    declarations: &[Node<'tree>],
) -> bool {
    let [declaration] = declarations else {
        return false;
    };
    let Some((module, Scope::Module)) = scopes(use_site).next() else {
        return false;
    };
    if use_site.kind() != "identifier" || declaration.end_byte() > use_site.start_byte() {
        return false;
    }
    let name = text(use_site, file.source);
    !descendants(module).any(|node| {
        node.kind() == "identifier"
            && node.start_byte() >= declaration.end_byte()
            && node.end_byte() <= use_site.start_byte()
            && text(node, file.source) == name
    })
}
