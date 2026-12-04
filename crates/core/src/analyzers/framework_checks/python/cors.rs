use tree_sitter::Node;

use super::arguments::{argument_at, plain_string, static_value, Argument};
use super::bindings::Target;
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

const ASGI_APPS: &[&str] = &[
    "fastapi.FastAPI",
    "fastapi.applications.FastAPI",
    "starlette.applications.Starlette",
];
const CORS_MIDDLEWARE: &[&str] = &[
    "fastapi.middleware.cors.CORSMiddleware",
    "starlette.middleware.cors.CORSMiddleware",
];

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
    let (position, registrations) = if function
        .child_by_field_name("attribute")
        .is_some_and(|name| text(name, file.source) == "add_middleware")
    {
        let receiver = function.child_by_field_name("object")?;
        let mut related = app_origin(file, receiver)?;
        let Argument::Value(middleware) = argument_at(call, 0, "middleware_class", file.source)?
        else {
            return None;
        };
        related.push(stock_import(
            file,
            file.bindings.resolve_aliases(middleware)?,
            CORS_MIDDLEWARE,
        )?);
        (usize::MAX, related)
    } else {
        let target = file.bindings.resolve_aliases(function)?;
        if target.name == "starlette.middleware.Middleware" {
            let wrapper = stock_import(file, target, &["starlette.middleware.Middleware"])?;
            let owner = constructor_with_middleware(file, call)?;
            let Argument::Value(middleware) = argument_at(call, 0, "cls", file.source)? else {
                return None;
            };
            let binding = stock_import(
                file,
                file.bindings.resolve_aliases(middleware)?,
                CORS_MIDDLEWARE,
            )?;
            (usize::MAX, vec![owner, wrapper, binding])
        } else {
            let middleware = stock_import(file, target, CORS_MIDDLEWARE)?;
            let Argument::Value(app) = argument_at(call, 0, "app", file.source)? else {
                return None;
            };
            let mut related = app_origin(file, app)?;
            related.push(middleware);
            (1, related)
        }
    };

    let Argument::Value(origins) = argument_at(call, position, "allow_origins", file.source)?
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
        .chain(registrations)
        .map(|node| location(file.path, node, file.source))
        .collect();
    let mut finding =
        WILDCARD_ASGI_ORIGINS.finding(location(file.path, origins, file.source), related);
    if let Some(meta) = &mut finding.meta {
        meta.insert("cwe".into(), serde_json::json!(["CWE-942"]));
    }
    Some(finding)
}

fn stock_import<'tree>(
    file: &PythonBindings<'_, 'tree>,
    target: Target<'tree>,
    names: &[&str],
) -> Option<Node<'tree>> {
    let import = target.import?;
    (names.contains(&target.name.as_str())
        && !calls::local_module(file.project, file.path, &target.name))
    .then_some(import)
}

fn app_origin<'tree>(
    file: &PythonBindings<'_, 'tree>,
    receiver: Node<'tree>,
) -> Option<Vec<Node<'tree>>> {
    if file.bindings.has_alias_member_write(receiver) {
        return None;
    }
    let (factory, mut declarations) = file.bindings.call_origin(receiver)?;
    let target = file
        .bindings
        .resolve_aliases(factory.child_by_field_name("function")?)?;
    declarations.push(stock_import(file, target, ASGI_APPS)?);
    Some(declarations)
}

fn constructor_with_middleware<'tree>(
    file: &PythonBindings<'_, 'tree>,
    entry: Node<'tree>,
) -> Option<Node<'tree>> {
    let mut list = entry.parent()?;
    while list.kind() == "parenthesized_expression" {
        list = list.parent()?;
    }
    if !matches!(list.kind(), "list" | "tuple") {
        return None;
    }
    let mut keyword = list.parent()?;
    while keyword.kind() == "parenthesized_expression" {
        keyword = keyword.parent()?;
    }
    let arguments = keyword.parent()?;
    let owner = arguments.parent()?;
    let Argument::Value(middleware) = argument_at(owner, usize::MAX, "middleware", file.source)?
    else {
        return None;
    };
    if unparenthesized(middleware) != list {
        return None;
    }
    let target = file
        .bindings
        .resolve_aliases(owner.child_by_field_name("function")?)?;
    stock_import(file, target, ASGI_APPS)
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
