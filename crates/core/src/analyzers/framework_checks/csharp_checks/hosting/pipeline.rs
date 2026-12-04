use tree_sitter::Node;

use super::super::{binding_initializer, sole_child};
use super::{arguments, children, descendants, identifier, member_owner, strip_parens, Names};

pub(super) struct MinimalApp<'tree, 'source> {
    pub(super) name: &'source str,
    pub(super) evidence: [Node<'tree>; 3],
    pub(super) pipeline: Vec<Node<'tree>>,
    pub(super) directory_services: bool,
}

pub(super) fn minimal_app<'tree, 'source>(
    root: Node<'tree>,
    source: &'source str,
    names: &Names,
) -> Option<MinimalApp<'tree, 'source>> {
    if children(root).any(|node| node.kind().starts_with("preproc_")) {
        return None;
    }
    let statements = children(root)
        .filter(|node| node.kind() == "global_statement")
        .map(sole_child)
        .collect::<Option<Vec<_>>>()?;
    let [builder, remaining @ .., run] = statements.as_slice() else {
        return None;
    };
    let builder = local_declaration(*builder)?;
    let builder_name = identifier(builder.child_by_field_name("name")?, source);
    let (services, app, pipeline) = match remaining {
        [first, rest @ ..] if adds_directory_services(*first, builder_name, source, names) => {
            let [app, pipeline @ ..] = rest else {
                return None;
            };
            (true, *app, pipeline)
        }
        [app, pipeline @ ..] => (false, *app, pipeline),
        _ => return None,
    };
    let app = local_declaration(app)?;
    let factory = binding_initializer(builder)?;
    let build = binding_initializer(app)?;
    let run = statement_call(*run)?;
    let factory_owner = call_owner(factory, "CreateBuilder", source)?;
    let mut inputs = arguments(factory)?;
    if inputs.next().is_some_and(|arg| {
        arg.child_by_field_name("name").is_some()
            || sole_child(arg).is_none_or(|value| {
                value.kind() != "identifier" || identifier(value, source) != "args"
            })
    }) || inputs.next().is_some()
    {
        return None;
    }
    let app_name = identifier(app.child_by_field_name("name")?, source);
    if builder_name == app_name
        || !owns_zero_argument_call(build, "Build", builder_name, source)
        || !owns_zero_argument_call(run, "Run", app_name, source)
    {
        return None;
    }

    if !names.resolves(factory_owner, source, &["WebApplication"], true)
        || !declares(builder, "WebApplicationBuilder", source, names)
        || !declares(app, "WebApplication", source, names)
    {
        return None;
    }
    Some(MinimalApp {
        name: app_name,
        evidence: [factory, build, run],
        pipeline: pipeline.to_vec(),
        directory_services: services,
    })
}

fn adds_directory_services(
    statement: Node<'_>,
    builder: &str,
    source: &str,
    names: &Names,
) -> bool {
    if names.has_extension_method("AddDirectoryBrowser") {
        return false;
    }
    let service_owner = statement_call(statement).and_then(|call| {
        if arguments(call)?.next().is_some() {
            return None;
        }
        let services = call_owner(call, "AddDirectoryBrowser", source)?;
        member_owner(services, "Services", source)
    });
    service_owner
        .is_some_and(|owner| owner.kind() == "identifier" && identifier(owner, source) == builder)
}

pub(super) fn stock_middleware(call: Node<'_>, app: &str, source: &str, names: &Names) -> bool {
    ["UseHttpsRedirection", "UseRouting", "UseStaticFiles"]
        .into_iter()
        .any(|method| {
            !names.has_extension_method(method)
                && owns_zero_argument_call(call, method, app, source)
        })
        || maps_endpoint(call, app, source, names)
}

fn local_declaration(statement: Node<'_>) -> Option<Node<'_>> {
    let declaration = sole_child(statement)?;
    if statement.kind() != "local_declaration_statement"
        || declaration.kind() != "variable_declaration"
    {
        return None;
    }
    let mut bindings = children(declaration).filter(|node| node.kind() == "variable_declarator");
    let binding = bindings.next()?;
    bindings.next().is_none().then_some(binding)
}

fn declares(binding: Node<'_>, expected: &str, source: &str, names: &Names) -> bool {
    binding
        .parent()
        .and_then(|node| node.child_by_field_name("type"))
        .is_some_and(|ty| {
            ty.kind() == "implicit_type" || names.resolves(ty, source, &[expected], false)
        })
}

pub(super) fn statement_call(statement: Node<'_>) -> Option<Node<'_>> {
    let call = strip_parens(sole_child(statement)?);
    (statement.kind() == "expression_statement" && call.kind() == "invocation_expression")
        .then_some(call)
}

pub(super) fn call_owner<'tree>(
    call: Node<'tree>,
    method: &str,
    source: &str,
) -> Option<Node<'tree>> {
    if call.kind() != "invocation_expression" {
        return None;
    }
    let function = call.child_by_field_name("function")?;
    member_owner(function, method, source).map(strip_parens)
}

pub(super) fn owns_zero_argument_call(
    call: Node<'_>,
    method: &str,
    owner: &str,
    source: &str,
) -> bool {
    call_owner(call, method, source)
        .is_some_and(|node| node.kind() == "identifier" && identifier(node, source) == owner)
        && arguments(call).is_some_and(|mut args| args.next().is_none())
}

fn maps_endpoint(call: Node<'_>, app: &str, source: &str, names: &Names) -> bool {
    let Some(function) = call.child_by_field_name("function") else {
        return false;
    };
    let Some(name) = function.child_by_field_name("name") else {
        return false;
    };
    let method = identifier(name, source);
    let arity = match method {
        "MapGet" | "MapPost" => 2,
        "MapControllers" => 0,
        _ => return false,
    };
    if names.has_extension_method(method)
        || !call_owner(call, method, source)
            .is_some_and(|owner| owner.kind() == "identifier" && identifier(owner, source) == app)
    {
        return false;
    }
    let Some(args) = arguments(call) else {
        return false;
    };
    let args: Vec<_> = args.collect();
    args.len() == arity
        && args.into_iter().all(|arg| {
            !descendants(arg)
                .any(|node| node.kind() == "identifier" && identifier(node, source) == app)
        })
}
