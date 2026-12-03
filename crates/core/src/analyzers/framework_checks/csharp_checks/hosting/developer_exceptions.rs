use std::path::Path;

use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::super::{binding_initializer, sole_child};
use super::{
    arguments, children, descendants, identifier, location, member_owner, strip_parens, Names, Rule,
};

pub(super) const RULE: Rule = Rule {
    id: "csharp-aspnet-unguarded-developer-exception-page",
    category: "security",
    subcategories: &["configuration.insecure"],
    title: "ASP.NET Core startup registers the Developer Exception Page unconditionally",
    message: "Use the Developer Exception Page only in Development. Use a production exception handler for other environments.",
    reference: "https://learn.microsoft.com/en-us/aspnet/core/fundamentals/error-handling#developer-exception-page",
};

pub(super) fn inspect<'tree>(
    workspace: &Path,
    path: &str,
    source: &str,
    root: Node<'tree>,
) -> Option<AgentFinding> {
    if !source.contains("UseDeveloperExceptionPage") {
        return None;
    }
    if children(root).any(|node| node.kind().starts_with("preproc_")) {
        return None;
    }
    let statements = children(root)
        .filter(|node| node.kind() == "global_statement")
        .map(sole_child)
        .collect::<Option<Vec<_>>>()?;
    let [builder, app, pipeline @ .., run] = statements.as_slice() else {
        return None;
    };
    let builder = local_declaration(*builder)?;
    let app = local_declaration(*app)?;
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
    let builder_name = identifier(builder.child_by_field_name("name")?, source);
    let app_name = identifier(app.child_by_field_name("name")?, source);
    if builder_name == app_name
        || !owns_zero_argument_call(build, "Build", builder_name, source)
        || !owns_zero_argument_call(run, "Run", app_name, source)
    {
        return None;
    }

    let names = Names::in_directory(
        "Microsoft.AspNetCore.Builder",
        workspace,
        Path::new(path),
        root,
        source,
    );
    if !names.resolves(factory_owner, source, &["WebApplication"], true)
        || !declares(builder, "WebApplicationBuilder", source, &names)
        || !declares(app, "WebApplication", source, &names)
    {
        return None;
    }
    let mut middleware = None;
    for &statement in pipeline {
        let call = statement_call(statement)?;
        if registers_middleware(call, app_name, source, &names) {
            if middleware.replace(call).is_some() {
                return None;
            }
        } else if !maps_endpoint(call, app_name, source, &names) {
            return None;
        }
    }
    let middleware = middleware?;
    let evidence = [factory, build, run]
        .into_iter()
        .map(|node| location(path, node, source))
        .collect();
    let mut finding = RULE.finding(location(path, middleware, source), evidence);
    if let Some(metadata) = &mut finding.meta {
        metadata.insert("cwe".into(), serde_json::json!(["CWE-209"]));
    }
    Some(finding)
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

fn statement_call(statement: Node<'_>) -> Option<Node<'_>> {
    let call = strip_parens(sole_child(statement)?);
    (statement.kind() == "expression_statement" && call.kind() == "invocation_expression")
        .then_some(call)
}

fn call_owner<'tree>(call: Node<'tree>, method: &str, source: &str) -> Option<Node<'tree>> {
    if call.kind() != "invocation_expression" {
        return None;
    }
    let function = call.child_by_field_name("function")?;
    member_owner(function, method, source).map(strip_parens)
}

fn owns_zero_argument_call(call: Node<'_>, method: &str, owner: &str, source: &str) -> bool {
    call_owner(call, method, source)
        .is_some_and(|node| node.kind() == "identifier" && identifier(node, source) == owner)
        && arguments(call).is_some_and(|mut args| args.next().is_none())
}

fn registers_middleware(call: Node<'_>, app: &str, source: &str, names: &Names) -> bool {
    const METHOD: &str = "UseDeveloperExceptionPage";
    const EXTENSIONS: &str = "DeveloperExceptionPageExtensions";
    if owns_zero_argument_call(call, METHOD, app, source) {
        return !names.has_extension_method(METHOD)
            && names.resolves_spelling(EXTENSIONS, &[EXTENSIONS], true);
    }
    let Some(owner) = call_owner(call, METHOD, source) else {
        return false;
    };
    if !names.resolves(owner, source, &[EXTENSIONS], true) {
        return false;
    }
    let Some(mut args) = arguments(call) else {
        return false;
    };
    args.next().is_some_and(|argument| {
        argument.child_by_field_name("name").is_none()
            && sole_child(argument).is_some_and(|value| {
                value.kind() == "identifier" && identifier(value, source) == app
            })
    }) && args.next().is_none()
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

#[cfg(test)]
mod tests {
    use autoreview_langsupport::{parser_for, Language};

    use super::*;

    #[test]
    fn checks_only_explicit_unguarded_middleware_on_the_served_stock_app() {
        let workspace = tempfile::tempdir().unwrap();
        let source = r#"using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.Hosting;
var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();
app.UseDeveloperExceptionPage();
app.Run();
"#;
        let check = |source: &str| {
            let tree = parser_for(Language::CSharp)
                .unwrap()
                .parse(source, None)
                .unwrap();
            assert!(!tree.root_node().has_error());
            inspect(workspace.path(), "Program.cs", source, tree.root_node())
        };
        let finding = check(source).unwrap();
        assert_eq!(finding.location.range.start_line, 5);
        assert_eq!(finding.related_locations.as_ref().unwrap().len(), 3);
        assert!(check(&source.replace(
            "app.UseDeveloperExceptionPage();",
            "if (app.Environment.IsDevelopment()) app.UseDeveloperExceptionPage();"
        ))
        .is_none());
        assert!(check(&source.replace(
            "app.UseDeveloperExceptionPage();",
            "global::Microsoft.AspNetCore.Builder.DeveloperExceptionPageExtensions.UseDeveloperExceptionPage(app);"
        )).is_some());
        assert!(check(&source.replace("app.Run();", "another.Run();")).is_none());
        assert!(check(&source.replace(
            "app.Run();",
            "app.MapGet(\"/status\", () => \"ok\");\napp.Run();"
        ))
        .is_some());
        assert!(check(&source.replace(
            "WebApplication.CreateBuilder(args)",
            "Fake.CreateBuilder(args)"
        ))
        .is_none());
    }
}
