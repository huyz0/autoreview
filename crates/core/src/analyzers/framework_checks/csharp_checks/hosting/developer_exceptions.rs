use std::path::Path;

use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::super::{file_items, is_trivia, sole_child};
use super::pipeline::{
    call_owner, minimal_app, owns_zero_argument_call, statement_call, stock_middleware,
};
use super::{arguments, children, identifier, location, member_owner, strip_parens, Names, Rule};

pub(super) const RULE: Rule = Rule {
    id: "csharp-aspnet-unguarded-developer-exception-page",
    category: "security",
    subcategories: &["configuration.insecure"],
    title: "ASP.NET Core startup registers the Developer Exception Page outside a Development guard",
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
    let names = Names::in_directory(
        "Microsoft.AspNetCore.Builder",
        workspace,
        Path::new(path),
        root,
        source,
    );
    let (middleware, evidence) = minimal_middleware(workspace, path, source, root, &names)
        .or_else(|| legacy_middleware(workspace, path, source, root, &names))?;
    let evidence = evidence
        .into_iter()
        .map(|node| location(path, node, source))
        .collect();
    let mut finding = RULE.finding(location(path, middleware, source), evidence);
    if let Some(metadata) = &mut finding.meta {
        metadata.insert("cwe".into(), serde_json::json!(["CWE-209"]));
    }
    Some(finding)
}

fn minimal_middleware<'tree>(
    workspace: &Path,
    path: &str,
    source: &str,
    root: Node<'tree>,
    names: &Names,
) -> Option<(Node<'tree>, [Node<'tree>; 3])> {
    let app = minimal_app(root, source, names)?;
    let mut middleware = None;
    for statement in app.pipeline {
        let finding = if let Some(call) = statement_call(statement) {
            if registers_middleware(call, app.name, source, names) {
                Some(call)
            } else if stock_middleware(call, app.name, source, names) {
                None
            } else {
                return None;
            }
        } else {
            if statement.child_by_field_name("alternative").is_some() {
                return None;
            }
            let environment = Names::in_directory(
                "Microsoft.Extensions.Hosting",
                workspace,
                Path::new(path),
                root,
                source,
            );
            let (development, branch) =
                development_branch(statement, source, &environment, |owner| {
                    member_owner(owner, "Environment", source).is_some_and(|receiver| {
                        receiver.kind() == "identifier" && identifier(receiver, source) == app.name
                    })
                })?;
            let call = branch_call(branch)?;
            if !registers_middleware(call, app.name, source, names) {
                return None;
            }
            (!development).then_some(call)
        };
        if let Some(call) = finding {
            if middleware.replace(call).is_some() {
                return None;
            }
        }
    }
    Some((middleware?, app.evidence))
}

fn development_branch<'tree>(
    statement: Node<'tree>,
    source: &str,
    names: &Names,
    is_environment: impl FnOnce(Node<'tree>) -> bool,
) -> Option<(bool, Node<'tree>)> {
    if statement.kind() != "if_statement"
        || names.has_extension_method("IsDevelopment")
        || !names.resolves_spelling(
            "HostEnvironmentEnvExtensions",
            &["HostEnvironmentEnvExtensions"],
            false,
        )
    {
        return None;
    }
    let mut condition = strip_parens(statement.child_by_field_name("condition")?);
    let development = condition.kind() != "prefix_unary_expression";
    if !development {
        if !super::text(condition, source).starts_with('!') {
            return None;
        }
        condition = strip_parens(sole_child(condition)?);
    }
    let owner = call_owner(condition, "IsDevelopment", source)?;
    (is_environment(owner) && arguments(condition)?.next().is_none())
        .then_some((development, statement.child_by_field_name("consequence")?))
}

fn legacy_middleware<'tree>(
    workspace: &Path,
    path: &str,
    source: &str,
    root: Node<'tree>,
    builder_names: &Names,
) -> Option<(Node<'tree>, [Node<'tree>; 3])> {
    if file_items(root)
        .any(|node| node.kind() == "global_statement" || node.kind().starts_with("preproc_"))
    {
        return None;
    }
    let host_names = Names::in_directory(
        "Microsoft.Extensions.Hosting",
        workspace,
        Path::new(path),
        root,
        source,
    );
    let web_names = Names::in_directory(
        "Microsoft.AspNetCore.Hosting",
        workspace,
        Path::new(path),
        root,
        source,
    );
    if ["UseStartup", "ConfigureWebHostDefaults", "Run"]
        .into_iter()
        .any(|method| host_names.has_extension_method(method))
    {
        return None;
    }
    let mut mains = file_items(root)
        .filter(|node| node.kind() == "class_declaration")
        .filter_map(|node| node.child_by_field_name("body"))
        .flat_map(children)
        .filter(|node| {
            node.kind() == "method_declaration"
                && node
                    .child_by_field_name("name")
                    .is_some_and(|name| identifier(name, source) == "Main")
                && children(*node)
                    .any(|part| part.kind() == "modifier" && super::text(part, source) == "static")
        });
    let main = mains.next()?;
    if mains.next().is_some() {
        return None;
    }
    let body = main.child_by_field_name("body")?;
    let run = match body.kind() {
        "arrow_expression_clause" => strip_parens(sole_child(body)?),
        "block" => statement_call(sole_child(body)?)?,
        _ => return None,
    };
    let build = zero_argument_owner(run, "Run", source)?;
    let configure = zero_argument_owner(build, "Build", source)?;
    let create = call_owner(configure, "ConfigureWebHostDefaults", source)?;
    let host = call_owner(create, "CreateDefaultBuilder", source)?;
    let mut host_args = arguments(create)?;
    if host_args.next().is_some_and(|argument| {
        argument.child_by_field_name("name").is_some()
            || super::argument_value(argument).is_none_or(|value| {
                value.kind() != "identifier" || identifier(value, source) != "args"
            })
    }) || host_args.next().is_some()
    {
        return None;
    }
    if !host_names.resolves(host, source, &["Host"], true)
        || !web_names.resolves_spelling(
            "WebHostBuilderExtensions",
            &["WebHostBuilderExtensions"],
            false,
        )
    {
        return None;
    }
    let mut args = arguments(configure)?;
    let callback = super::argument_value(args.next()?)?;
    if args.next().is_some() || callback.kind() != "lambda_expression" {
        return None;
    }
    let lambda_parameter = callback.child_by_field_name("parameters")?;
    let use_startup = callback.child_by_field_name("body")?;
    if !matches!(lambda_parameter.kind(), "identifier" | "implicit_parameter")
        || use_startup.kind() != "invocation_expression"
        || arguments(use_startup)?.next().is_some()
    {
        return None;
    }
    let function = use_startup.child_by_field_name("function")?;
    let receiver = function.child_by_field_name("expression")?;
    let method = function.child_by_field_name("name")?;
    if function.kind() != "member_access_expression"
        || method.kind() != "generic_name"
        || receiver.kind() != "identifier"
        || identifier(receiver, source) != identifier(lambda_parameter, source)
    {
        return None;
    }
    let mut generic = children(method).filter(|node| !is_trivia(node));
    if identifier(generic.next()?, source) != "UseStartup" {
        return None;
    }
    let startup = sole_child(generic.next()?)?;
    if startup.kind() != "identifier" || generic.next().is_some() {
        return None;
    }
    let mut methods = file_items(root)
        .filter(|node| {
            node.kind() == "class_declaration"
                && node
                    .child_by_field_name("name")
                    .is_some_and(|name| identifier(name, source) == identifier(startup, source))
        })
        .filter_map(|node| node.child_by_field_name("body"))
        .flat_map(children)
        .filter(|node| {
            node.kind() == "method_declaration"
                && node
                    .child_by_field_name("name")
                    .is_some_and(|name| identifier(name, source) == "Configure")
        });
    let method = methods.next()?;
    if methods.next().is_some()
        || !children(method)
            .any(|node| node.kind() == "modifier" && super::text(node, source) == "public")
        || children(method)
            .any(|node| node.kind() == "modifier" && super::text(node, source) == "static")
    {
        return None;
    }
    let params = method.child_by_field_name("parameters")?;
    let mut app = None;
    let mut environment = None;
    for param in children(params).filter(|node| node.kind() == "parameter") {
        let ty = param.child_by_field_name("type")?;
        let name = identifier(param.child_by_field_name("name")?, source);
        if builder_names.resolves(ty, source, &["IApplicationBuilder"], false)
            && app.replace(name).is_some()
        {
            return None;
        }
        if (web_names.resolves(ty, source, &["IWebHostEnvironment"], false)
            || host_names.resolves(ty, source, &["IHostEnvironment"], false))
            && environment.replace(name).is_some()
        {
            return None;
        }
    }
    let (app, environment) = (app?, environment?);
    let statement = sole_child(method.child_by_field_name("body")?)?;
    let (development, branch) = development_branch(statement, source, &host_names, |owner| {
        owner.kind() == "identifier" && identifier(owner, source) == environment
    })?;
    let call = branch_call(branch)?;
    (!development && registers_middleware(call, app, source, builder_names))
        .then_some((call, [use_startup, method, run]))
}

fn zero_argument_owner<'tree>(
    call: Node<'tree>,
    method: &str,
    source: &str,
) -> Option<Node<'tree>> {
    arguments(call)?
        .next()
        .is_none()
        .then_some(call_owner(call, method, source)?)
}

fn branch_call(branch: Node<'_>) -> Option<Node<'_>> {
    let statement = if branch.kind() == "block" {
        sole_child(branch)?
    } else {
        branch
    };
    statement_call(statement)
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
