use std::path::Path;

use autoreview_schema::{AgentFinding, Location};
use tree_sitter::Node;

use super::super::names::{identifier, Names};
use super::super::{
    binding_initializer, children, compact, descendants, file_items, is_trivia, location,
    member_owner, parser_for, read_snapshot_file, sole_child, text, Language, Rule,
};
use super::arguments;
use super::pipeline::{call_owner, owns_zero_argument_call, statement_call, stock_middleware};

pub(in crate::analyzers::framework_checks) const RULE: Rule = Rule {
    id: "csharp-aspnet-mvc-cookie-form-missing-antiforgery",
    category: "security",
    subcategories: &["web.csrf"],
    title: "Cookie-authenticated MVC form changes state without antiforgery validation",
    message: "Apply an effective MVC antiforgery validation filter to this form action.",
    reference: "https://learn.microsoft.com/aspnet/core/security/anti-request-forgery",
};

const MVC: &str = "Microsoft.AspNetCore.Mvc";
const AUTHORIZATION: &str = "Microsoft.AspNetCore.Authorization";
const COOKIES: &str = "Microsoft.AspNetCore.Authentication.Cookies";
const BUILDER: &str = "Microsoft.AspNetCore.Builder";
const SERVICES: &str = "Microsoft.Extensions.DependencyInjection";
const THREADING: &str = "System.Threading";

#[derive(Clone, Copy, Default)]
struct Policies {
    global: Option<Filter>,
    controller: Option<Filter>,
    action: Option<Filter>,
}

#[derive(Clone, Copy)]
struct Filter {
    order: i32,
    validates: bool,
}

impl Policies {
    fn protected(self) -> bool {
        // MVC compares Order first and scope second, then uses the last matching policy.
        [self.global, self.controller, self.action]
            .into_iter()
            .flatten()
            .max_by_key(|filter| filter.order)
            .is_some_and(|filter| filter.validates)
    }
}

struct HostedMvc {
    filter: Option<Filter>,
    evidence: Location,
}

pub(super) fn findings(
    workspace: &Path,
    path: &str,
    source: &str,
    tree: Node<'_>,
) -> Vec<AgentFinding> {
    if !source.contains("HttpPost") || !source.contains("FromForm") || uncertain_syntax(tree) {
        return Vec::new();
    }
    let Some(app) = hosted_mvc(workspace, Path::new(path)) else {
        return Vec::new();
    };
    let file = Path::new(path);
    let mvc = Names::in_directory(MVC, workspace, file, tree, source);
    let auth = Names::in_directory(AUTHORIZATION, workspace, file, tree, source);
    let cookies = Names::in_directory(COOKIES, workspace, file, tree, source);
    let threading = Names::in_directory(THREADING, workspace, file, tree, source);
    descendants(tree)
        .filter(|class| {
            class.kind() == "class_declaration"
                && class.parent().is_some_and(|parent| {
                    matches!(
                        parent.kind(),
                        "compilation_unit"
                            | "declaration_list"
                            | "file_scoped_namespace_declaration"
                    )
                })
                && !std::iter::successors(class.parent(), Node::parent).any(|parent| {
                    parent.kind().ends_with("_declaration")
                        && !parent.kind().ends_with("namespace_declaration")
                })
                && class
                    .child_by_field_name("name")
                    .is_some_and(|name| text(name, source).ends_with("Controller"))
                && modifiers(*class, source).eq(["public", "sealed"])
                && children(*class)
                    .find(|part| part.kind() == "base_list")
                    .and_then(sole_child)
                    .is_some_and(|base| {
                        mvc.resolves(base, source, &["Controller", "ControllerBase"], false)
                    })
        })
        .flat_map(|class| {
            let mut found = Vec::new();
            let Some(controller) = controller_policy(class, tree, source, &mvc, &auth, &cookies)
            else {
                return found;
            };
            let Some(members) = class.child_by_field_name("body") else {
                return found;
            };
            if children(members)
                .filter_map(|member| member.child_by_field_name("name"))
                .any(|name| text(name, source) == "NoContent")
            {
                return found;
            }
            for method in children(members).filter(|member| member.kind() == "method_declaration") {
                let Some((post, action)) = action_policy(method, tree, source, &mvc) else {
                    continue;
                };
                let policies = Policies {
                    global: app.filter,
                    controller,
                    action,
                };
                if policies.protected() {
                    continue;
                }
                if let Some(mutation) =
                    direct_form_mutation(method, members, source, &mvc, &threading)
                {
                    found.push(RULE.finding(
                        location(path, post, source),
                        vec![app.evidence.clone(), location(path, mutation, source)],
                    ));
                }
            }
            found
        })
        .collect()
}

fn uncertain_syntax(tree: Node<'_>) -> bool {
    tree.has_error() || descendants(tree).any(|node| node.kind().starts_with("preproc_"))
}

fn hosted_mvc(workspace: &Path, controller: &Path) -> Option<HostedMvc> {
    let directory = controller.parent()?;
    if directory.file_name()? != "Controllers" {
        return None;
    }
    let project = directory.parent()?;
    if project
        .ancestors()
        .flat_map(|root| {
            ["Directory.Build.props", "Directory.Build.targets"]
                .map(|name| workspace.join(root).join(name))
        })
        .any(|path| path.exists())
    {
        return None;
    }
    if workspace
        .join(directory)
        .read_dir()
        .ok()?
        .flatten()
        .any(|entry| {
            Path::new(&entry.file_name())
                .extension()
                .is_some_and(|ext| ext == "csproj")
        })
    {
        return None;
    }
    let path = project.join("Program.cs");
    let implicit_usings = web_project(workspace, project)?;
    let source = read_snapshot_file(workspace, &path)?;
    let mut parser = parser_for(Language::CSharp)?;
    let syntax = parser.parse(&source, None)?;
    let tree = syntax.root_node();
    if uncertain_syntax(tree) {
        return None;
    }
    // These two generated Web SDK imports bind the host factory and service extensions.
    let implicit_source;
    let implicit_tree;
    let (binding_tree, binding_source) = if implicit_usings {
        implicit_source = format!("global using {BUILDER};\nglobal using {SERVICES};\n{source}");
        implicit_tree = parser.parse(implicit_source.as_bytes(), None)?;
        (implicit_tree.root_node(), implicit_source.as_str())
    } else {
        (tree, source.as_str())
    };
    let builder_names =
        Names::in_directory(BUILDER, workspace, &path, binding_tree, binding_source);
    let service_names =
        Names::in_directory(SERVICES, workspace, &path, binding_tree, binding_source);
    let mvc = Names::in_directory(MVC, workspace, &path, binding_tree, binding_source);
    let statements = children(tree)
        .filter(|node| node.kind() == "global_statement")
        .map(sole_child)
        .collect::<Option<Vec<_>>>()?;
    if children(tree).any(|node| {
        !is_trivia(&node) && !matches!(node.kind(), "using_directive" | "global_statement")
    }) {
        return None;
    }
    let [builder, authentication, authorization, controllers, app, optional @ .., routing, authenticate, authorize, map, run] =
        statements.as_slice()
    else {
        return None;
    };
    let (builder, factory) =
        hosted_binding(*builder, "WebApplicationBuilder", &source, &builder_names)?;
    let (app, build) = hosted_binding(*app, "WebApplication", &source, &builder_names)?;
    let owner = call_owner(factory, "CreateBuilder", &source)?;
    if !builder_names.resolves(owner, &source, &["WebApplication"], true)
        || !matches!(
            compact(factory.child_by_field_name("arguments")?, &source).as_str(),
            "(args)" | "()"
        )
        || !owns_zero_argument_call(build, "Build", builder, &source)
    {
        return None;
    }
    // HTTPS requests pass redirection, and Static File Middleware only handles GET and HEAD.
    let mut optional = optional.iter().copied().map(statement_call).peekable();
    for method in ["UseHttpsRedirection", "UseStaticFiles"] {
        if optional.peek().and_then(|call| *call).is_some_and(|call| {
            owns_zero_argument_call(call, method, app, &source)
                && stock_middleware(call, app, &source, &builder_names)
        }) {
            optional.next();
        }
    }
    if optional.next().is_some() {
        return None;
    }
    for (statement, method) in [
        (routing, "UseRouting"),
        (authenticate, "UseAuthentication"),
        (authorize, "UseAuthorization"),
        (map, "MapControllers"),
        (run, "Run"),
    ] {
        if builder_names.has_extension_method(method)
            || !owns_zero_argument_call(statement_call(*statement)?, method, app, &source)
        {
            return None;
        }
    }
    if [
        "AddAuthentication",
        "AddCookie",
        "AddAuthorization",
        "AddControllersWithViews",
    ]
    .into_iter()
    .any(|method| service_names.has_extension_method(method))
    {
        return None;
    }
    // Match the stock extension imports directly. The receiver below is the bound builder.Services.
    if !implicit_usings
        && !children(tree).any(|node| {
            node.kind() == "using_directive"
                && compact(node, &source) == "usingMicrosoft.Extensions.DependencyInjection;"
        })
    {
        return None;
    }
    let cookie = statement_call(*authentication)?;
    let authentication = call_owner(cookie, "AddCookie", &source)?;
    let authorization = statement_call(*authorization)?;
    let controllers = statement_call(*controllers)?;
    if arguments(cookie)?.next().is_some()
        || arguments(authentication)?.next().is_some()
        || service_call(authentication, "AddAuthentication", &source)? != builder
        || arguments(authorization)?.next().is_some()
        || service_call(authorization, "AddAuthorization", &source)? != builder
        || service_call(controllers, "AddControllersWithViews", &source)? != builder
    {
        return None;
    }
    let filter = global_policy(controllers, &source, &mvc)?;
    Some(HostedMvc {
        filter,
        evidence: location(path.to_str()?, *map, &source),
    })
}

fn web_project(workspace: &Path, project: &Path) -> Option<bool> {
    let mut file = None;
    for entry in workspace.join(project).read_dir().ok()? {
        let entry = entry.ok()?;
        let basename = entry.file_name();
        if Path::new(&basename)
            .extension()
            .is_none_or(|ext| ext != "csproj")
        {
            continue;
        }
        if file.replace(project.join(basename)).is_some() {
            return None;
        }
    }
    let file = file?;
    let source = read_snapshot_file(workspace, &file)?;
    let xml = roxmltree::Document::parse(&source).ok()?;
    let project = xml.root_element();
    if !project.has_tag_name("Project")
        || project.attribute("Sdk") != Some("Microsoft.NET.Sdk.Web")
        || project.attributes().len() != 1
    {
        return None;
    }
    let mut groups = project.children().filter(roxmltree::Node::is_element);
    let properties = groups.next()?;
    if groups.next().is_some()
        || !properties.has_tag_name("PropertyGroup")
        || properties.attributes().len() != 0
    {
        return None;
    }
    let mut framework = false;
    let mut nullable = false;
    let mut implicit_usings = None;
    for setting in properties.children().filter(roxmltree::Node::is_element) {
        if setting.attributes().len() != 0
            || setting.tag_name().namespace().is_some()
            || !setting.children().all(|node| node.is_text())
        {
            return None;
        }
        match (setting.tag_name().name(), setting.text()?.trim()) {
            ("TargetFramework", "net6.0" | "net7.0" | "net8.0" | "net9.0" | "net10.0")
                if !framework =>
            {
                framework = true
            }
            ("Nullable", "enable" | "disable" | "warnings" | "annotations") if !nullable => {
                nullable = true;
            }
            ("ImplicitUsings", "enable" | "true") if implicit_usings.is_none() => {
                implicit_usings = Some(true);
            }
            ("ImplicitUsings", "disable" | "false") if implicit_usings.is_none() => {
                implicit_usings = Some(false);
            }
            _ => return None,
        }
    }
    framework.then_some(implicit_usings.unwrap_or(false))
}

fn hosted_binding<'tree, 'source>(
    statement: Node<'tree>,
    expected: &str,
    source: &'source str,
    names: &Names,
) -> Option<(&'source str, Node<'tree>)> {
    let declaration = sole_child(statement)?;
    if statement.kind() != "local_declaration_statement"
        || declaration.kind() != "variable_declaration"
    {
        return None;
    }
    let mut variables = children(declaration).filter(|node| node.kind() == "variable_declarator");
    let variable = variables.next()?;
    let ty = declaration.child_by_field_name("type")?;
    (variables.next().is_none()
        && (ty.kind() == "implicit_type" || names.resolves(ty, source, &[expected], false)))
    .then_some((
        text(variable.child_by_field_name("name")?, source),
        binding_initializer(variable)?,
    ))
}

fn service_call<'source>(
    call: Node<'_>,
    method: &str,
    source: &'source str,
) -> Option<&'source str> {
    let owner = member_owner(call_owner(call, method, source)?, "Services", source)?;
    (owner.kind() == "identifier").then(|| text(owner, source))
}

fn global_policy(call: Node<'_>, source: &str, mvc: &Names) -> Option<Option<Filter>> {
    let mut args = arguments(call)?;
    let Some(argument) = args.next() else {
        return Some(None);
    };
    if args.next().is_some() || argument.child_by_field_name("name").is_some() {
        return None;
    }
    let lambda = sole_child(argument)?;
    let parameter = lambda.child_by_field_name("parameters")?;
    if lambda.kind() != "lambda_expression" || parameter.kind() != "implicit_parameter" {
        return None;
    }
    let effect = lambda.child_by_field_name("body")?;
    let options = member_owner(call_owner(effect, "Add", source)?, "Filters", source)?;
    if options.kind() != "identifier" || text(options, source) != text(parameter, source) {
        return None;
    }
    let mut args = arguments(effect)?;
    let argument = args.next()?;
    if args.next().is_some() || argument.child_by_field_name("name").is_some() {
        return None;
    }
    let filter = sole_child(argument)?;
    if filter.kind() != "object_creation_expression"
        || arguments(filter).is_some_and(|mut args| args.next().is_some())
    {
        return None;
    }
    let mut policy = stock_filter(filter.child_by_field_name("type")?, source, mvc, false)?;
    if let Some(initializer) = filter.child_by_field_name("initializer") {
        let assignment = sole_child(initializer)?;
        if assignment.kind() != "assignment_expression"
            || text(assignment.child_by_field_name("left")?, source) != "Order"
            || assignment.child_by_field_name("operator")?.kind() != "="
        {
            return None;
        }
        policy.order = compact(assignment.child_by_field_name("right")?, source)
            .parse()
            .ok()?;
    }
    Some(Some(policy))
}

fn attributes(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    children(node)
        .filter(|child| child.kind() == "attribute_list")
        .flat_map(children)
        .filter(|part| !is_trivia(part))
}

fn modifiers<'tree, 'source>(
    node: Node<'tree>,
    source: &'source str,
) -> impl Iterator<Item = &'source str> + use<'tree, 'source> {
    children(node)
        .filter(|part| part.kind() == "modifier")
        .map(move |part| text(part, source))
}

fn stock_attribute(
    name: Node<'_>,
    source: &str,
    namespace: &Names,
    short: &str,
    full: &str,
) -> bool {
    let spelling = compact(name, source);
    if namespace.resolves_spelling(&spelling, &[full], false) {
        return true;
    }
    let Some(prefix) = spelling.strip_suffix(short) else {
        return false;
    };
    // In attribute position, a source-defined suffixed type can shadow the imported type
    // even when the attribute itself uses the short spelling.
    namespace.resolves_spelling(&spelling, &[short], false)
        && namespace.resolves_spelling(&format!("{prefix}{full}"), &[full], false)
}

fn attribute_arguments(attribute: Node<'_>) -> Option<Node<'_>> {
    children(attribute).find(|node| node.kind() == "attribute_argument_list")
}

fn stock_filter(name: Node<'_>, source: &str, mvc: &Names, attribute: bool) -> Option<Filter> {
    [
        (
            "ValidateAntiForgeryToken",
            "ValidateAntiForgeryTokenAttribute",
            true,
        ),
        (
            "AutoValidateAntiforgeryToken",
            "AutoValidateAntiforgeryTokenAttribute",
            true,
        ),
        (
            "IgnoreAntiforgeryToken",
            "IgnoreAntiforgeryTokenAttribute",
            false,
        ),
    ]
    .into_iter()
    .find_map(|(short, full, validates)| {
        let known = if attribute {
            stock_attribute(name, source, mvc, short, full)
        } else {
            mvc.resolves(name, source, &[full], false)
        };
        known.then_some(Filter {
            order: 1000,
            validates,
        })
    })
}

fn read_filter(attribute: Node<'_>, name: Node<'_>, source: &str, mvc: &Names) -> Option<Filter> {
    let mut filter = stock_filter(name, source, mvc, true)?;
    if let Some(list) = attribute_arguments(attribute) {
        filter.order = match sole_child(list) {
            None if children(list).all(|node| is_trivia(&node)) => 1000,
            Some(order) => compact(order, source)
                .strip_prefix("Order=")?
                .parse()
                .ok()?,
            None => return None,
        };
    }
    Some(filter)
}

fn known_inert_local(name: Node<'_>, tree: Node<'_>, source: &str) -> bool {
    let name = text(name, source);
    if !matches!(
        name,
        "ValidateAntiForgeryToken" | "ValidateAntiForgeryTokenAttribute"
    ) {
        return false;
    }
    if descendants(tree).any(|node| {
        node.kind() == "using_directive"
            && node.child_by_field_name("name").is_some_and(|alias| {
                matches!(
                    identifier(alias, source),
                    "ValidateAntiForgeryToken" | "ValidateAntiForgeryTokenAttribute"
                )
            })
    }) {
        return false;
    }
    file_items(tree).any(|class| {
        class.kind() == "class_declaration"
            && class
                .child_by_field_name("name")
                .is_some_and(|name| text(name, source) == "ValidateAntiForgeryTokenAttribute")
            && modifiers(class, source).eq(["public", "sealed"])
            && attributes(class).next().is_none()
            && children(class)
                .find(|node| node.kind() == "base_list")
                .and_then(sole_child)
                .is_some_and(|base| {
                    matches!(
                        compact(base, source).as_str(),
                        "System.Attribute" | "global::System.Attribute"
                    )
                })
            && class
                .child_by_field_name("body")
                .is_some_and(|body| children(body).all(|node| is_trivia(&node)))
    })
}

fn controller_policy(
    class: Node<'_>,
    tree: Node<'_>,
    source: &str,
    mvc: &Names,
    auth: &Names,
    cookies: &Names,
) -> Option<Option<Filter>> {
    let mut authorization = false;
    let mut route = false;
    let mut filter = None;
    for attribute in attributes(class) {
        let name = attribute.child_by_field_name("name")?;
        if stock_attribute(name, source, auth, "Authorize", "AuthorizeAttribute") && !authorization
        {
            let argument = sole_child(attribute_arguments(attribute)?)?;
            let scheme = compact(argument, source);
            let scheme = scheme.strip_prefix("AuthenticationSchemes=")?;
            authorization = scheme == "\"Cookies\""
                || scheme
                    .strip_suffix(".AuthenticationScheme")
                    .is_some_and(|owner| {
                        cookies.resolves_spelling(owner, &["CookieAuthenticationDefaults"], true)
                    });
            if !authorization {
                return None;
            }
        } else if stock_attribute(name, source, mvc, "Route", "RouteAttribute") && !route {
            route = literal_argument(attribute, source).is_some();
            if !route {
                return None;
            }
        } else if filter.is_none() && stock_filter(name, source, mvc, true).is_some() {
            filter = Some(read_filter(attribute, name, source, mvc)?);
        } else if !known_inert_local(name, tree, source) {
            return None;
        }
    }
    (route && authorization).then_some(filter)
}

fn literal_argument<'source>(attribute: Node<'_>, source: &'source str) -> Option<&'source str> {
    let argument = sole_child(attribute_arguments(attribute)?)?;
    let literal = sole_child(argument)?;
    (literal.kind() == "string_literal" && !text(argument, source).contains('='))
        .then(|| text(literal, source))
}

fn action_policy<'tree>(
    method: Node<'tree>,
    tree: Node<'_>,
    source: &str,
    mvc: &Names,
) -> Option<(Node<'tree>, Option<Filter>)> {
    if !modifiers(method, source).eq(["public"])
        || !mvc.resolves(
            method.child_by_field_name("returns")?,
            source,
            &["IActionResult"],
            false,
        )
    {
        return None;
    }
    let mut post = None;
    let mut filter = None;
    let mut consumes = false;
    for attribute in attributes(method) {
        let name = attribute.child_by_field_name("name")?;
        if stock_attribute(name, source, mvc, "HttpPost", "HttpPostAttribute") && post.is_none() {
            literal_argument(attribute, source)?;
            post = Some(attribute);
        } else if stock_attribute(name, source, mvc, "Consumes", "ConsumesAttribute") && !consumes {
            if !matches!(
                literal_argument(attribute, source)?,
                "\"application/x-www-form-urlencoded\"" | "\"multipart/form-data\""
            ) {
                return None;
            }
            consumes = true;
        } else if filter.is_none() && stock_filter(name, source, mvc, true).is_some() {
            filter = Some(read_filter(attribute, name, source, mvc)?);
        } else if !known_inert_local(name, tree, source) {
            return None;
        }
    }
    Some((post?, filter))
}

fn direct_form_mutation<'tree>(
    method: Node<'tree>,
    members: Node<'_>,
    source: &str,
    mvc: &Names,
    threading: &Names,
) -> Option<Node<'tree>> {
    let parameter = sole_child(method.child_by_field_name("parameters")?)?;
    let form = attributes(parameter).next()?;
    if parameter.kind() != "parameter"
        || attributes(parameter).count() != 1
        || !stock_attribute(
            form.child_by_field_name("name")?,
            source,
            mvc,
            "FromForm",
            "FromFormAttribute",
        )
        || text(parameter.child_by_field_name("type")?, source) != "int"
    {
        return None;
    }
    let value = text(parameter.child_by_field_name("name")?, source);
    let body = method.child_by_field_name("body")?;
    let statements = children(body)
        .filter(|node| !is_trivia(node))
        .collect::<Vec<_>>();
    let [mutation, response] = statements.as_slice() else {
        return None;
    };
    let invocation = statement_call(*mutation)?;
    let owner = call_owner(invocation, "Exchange", source)?;
    if !threading.resolves(owner, source, &["Interlocked"], true)
        || response.kind() != "return_statement"
        || compact(*response, source) != "returnNoContent();"
    {
        return None;
    }
    let mut args = arguments(invocation)?;
    let target = args.next()?;
    let field = sole_child(target)?;
    let assigned = sole_child(args.next()?)?;
    let name = text(field, source);
    if args.next().is_some()
        || assigned.kind() != "identifier"
        || text(assigned, source) != value
        || field.kind() != "identifier"
        || name == value
        || compact(target, source).strip_prefix("ref") != Some(name)
    {
        return None;
    }
    children(members)
        .filter(|node| node.kind() == "field_declaration")
        .find(|declaration| {
            modifiers(*declaration, source).eq(["private", "static"])
                && children(*declaration)
                    .find(|node| node.kind() == "variable_declaration")
                    .is_some_and(|variables| {
                        children(variables).any(|variable| {
                            variable.kind() == "variable_declarator"
                                && variable
                                    .child_by_field_name("name")
                                    .is_some_and(|field| text(field, source) == name)
                        })
                    })
        })?;
    Some(*mutation)
}
