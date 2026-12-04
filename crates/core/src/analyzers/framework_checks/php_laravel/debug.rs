use std::path::Path;

use tree_sitter::Node;

use super::super::php_calls::{arguments, expression, resolves_class, single_child};
use super::super::{children, descendants, location, text, AgentFinding, Rule};
use super::{effective_entry, literal_string, read_snapshot_file};

const APPLICATION: &str = r"Illuminate\Foundation\Application";
const ROUTE: &str = r"Illuminate\Support\Facades\Route";
const CONFIG: &str = r"Illuminate\Support\Facades\Config";

pub(in crate::analyzers::framework_checks) const RULE: Rule = Rule {
    id: "php-laravel-production-route-enables-debug",
    category: "security",
    subcategories: &["configuration.debug"],
    title: "Laravel route enables debug mode in production",
    message: "This production route writes a truthy app.debug value to Laravel's active configuration. Remove the route-level override and keep debug mode disabled in production.",
    reference: "https://laravel.com/docs/12.x/configuration#debug-mode",
};

pub(in crate::analyzers::framework_checks) fn inspect(
    root: &Path,
    path: &str,
    source: &str,
    program: Node<'_>,
) -> Vec<AgentFinding> {
    let file = Path::new(path);
    if program.has_error()
        || !source.contains("app.debug")
        || !source.contains("production")
        || !file.ends_with("routes/web.php")
        || !stock_program(program, source)
        || file
            .parent()
            .and_then(Path::parent)
            .is_none_or(|project| !laravel_routes_configured(root, project))
    {
        return Vec::new();
    }
    let mut findings = Vec::new();
    for statement in executable_statements(program).take_while(|node| !terminates(*node)) {
        let Some(callback) = web_route(statement, program, source) else {
            continue;
        };
        if descendants(callback).any(|node| node.kind() == "goto_statement") {
            continue;
        }
        let Some(branch) = executable_statements(callback)
            .next()
            .filter(|node| node.kind() == "if_statement")
        else {
            continue;
        };
        let Some(guard) = branch
            .child_by_field_name("condition")
            .and_then(expression)
            .filter(|test| production_environment(*test, source))
        else {
            continue;
        };
        let Some(body) = branch
            .child_by_field_name("body")
            .filter(|body| body.kind() == "compound_statement")
        else {
            continue;
        };
        for statement in executable_statements(body).take_while(|node| !terminates(*node)) {
            if let Some(call) =
                statement_expression(statement).filter(|call| enables_debug(*call, program, source))
            {
                findings.push(RULE.finding(
                    location(path, call, source),
                    vec![location(path, guard, source)],
                ));
            }
        }
    }
    findings
}

fn web_route<'t>(statement: Node<'t>, program: Node<'t>, source: &str) -> Option<Node<'t>> {
    let call = statement_expression(statement)?;
    let args = facade_call(call, program, ROUTE, "get", source)?;
    let [uri, handler] = args.as_slice() else {
        return None;
    };
    if !literal_string(*uri, source, 8)?.starts_with('/') || handler.kind() != "anonymous_function"
    {
        return None;
    }
    handler.child_by_field_name("body")
}

fn production_environment(test: Node<'_>, source: &str) -> bool {
    if !method_named(test, "environment", source) {
        return false;
    }
    let Some(object) = test.child_by_field_name("object") else {
        return false;
    };
    if !global_function(object, "app", source)
        || !call_arguments(object).is_some_and(|args| args.is_empty())
    {
        return false;
    }
    matches!(call_arguments(test).as_deref(), Some([value])
        if literal_string(*value, source, 8).as_deref() == Some("production"))
}

fn enables_debug(call: Node<'_>, program: Node<'_>, source: &str) -> bool {
    let value = if global_function(call, "config", source) {
        let Some(args) = call_arguments(call) else {
            return false;
        };
        let [array] = args.as_slice() else {
            return false;
        };
        if array.kind() != "array_creation_expression" {
            return false;
        }
        effective_entry(*array, &|key| key == "app.debug", source, true, 12)
            .flatten()
            .map(|(_, value)| value)
    } else {
        let Some(args) = facade_call(call, program, CONFIG, "set", source) else {
            return false;
        };
        match args.as_slice() {
            [key, value] if literal_string(*key, source, 8).as_deref() == Some("app.debug") => {
                Some(*value)
            }
            _ => None,
        }
    };
    value.is_some_and(|value| {
        (value.kind() == "boolean" && text(value, source).eq_ignore_ascii_case("true"))
            || literal_string(value, source, 8)
                .is_some_and(|value| !value.is_empty() && value != "0")
    })
}

fn laravel_routes_configured(root: &Path, project: &Path) -> bool {
    let Some((bootstrap, syntax)) = load_bootstrap(root, project) else {
        return false;
    };
    let program = syntax.root_node();
    if program.has_error() || !stock_program(program, &bootstrap) {
        return false;
    }
    let mut statements = executable_statements(program);
    let Some(returned) = statements
        .next()
        .filter(|part| part.kind() == "return_statement")
    else {
        return false;
    };
    if statements.next().is_some() {
        return false;
    }
    let Some(create) = single_child(returned).and_then(expression) else {
        return false;
    };
    bootstrap_registers_web(create, program, &bootstrap).is_some()
}

fn load_bootstrap(root: &Path, project: &Path) -> Option<(String, tree_sitter::Tree)> {
    let root = root.canonicalize().ok()?;
    let manifest = read_snapshot_file(&root, &project.join("composer.json"))?;
    let composer: serde_json::Value = serde_json::from_str(&manifest).ok()?;
    let version = composer
        .get("require")?
        .get("laravel/framework")?
        .as_str()?;
    let version = version.trim();
    let mut parts = version
        .strip_prefix(['^', '~', '='])
        .unwrap_or(version)
        .split('.');
    if parts.next()? != "12"
        || parts.clone().count() > 2
        || !parts.all(|part| !part.is_empty() && part.bytes().all(|digit| digit.is_ascii_digit()))
        || composer.pointer("/autoload/files").is_some()
        || composer.pointer("/replace/laravel~1framework").is_some()
    {
        return None;
    }
    let source = read_snapshot_file(&root, &project.join("bootstrap/app.php"))?;
    let mut parser = autoreview_langsupport::parser_for(autoreview_langsupport::Language::Php)?;
    let tree = parser.parse(&source, None)?;
    Some((source, tree))
}

fn bootstrap_registers_web(create: Node<'_>, program: Node<'_>, source: &str) -> Option<()> {
    if !method_named(create, "create", source) || !call_arguments(create)?.is_empty() {
        return None;
    }
    let routing = create.child_by_field_name("object")?;
    if !method_named(routing, "withRouting", source) {
        return None;
    }
    let web = named_value(routing, "web", source)?;
    if web.kind() != "binary_expression"
        || text(web.child_by_field_name("operator")?, source) != "."
        || !text(web.child_by_field_name("left")?, source).eq_ignore_ascii_case("__DIR__")
        || literal_string(web.child_by_field_name("right")?, source, 8).as_deref()
            != Some("/../routes/web.php")
    {
        return None;
    }
    let app = routing.child_by_field_name("object")?;
    if !static_method(app, program, APPLICATION, "configure", source) {
        return None;
    }
    let dirname = named_value(app, "basePath", source)?;
    if dirname.kind() != "function_call_expression"
        || !text(dirname.child_by_field_name("function")?, source).eq_ignore_ascii_case("dirname")
    {
        return None;
    }
    match call_arguments(dirname)?.as_slice() {
        [directory] if text(*directory, source).eq_ignore_ascii_case("__DIR__") => Some(()),
        _ => None,
    }
}

fn stock_program(program: Node<'_>, source: &str) -> bool {
    !descendants(program).any(|node| {
        node.kind() == "namespace_definition"
            || (matches!(
                node.kind(),
                "namespace_use_declaration" | "namespace_use_clause"
            ) && node
                .child_by_field_name("type")
                .is_some_and(|kind| kind.kind() == "function"))
            || (node.kind() == "function_definition"
                && node.child_by_field_name("name").is_some_and(|name| {
                    ["app", "config", "dirname"]
                        .iter()
                        .any(|reserved| text(name, source).eq_ignore_ascii_case(reserved))
                }))
    })
}

fn executable_statements(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    children(node).filter(|part| {
        !part.is_extra() && !matches!(part.kind(), "php_tag" | "namespace_use_declaration")
    })
}

fn statement_expression(node: Node<'_>) -> Option<Node<'_>> {
    (node.kind() == "expression_statement").then(|| expression(single_child(node)?))?
}

fn terminates(node: Node<'_>) -> bool {
    matches!(node.kind(), "return_statement" | "exit_statement")
        || statement_expression(node).is_some_and(|expr| expr.kind() == "throw_expression")
}

fn global_function(node: Node<'_>, expected: &str, source: &str) -> bool {
    node.kind() == "function_call_expression"
        && node
            .child_by_field_name("function")
            .is_some_and(|function| {
                function.kind() == "qualified_name"
                    && text(function, source)
                        .strip_prefix('\\')
                        .is_some_and(|name| name.eq_ignore_ascii_case(expected))
            })
}

fn method_named(node: Node<'_>, expected: &str, source: &str) -> bool {
    node.kind() == "member_call_expression" && call_name(node, expected, source)
}

fn static_method(
    node: Node<'_>,
    program: Node<'_>,
    class: &str,
    method: &str,
    source: &str,
) -> bool {
    node.kind() == "scoped_call_expression"
        && call_name(node, method, source)
        && node
            .child_by_field_name("scope")
            .is_some_and(|scope| resolves_class(program, scope, class, source))
}

fn facade_call<'t>(
    node: Node<'t>,
    program: Node<'t>,
    class: &str,
    method: &str,
    source: &str,
) -> Option<Vec<Node<'t>>> {
    static_method(node, program, class, method, source).then(|| call_arguments(node))?
}

fn call_name(node: Node<'_>, expected: &str, source: &str) -> bool {
    node.child_by_field_name("name").is_some_and(|name| {
        name.kind() == "name" && text(name, source).eq_ignore_ascii_case(expected)
    })
}

fn call_arguments(node: Node<'_>) -> Option<Vec<Node<'_>>> {
    arguments(node.child_by_field_name("arguments")?)
}

fn named_value<'t>(node: Node<'t>, name: &str, source: &str) -> Option<Node<'t>> {
    let argument = single_child(node.child_by_field_name("arguments")?)?;
    let key = argument.child_by_field_name("name")?;
    if argument.kind() != "argument" || text(key, source) != name {
        return None;
    }
    let mut values = children(argument).filter(|part| !part.is_extra() && *part != key);
    let value = expression(values.next()?)?;
    values.next().is_none().then_some(value)
}
