use tree_sitter::Node;

use crate::cfg::ProvenCall;

use super::text;

pub(super) fn classify(call: Node<'_>, source: &[u8]) -> Option<ProvenCall> {
    let (receiver, method) = selector(call.child_by_field_name("function")?, source)?;
    let arity = children(call.child_by_field_name("arguments")?).count();
    match method {
        "Get" if arity == 1 && is_request_query(receiver, source) => {
            Some(ProvenCall::GoHttpRequestQueryGet)
        }
        "Get" if arity == 1 && is_request_form(receiver, source) => {
            Some(ProvenCall::GoHttpRequestFormGet)
        }
        "Parse" if arity == 1 && is_template(receiver, source) => Some(ProvenCall::GoTemplateParse),
        "Atoi" if arity == 1 && is_package(receiver, source, "strconv") => {
            Some(ProvenCall::GoStrconvAtoi)
        }
        "Query" | "QueryRow" | "Exec" if arity >= 1 && is_sql_connection(receiver, source) => {
            Some(ProvenCall::GoDatabaseSqlQuery)
        }
        "QueryContext" | "QueryRowContext" | "ExecContext"
            if arity >= 2 && is_sql_connection(receiver, source) =>
        {
            Some(ProvenCall::GoDatabaseSqlQueryContext)
        }
        _ => None,
    }
}

fn is_sql_connection(receiver: Node<'_>, source: &[u8]) -> bool {
    if receiver.kind() != "identifier" {
        return false;
    }
    let name = text(receiver, source);
    let Some(mut function) = enclosing_function(receiver) else {
        return false;
    };
    loop {
        let Some(body) = function.child_by_field_name("body") else {
            return false;
        };
        if let Some(parameter) = function
            .child_by_field_name("parameters")
            .and_then(|params| {
                children(params).find(|param| has_parameter_name(*param, name, source))
            })
        {
            return has_pointer_type(parameter, source, "database/sql", &["DB", "Tx"]).is_some()
                && !declares_binding(body, name, source, receiver, None);
        }
        if let Some(binding) = top_level_local(body, name, receiver.start_byte(), source) {
            return sql_local_type(binding, source)
                && !declares_binding(body, name, source, receiver, Some(binding));
        }
        if declares_binding(function, name, source, receiver, None) {
            return false;
        }
        let Some(parent) = enclosing_function(function) else {
            let root = syntax_root(function);
            let mut globals = children(root)
                .filter(|node| node.kind() == "var_declaration")
                .flat_map(var_specs)
                .filter(|node| has_parameter_name(*node, name, source));
            return globals.next().is_some_and(|global| {
                globals.next().is_none()
                    && has_pointer_type(global, source, "database/sql", &["DB", "Tx"]).is_some()
            });
        };
        function = parent;
    }
}

fn top_level_local<'a>(
    body: Node<'a>,
    name: &str,
    before: usize,
    source: &[u8],
) -> Option<Node<'a>> {
    let list = children(body).find(|node| node.kind() == "statement_list")?;
    children(list)
        .take_while(|stmt| stmt.start_byte() < before)
        .find_map(|stmt| match stmt.kind() {
            "var_declaration" => {
                var_specs(stmt).find(|spec| has_parameter_name(*spec, name, source))
            }
            "short_var_declaration" => stmt
                .child_by_field_name("left")
                .filter(|left| {
                    children(*left).next().is_some_and(|value| {
                        value.kind() == "identifier" && text(value, source) == name
                    })
                })
                .map(|_| stmt),
            _ => None,
        })
}

fn var_specs(statement: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    children(statement)
        .flat_map(|node| {
            if node.kind() == "var_spec_list" {
                children(node).collect::<Vec<_>>()
            } else {
                vec![node]
            }
        })
        .filter(|node| node.kind() == "var_spec")
}

fn sql_local_type(binding: Node<'_>, source: &[u8]) -> bool {
    if binding.kind() == "var_spec" {
        return has_pointer_type(binding, source, "database/sql", &["DB", "Tx"]).is_some();
    }
    let prove = || {
        let left = binding.child_by_field_name("left")?;
        let right = binding.child_by_field_name("right")?;
        let call = children(right).next()?;
        if children(left).count() != 2
            || children(right).count() != 1
            || call.kind() != "call_expression"
        {
            return None;
        }
        let (package, "Open") = selector(call.child_by_field_name("function")?, source)? else {
            return None;
        };
        (is_package(package, source, "database/sql")
            && children(call.child_by_field_name("arguments")?).count() == 2)
            .then_some(())
    };
    prove().is_some()
}

pub(super) fn is_lambda_body(read: Node<'_>, source: &[u8]) -> bool {
    let prove = || {
        let (receiver, "Body") = selector(read, source)? else {
            return None;
        };
        if receiver.kind() != "identifier" {
            return None;
        }
        let function = enclosing_function(receiver)?;
        let name = text(receiver, source);
        if function.kind() != "function_declaration"
            || binding_changed(function.child_by_field_name("body")?, name, source)
        {
            return None;
        }
        let parameters: Vec<_> = children(function.child_by_field_name("parameters")?).collect();
        let parameter = match parameters.as_slice() {
            [event] => *event,
            [context, event]
                if matches_qualified_type(
                    context.child_by_field_name("type")?,
                    source,
                    "context",
                    &["Context"],
                )
                .is_some()
                    && context
                        .children_by_field_name("name", &mut context.walk())
                        .count()
                        == 1 =>
            {
                *event
            }
            _ => return None,
        };
        if !has_parameter_name(parameter, name, source)
            || parameter
                .children_by_field_name("name", &mut parameter.walk())
                .count()
                != 1
        {
            return None;
        }
        let ty = parameter.child_by_field_name("type")?;
        let event_types = &["APIGatewayProxyRequest", "APIGatewayV2HTTPRequest"];
        let events = "github.com/aws/aws-lambda-go/events";
        (matches_qualified_type(ty, source, events, event_types).is_some()
            || has_pointer_type(parameter, source, events, event_types).is_some())
        .then_some(())?;
        registered_lambda_handler(function, source)
    };
    prove().is_some()
}

fn registered_lambda_handler(function: Node<'_>, source: &[u8]) -> Option<()> {
    let handler = text(function.child_by_field_name("name")?, source);
    let root = function
        .parent()
        .filter(|node| node.kind() == "source_file")?;
    children(root)
        .find(|node| node.kind() == "package_clause")
        .and_then(|node| children(node).next())
        .filter(|node| text(*node, source) == "main")?;
    let entry = children(root).find(|node| {
        node.kind() == "function_declaration"
            && node
                .child_by_field_name("name")
                .is_some_and(|name| text(name, source) == "main")
    })?;
    if binding_changed(entry, handler, source) {
        return None;
    }
    let body = entry.child_by_field_name("body")?;
    let statements = children(body).find(|node| node.kind() == "statement_list")?;
    children(statements)
        .filter(|stmt| stmt.kind() == "expression_statement")
        .filter_map(|stmt| children(stmt).next())
        .any(|call| {
            let matched = || {
                if call.kind() != "call_expression" {
                    return None;
                }
                let (package, "Start") = selector(call.child_by_field_name("function")?, source)?
                else {
                    return None;
                };
                let args = call.child_by_field_name("arguments")?;
                let mut args = children(args);
                let arg = args.next()?;
                (args.next().is_none()
                    && arg.kind() == "identifier"
                    && text(arg, source) == handler
                    && is_package(package, source, "github.com/aws/aws-lambda-go/lambda"))
                .then_some(())
            };
            matched().is_some()
        })
        .then_some(())
}

pub(super) fn local_builder<'a>(call: Node<'_>, source: &'a [u8]) -> Option<(&'a str, &'a str)> {
    let (receiver, method) = selector(call.child_by_field_name("function")?, source)?;
    if receiver.kind() != "identifier" || !matches!(method, "WriteString" | "String" | "Reset") {
        return None;
    }
    let name = text(receiver, source);
    let body = enclosing_function(receiver)?.child_by_field_name("body")?;
    let statements = children(body).find(|node| node.kind() == "statement_list")?;
    let declaration = children(statements)
        .take_while(|node| node.start_byte() < call.start_byte())
        .filter(|node| node.kind() == "var_declaration")
        .filter_map(|node| {
            let mut specs = children(node);
            let spec = specs.next()?;
            if spec.kind() != "var_spec"
                || specs.next().is_some()
                || spec.child_by_field_name("value").is_some()
            {
                return None;
            }
            let mut cursor = spec.walk();
            let mut bindings = spec.children_by_field_name("name", &mut cursor);
            if text(bindings.next()?, source) != name || bindings.next().is_some() {
                return None;
            }
            let ty = spec.child_by_field_name("type")?;
            (ty.kind() == "qualified_type"
                && text(ty.child_by_field_name("name")?, source) == "Builder"
                && imports(ty.child_by_field_name("package")?, source, "strings"))
            .then_some(spec)
        })
        .next()?;
    (!binding_changed_except(body, name, source, Some(declaration))).then_some((name, method))
}

fn is_request_query(query: Node<'_>, source: &[u8]) -> bool {
    let prove = || {
        if query.kind() != "call_expression"
            || children(query.child_by_field_name("arguments")?)
                .next()
                .is_some()
        {
            return None;
        }
        let (url, "Query") = selector(query.child_by_field_name("function")?, source)? else {
            return None;
        };
        let (request, "URL") = selector(url, source)? else {
            return None;
        };
        is_request_parameter(request, source)
    };
    prove().is_some()
}

fn is_request_form(form: Node<'_>, source: &[u8]) -> bool {
    let prove = || {
        let (request, field) = selector(form, source)?;
        if !matches!(field, "Form" | "PostForm") {
            return None;
        }
        is_request_parameter(request, source)?;
        let body = enclosing_function(form)?.child_by_field_name("body")?;
        let name = text(request, source);
        // An earlier map escape or write can replace the request values.
        let unverified = descendants(body)
            .filter(|candidate| candidate.start_byte() < form.start_byte())
            .filter(|candidate| {
                selector(*candidate, source).is_some_and(|(receiver, member)| {
                    member == field
                        && receiver.kind() == "identifier"
                        && text(receiver, source) == name
                })
            })
            .any(|candidate| !is_form_lookup(candidate, source));
        (!unverified).then_some(())
    };
    prove().is_some()
}

fn is_form_lookup(form: Node<'_>, source: &[u8]) -> bool {
    let Some(method) = form.parent() else {
        return false;
    };
    selector(method, source)
        .is_some_and(|(receiver, name)| receiver == form && matches!(name, "Get" | "Has"))
        && method.parent().is_some_and(|call| {
            call.kind() == "call_expression" && call.child_by_field_name("function") == Some(method)
        })
}

fn is_request_parameter(request: Node<'_>, source: &[u8]) -> Option<()> {
    if request.kind() != "identifier" {
        return None;
    }
    let name = text(request, source);
    let function = enclosing_function(request)?;
    let params = function.child_by_field_name("parameters")?;
    let has_type = children(params).any(|parameter| {
        has_parameter_name(parameter, name, source)
            && has_pointer_type(parameter, source, "net/http", &["Request"]).is_some()
    });
    (has_type && !binding_changed(function.child_by_field_name("body")?, name, source))
        .then_some(())
}

fn is_template(receiver: Node<'_>, source: &[u8]) -> bool {
    let prove = || {
        if receiver.kind() == "call_expression" {
            return is_template_constructor(receiver, source);
        }
        if receiver.kind() != "identifier" {
            return None;
        }
        let function = enclosing_function(receiver)?;
        let body = function.child_by_field_name("body")?;
        let name = text(receiver, source);
        // A short declaration's new bindings start after its RHS.
        let at = std::iter::successors(Some(receiver), Node::parent)
            .take_while(|node| *node != body)
            .find(|node| node.kind() == "short_var_declaration")
            .unwrap_or(receiver);
        if let Some(binding) = top_level_local(body, name, at.start_byte(), source) {
            if declares_binding(body, name, source, at, Some(binding)) {
                return None;
            }
            if has_pointer_type(binding, source, "html/template", &["Template"]).is_some()
                || has_pointer_type(binding, source, "text/template", &["Template"]).is_some()
            {
                return Some(());
            }
            let right = binding.child_by_field_name("right")?;
            let left = binding.child_by_field_name("left")?;
            if children(left).count() != 1 || children(right).count() != 1 {
                return None;
            }
            return is_template_constructor(children(right).next()?, source);
        }
        let params = function.child_by_field_name("parameters")?;
        (children(params).any(|parameter| {
            has_parameter_name(parameter, name, source)
                && (has_pointer_type(parameter, source, "html/template", &["Template"]).is_some()
                    || has_pointer_type(parameter, source, "text/template", &["Template"])
                        .is_some())
        }) && !declares_binding(body, name, source, at, None))
        .then_some(())
    };
    prove().is_some()
}

fn is_template_constructor(call: Node<'_>, source: &[u8]) -> Option<()> {
    let (package, "New") = selector(call.child_by_field_name("function")?, source)? else {
        return None;
    };
    (children(call.child_by_field_name("arguments")?).count() == 1
        && (is_package(package, source, "html/template")
            || is_package(package, source, "text/template")))
    .then_some(())
}

fn has_parameter_name(parameter: Node<'_>, name: &str, source: &[u8]) -> bool {
    parameter
        .children_by_field_name("name", &mut parameter.walk())
        .any(|binding| text(binding, source) == name)
}

fn has_pointer_type(parameter: Node<'_>, source: &[u8], path: &str, names: &[&str]) -> Option<()> {
    let pointer = parameter.child_by_field_name("type")?;
    if pointer.kind() != "pointer_type" {
        return None;
    }
    matches_qualified_type(children(pointer).next()?, source, path, names)
}

fn matches_qualified_type(ty: Node<'_>, source: &[u8], path: &str, names: &[&str]) -> Option<()> {
    (ty.kind() == "qualified_type"
        && names.contains(&text(ty.child_by_field_name("name")?, source))
        && imports(ty.child_by_field_name("package")?, source, path))
    .then_some(())
}

fn is_package(receiver: Node<'_>, source: &[u8], path: &str) -> bool {
    if receiver.kind() != "identifier" || !imports(receiver, source, path) {
        return false;
    }
    let name = text(receiver, source);
    std::iter::successors(receiver.parent(), Node::parent)
        .filter(|node| {
            matches!(
                node.kind(),
                "function_declaration" | "method_declaration" | "func_literal"
            )
        })
        .all(|function| !binding_changed(function, name, source))
}

fn imports(alias: Node<'_>, source: &[u8], path: &str) -> bool {
    let root = syntax_root(alias);
    let standard = path.rsplit('/').next().unwrap_or(path);
    children(root)
        .filter(|node| node.kind() == "import_declaration")
        .any(|decl| {
            descendants(decl)
                .filter(|node| node.kind() == "import_spec")
                .any(|spec| {
                    let Some(value) = spec.child_by_field_name("path") else {
                        return false;
                    };
                    text(value, source).trim_matches(['"', '`']) == path
                        && spec
                            .child_by_field_name("name")
                            .map_or(standard, |name| text(name, source))
                            == text(alias, source)
                })
        })
}

fn syntax_root(node: Node<'_>) -> Node<'_> {
    std::iter::successors(Some(node), Node::parent)
        .last()
        .unwrap()
}

fn declares_binding(
    scope: Node<'_>,
    name: &str,
    source: &[u8],
    at: Node<'_>,
    allowed: Option<Node<'_>>,
) -> bool {
    descendants(scope)
        .filter(|node| Some(*node) != allowed && node.start_byte() < at.start_byte())
        .any(|node| {
            let declarations = match node.kind() {
                "short_var_declaration" | "range_clause" => node.child_by_field_name("left"),
                "type_switch_statement" => node.child_by_field_name("alias"),
                "var_spec"
                | "const_spec"
                | "type_spec"
                | "type_alias"
                | "parameter_declaration" => {
                    return has_parameter_name(node, name, source)
                        && binding_scope_contains(node, at);
                }
                _ => None,
            };
            declarations.is_some_and(|left| {
                children(left).any(|node| node.kind() == "identifier" && text(node, source) == name)
            }) && binding_scope_contains(node, at)
        })
}

fn binding_scope_contains(binding: Node<'_>, at: Node<'_>) -> bool {
    std::iter::successors(Some(binding), Node::parent)
        .find(|node| {
            matches!(
                node.kind(),
                "block"
                    | "if_statement"
                    | "for_statement"
                    | "expression_switch_statement"
                    | "type_switch_statement"
                    | "expression_case"
                    | "type_case"
                    | "default_case"
                    | "communication_case"
                    | "function_declaration"
                    | "method_declaration"
                    | "func_literal"
            )
        })
        .is_some_and(|scope| {
            scope.start_byte() <= at.start_byte() && scope.end_byte() >= at.end_byte()
        })
}

fn binding_changed(scope: Node<'_>, name: &str, source: &[u8]) -> bool {
    binding_changed_except(scope, name, source, None)
}

fn binding_changed_except(
    scope: Node<'_>,
    name: &str,
    source: &[u8],
    allowed: Option<Node<'_>>,
) -> bool {
    descendants(scope).any(|node| {
        if allowed == Some(node) {
            return false;
        }
        let target = match node.kind() {
            "assignment_statement" | "short_var_declaration" | "range_clause" => {
                node.child_by_field_name("left")
            }
            "type_switch_statement" => node.child_by_field_name("alias"),
            "var_spec" | "const_spec" | "type_spec" | "type_alias" | "parameter_declaration" => {
                return node
                    .children_by_field_name("name", &mut node.walk())
                    .any(|binding| text(binding, source) == name);
            }
            "unary_expression" if text(node, source).starts_with('&') => {
                node.child_by_field_name("operand")
            }
            _ => None,
        };
        target.is_some_and(|target| {
            descendants(target)
                .any(|part| part.kind() == "identifier" && text(part, source) == name)
        })
    })
}

fn enclosing_function(node: Node<'_>) -> Option<Node<'_>> {
    std::iter::successors(node.parent(), Node::parent).find(|node| {
        matches!(
            node.kind(),
            "function_declaration" | "method_declaration" | "func_literal"
        )
    })
}

fn selector<'tree, 'source>(
    node: Node<'tree>,
    source: &'source [u8],
) -> Option<(Node<'tree>, &'source str)> {
    if node.kind() != "selector_expression" {
        return None;
    }
    Some((
        node.child_by_field_name("operand")?,
        text(node.child_by_field_name("field")?, source),
    ))
}

fn children(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    (0..node.named_child_count() as u32)
        .filter_map(move |index| node.named_child(index).filter(|child| !child.is_extra()))
}

fn descendants(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    let mut pending = vec![node];
    std::iter::from_fn(move || {
        let current = pending.pop()?;
        pending.extend(children(current));
        Some(current)
    })
}
