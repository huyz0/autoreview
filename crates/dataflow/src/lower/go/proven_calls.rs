use tree_sitter::Node;

use crate::cfg::ProvenCall;

use super::text;

pub(super) fn classify(call: Node<'_>, source: &[u8]) -> Option<ProvenCall> {
    let (receiver, method) = selector(call.child_by_field_name("function")?, source)?;
    if children(call.child_by_field_name("arguments")?).count() != 1 {
        return None;
    }
    match method {
        "Get" if is_request_query(receiver, source) => Some(ProvenCall::GoHttpRequestQueryGet),
        "Atoi" if is_package(receiver, source, "strconv") => Some(ProvenCall::GoStrconvAtoi),
        _ => None,
    }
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
        if request.kind() != "identifier" {
            return None;
        }
        let name = text(request, source);
        let function = enclosing_function(request)?;
        let params = function.child_by_field_name("parameters")?;
        let has_type = children(params).any(|parameter| request_parameter(parameter, name, source));
        (has_type && !binding_changed(function.child_by_field_name("body")?, name, source))
            .then_some(())
    };
    prove().is_some()
}

fn request_parameter(parameter: Node<'_>, name: &str, source: &[u8]) -> bool {
    let prove = || {
        if !parameter
            .children_by_field_name("name", &mut parameter.walk())
            .any(|binding| text(binding, source) == name)
        {
            return None;
        }
        let pointer = parameter.child_by_field_name("type")?;
        if pointer.kind() != "pointer_type" {
            return None;
        }
        let ty = children(pointer).next()?;
        let package = ty.child_by_field_name("package")?;
        (ty.kind() == "qualified_type"
            && text(ty.child_by_field_name("name")?, source) == "Request"
            && imports(package, source, "net/http"))
        .then_some(())
    };
    prove().is_some()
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
    let root = std::iter::successors(Some(alias), Node::parent)
        .last()
        .unwrap();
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
