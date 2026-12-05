use tree_sitter::Node;

use super::super::super::{Rule, descendants};
use super::{
    AgentFinding, File, Function, assignment, direct_statements, local_names, only_named_child,
    ordinary_children, package_alias,
};

pub(in crate::analyzers::framework_checks) const GIN_COPIED_RESPONSE: Rule = Rule {
    id: "go-gin-writes-response-through-copied-context",
    category: "correctness",
    subcategories: &["io.protocol-lifecycle", "resource.lifecycle"],
    title: "Gin goroutine writes through a copied context",
    message: "Gin Copy detaches the response writer. Return work from the goroutine to the request handler and write the response from its live context.",
    reference: "https://pkg.go.dev/github.com/gin-gonic/gin#Context.Copy",
};

pub(super) fn findings(file: &File) -> Vec<AgentFinding> {
    if !file.source.contains("Copy") {
        return Vec::new();
    }
    let Some(gin) = package_alias(file, "github.com/gin-gonic/gin", "gin") else {
        return Vec::new();
    };
    descendants(file.root())
        .filter(|node| {
            matches!(
                node.kind(),
                "function_declaration" | "method_declaration" | "func_literal"
            )
        })
        .filter_map(|function| {
            let cx = Function {
                file,
                function,
                locals: local_names(function, &file.source),
            };
            let (write, copy) = detached_response(&cx, cx.alias(Some(gin))?)?;
            Some(cx.finding(&GIN_COPIED_RESPONSE, write, copy))
        })
        .collect()
}

fn detached_response<'t>(cx: &Function<'t>, gin: &str) -> Option<(Node<'t>, Node<'t>)> {
    let statements = direct_statements(cx.function.child_by_field_name("body")?)?;
    let [first, second, remaining @ ..] = statements.as_slice() else {
        return None;
    };
    let (bindings, copy) = assignment(*first)?;
    let [binding] = bindings.as_slice() else {
        return None;
    };
    let (owner, args) = cx.method(copy, "Copy")?;
    if !args.is_empty() || !cx.has_pointer_parameter(owner, gin, "Context") {
        return None;
    }
    let name = cx.string(*binding);
    if remaining
        .iter()
        .copied()
        .flat_map(descendants)
        .any(|node| node.kind() == "identifier" && cx.string(node) == name)
    {
        return None;
    }
    let write = first_goroutine_expression(*second)?;
    let method = response_method(cx, write)?;
    let (receiver, _) = cx.method(write, method)?;
    (receiver.kind() == "identifier" && cx.string(receiver) == name).then_some((write, copy))
}

fn response_method<'a>(cx: &'a Function<'_>, write: Node<'_>) -> Option<&'a str> {
    let selector = write.child_by_field_name("function")?;
    let method = cx.string(selector.child_by_field_name("field")?);
    matches!(
        method,
        "String" | "JSON" | "Status" | "Data" | "HTML" | "Redirect" | "XML" | "YAML"
    )
    .then_some(method)
}

fn first_goroutine_expression(go: Node<'_>) -> Option<Node<'_>> {
    if go.kind() != "go_statement" {
        return None;
    }
    let invocation = only_named_child(go)?;
    let literal = invocation.child_by_field_name("function")?;
    if literal.kind() != "func_literal"
        || ordinary_children(literal.child_by_field_name("parameters")?)
            .next()
            .is_some()
    {
        return None;
    }
    let body = direct_statements(literal.child_by_field_name("body")?)?;
    let first = *body.first()?;
    (first.kind() == "expression_statement").then_some(())?;
    only_named_child(first)
}
