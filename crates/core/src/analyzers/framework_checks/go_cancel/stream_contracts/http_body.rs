use tree_sitter::Node;

use super::super::super::Rule;
use super::{
    Function, assignment, direct_statements, only_named_child, package_alias, return_values,
};

pub(in crate::analyzers::framework_checks) const RETURNED_BODY: Rule = Rule {
    id: "go-http-returned-body-loses-live-context",
    category: "correctness",
    subcategories: &["resource.lifecycle", "reliability.cancellation"],
    title: "Returned HTTP body loses its request context",
    message: "The deferred cancel runs as this helper returns the response body. Reading the body still requires the request context. Finish reading it here or transfer cancellation to the caller.",
    reference: "https://pkg.go.dev/net/http#NewRequestWithContext",
};

pub(super) fn cancelled_body<'t>(
    cx: &Function<'_>,
    http: &str,
    statements: &[Node<'t>],
) -> Option<(Node<'t>, Node<'t>)> {
    let [create, deferred, send, branch, returned]: [Node<'t>; 5] = statements.try_into().ok()?;
    let context = deferred_context(cx, create, deferred)?;
    let (names, request) = assignment(send)?;
    let [response, err] = names.try_into().ok()?;
    if !uses_request_context(cx, request, http, context)? || !returns_error(cx, branch, err)? {
        return None;
    }
    let [body, success] = return_values(returned)?.try_into().ok()?;
    let response_body = body.child_by_field_name("operand")?;
    let field = body.child_by_field_name("field")?;
    (cx.string(response_body) == cx.string(response)
        && cx.string(field) == "Body"
        && success.kind() == "nil")
        .then_some((body, deferred))
}

fn deferred_context<'t>(
    cx: &Function<'_>,
    create: Node<'t>,
    deferred: Node<'t>,
) -> Option<Node<'t>> {
    let context_pkg = cx.alias(package_alias(cx.file, "context", "context"))?;
    let (names, create) = assignment(create)?;
    let [context, cancel] = names.try_into().ok()?;
    let (owner, args) = cx.method(create, "WithCancel")?;
    if cx.string(owner) != context_pkg || args.len() != 1 || deferred.kind() != "defer_statement" {
        return None;
    }
    let call = only_named_child(deferred)?;
    let function = call.child_by_field_name("function")?;
    let args = call.child_by_field_name("arguments")?;
    (cx.string(function) == cx.string(cancel) && only_named_child(args).is_none())
        .then_some(context)
}

fn uses_request_context(
    cx: &Function<'_>,
    call: Node<'_>,
    http: &str,
    context: Node<'_>,
) -> Option<bool> {
    let (client, args) = cx.method(call, "Do")?;
    let [request] = args.try_into().ok()?;
    let (original, args) = cx.method(request, "WithContext")?;
    let [derived] = args.try_into().ok()?;
    Some(
        cx.has_pointer_parameter(client, http, "Client")
            && cx.has_pointer_parameter(original, http, "Request")
            && cx.string(derived) == cx.string(context),
    )
}

fn returns_error(cx: &Function<'_>, branch: Node<'_>, err: Node<'_>) -> Option<bool> {
    if branch.kind() != "if_statement"
        || branch.child_by_field_name("initializer").is_some()
        || branch.child_by_field_name("alternative").is_some()
    {
        return Some(false);
    }
    let condition = branch.child_by_field_name("condition")?;
    let expected = format!("{} != nil", cx.string(err));
    let [returned] = direct_statements(branch.child_by_field_name("consequence")?)?
        .try_into()
        .ok()?;
    let [missing, error] = return_values(returned)?.try_into().ok()?;
    Some(
        cx.string(condition) == expected
            && missing.kind() == "nil"
            && cx.string(error) == cx.string(err),
    )
}
