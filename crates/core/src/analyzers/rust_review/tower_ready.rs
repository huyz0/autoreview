use autoreview_schema::Severity;
use tree_sitter::Node;

use super::async_shutdown::await_operand;
use super::syntax::{
    arguments, attributes, borrowed_binding, method_call, preceding, try_operand, Source,
};
use super::{Review, RustReviewRule};

pub(super) const RULE: RustReviewRule = RustReviewRule {
    id: "rust-tower-calls-clone-after-ready-on-original",
    category: "correctness",
    severity: Severity::Medium,
    semantic: false,
    title: "Tower call uses a clone without the original service's readiness",
    message: "The ready call reserves capacity on the original service. This clone needs its own readiness check. Call the instance returned by ready, or drive readiness and the call together on the clone.",
    reference: "https://docs.rs/tower/latest/tower/trait.Service.html#be-careful-when-cloning-inner-services",
    cwe: None,
};

pub(super) fn check<'t>(review: &mut Review<'t, '_>, node: Node<'t>) {
    if node.kind() != "await_expression" {
        return;
    }
    if let Some(related) = call_on_clone(&review.source, node) {
        review.report_related(&RULE, node, &related);
    }
}

fn call_on_clone<'t>(source: &Source<'t, '_>, awaited: Node<'t>) -> Option<[Node<'t>; 2]> {
    let call = await_operand(awaited)?;
    let function = call.child_by_field_name("function")?;
    if source.external_path(function).as_deref() != Some("tower::Service::call") {
        return None;
    }
    let clone = borrowed_binding(source, arguments(call).next()?, true)?;
    let statement = statement_for(awaited)?;
    if clone != preceding(statement)? || attributes(clone).next().is_some() {
        return None;
    }
    let init = clone.child_by_field_name("value")?;
    let (base, operation) = method_call(init)?;
    if source.text(operation) != "clone" || arguments(init).next().is_some() {
        return None;
    }
    let origin = source.declaration(base)?;
    let ty = origin.child_by_field_name("type")?;
    if source.external_path(ty).as_deref() != Some("tower::limit::ConcurrencyLimit") {
        return None;
    }
    let checked = preceding(clone)?;
    if checked.kind() != "expression_statement" || attributes(checked).next().is_some() {
        return None;
    }
    let ready = await_operand(try_operand(checked.named_child(0)?)?)?;
    let (receiver, method) = method_call(ready)?;
    (source.text(method) == "ready"
        && arguments(ready).next().is_none()
        && source.declaration(receiver) == Some(origin)
        && source.visible_import(receiver, "tower::ServiceExt"))
    .then_some([ready, clone])
}

fn statement_for(node: Node<'_>) -> Option<Node<'_>> {
    let parent = node.parent()?;
    let expression = if parent.kind() == "try_expression" {
        parent
    } else {
        node
    };
    let parent = expression.parent()?;
    let statement = if parent.kind() == "expression_statement" {
        parent
    } else {
        expression
    };
    (statement.parent()?.kind() == "block" && attributes(statement).next().is_none())
        .then_some(statement)
}

#[cfg(test)]
mod tests {
    use super::super::test_support::count_rule;

    #[test]
    fn readiness_on_the_original_does_not_reserve_clone_capacity() {
        let source = r#"
use tower::{Service, ServiceExt, limit::ConcurrencyLimit};
async fn wrong(mut service: ConcurrencyLimit<Backend>, request: Request) -> Result<Reply, Error> {
    service.ready().await?;
    let mut cloned = service.clone();
    Service::call(&mut cloned, request).await
}
async fn ready_clone(mut service: ConcurrencyLimit<Backend>, request: Request) -> Result<Reply, Error> {
    service.ready().await?;
    let mut cloned = service.clone();
    cloned.ready().await?;
    Service::call(&mut cloned, request).await
}
async fn same(mut service: ConcurrencyLimit<Backend>, request: Request) -> Result<Reply, Error> {
    service.ready().await?;
    let mut cloned = service.clone();
    Service::call(&mut service, request).await
}
async fn unknown(mut service: Backend, request: Request) -> Result<Reply, Error> {
    service.ready().await?;
    let mut cloned = service.clone();
    Service::call(&mut cloned, request).await
}
"#;
        assert_eq!(count_rule(source, super::RULE.id), 1);
    }
}
