use tree_sitter::Node;

use super::super::async_shutdown::await_operand;
use super::super::syntax::{
    Source, direct_block_statement, direct_result_call, method_call, only_expression, preceding,
};
use super::{NESTED_RUNTIME, Review, SEMAPHORE, call_path, decimal, initializer, one_argument};

pub(super) fn check<'t>(review: &mut Review<'t, '_>, node: Node<'t>) {
    let witness = match node.kind() {
        "await_expression" => exhausted_semaphore(&review.source, node).map(|at| (&SEMAPHORE, at)),
        "call_expression" => {
            reentered_runtime(&review.source, node).map(|at| (&NESTED_RUNTIME, at))
        }
        _ => None,
    };
    if let Some((rule, related)) = witness {
        review.report_related(rule, node, &[related]);
    }
}

fn exhausted_semaphore<'t>(source: &Source<'t, '_>, wait: Node<'t>) -> Option<Node<'t>> {
    let acquire = await_operand(wait)?;
    let (owner, method) = method_call(acquire)?;
    if source.text(method) != "acquire_many" {
        return None;
    }
    let requested = decimal(source, one_argument(acquire)?)?;
    let declaration = source.local_binding(owner)?;
    let constructor = initializer(declaration)?;
    if call_path(source, constructor).as_deref() != Some("tokio::sync::Semaphore::new") {
        return None;
    }
    let capacity = decimal(source, one_argument(constructor)?)?;
    if requested <= capacity || requested > u128::from(u32::MAX >> 3) {
        return None;
    }
    let operation = wait.parent()?.parent()?;
    let wait_binding = operation.parent()?;
    (direct_result_call(source, operation) == Some(wait)
        && initializer(wait_binding) == Some(operation)
        && preceding(wait_binding) == Some(declaration))
    .then_some(constructor)
}

fn reentered_runtime<'t>(source: &Source<'t, '_>, call: Node<'t>) -> Option<Node<'t>> {
    let (captured, method) = method_call(call)?;
    if captured.kind() != "identifier" || source.text(method) != "block_on" {
        return None;
    }
    let block = direct_block_statement(call)?.parent()?;
    let body = block.parent()?;
    if body.kind() != "async_block" || only_expression(block)? != call {
        return None;
    }
    let outer = body.parent()?.parent()?;
    (one_argument(outer)? == body).then_some(())?;
    let outer_runtime = runtime_block_on(source, outer)?;
    // The direct async block contains no binding that can shadow this capture.
    let declaration = preceding(direct_block_statement(outer)?)?;
    let name = declaration.child_by_field_name("pattern")?;
    if name.kind() != "identifier" || source.text(name) != source.text(captured) {
        return None;
    }
    runtime_constructor(source, declaration)?;
    Some(outer_runtime)
}

fn runtime_block_on<'t>(source: &Source<'t, '_>, call: Node<'t>) -> Option<Node<'t>> {
    let (owner, method) = method_call(call)?;
    if source.text(method) != "block_on" {
        return None;
    }
    let declaration = source.local_binding(owner)?;
    runtime_constructor(source, declaration)
}

fn runtime_constructor<'t>(source: &Source<'t, '_>, declaration: Node<'t>) -> Option<Node<'t>> {
    let value = initializer(declaration)?;
    let constructor = direct_result_call(source, value)?;
    (call_path(source, constructor).as_deref() == Some("tokio::runtime::Runtime::new"))
        .then_some(constructor)
}
