use tree_sitter::Node;

use super::super::syntax::{
    arguments, children, direct_block_statement, following, is_standard, method_call, preceding,
    try_operand, Source,
};
use super::{
    await_operand, call_path, decimal, initializer, one_argument, same_binding,
    statement_expression,
};

pub(super) fn drain_with_permit<'t>(
    source: &Source<'t, '_>,
    drain: Node<'t>,
) -> Option<(Node<'t>, [Node<'t>; 4])> {
    let statement = direct_block_statement(drain)?;
    let close = preceding(statement)?;
    let permit = preceding(close)?;
    let pair = preceding(permit)?;
    let channel = initializer(pair)?;
    if call_path(source, channel).as_deref() != Some("tokio::sync::mpsc::channel")
        || !one_argument(channel)
            .and_then(|capacity| decimal(source, capacity))
            .is_some_and(|capacity| capacity > 0)
    {
        return None;
    }
    let (sender, receiver) = pair_names(pair)?;
    let reserve = await_operand(try_operand(initializer(permit)?)?)?;
    let (owner, method) = method_call(reserve)?;
    if !matches!(source.text(method), "reserve" | "reserve_owned")
        || arguments(reserve).next().is_some()
        || !tuple_receiver(source, owner, sender, pair)
    {
        return None;
    }
    let closed = receiver_method(source, statement_expression(close)?, "close")?;
    let receive = drain_receive(source, drain)?;
    let receiving = receiver_method(source, receive, "recv")?;
    if !tuple_receiver(source, closed, receiver, pair)
        || !tuple_receiver(source, receiving, receiver, pair)
    {
        return None;
    }
    let release = statement_expression(following(statement)?)?;
    let drop = release.child_by_field_name("function")?;
    if !is_standard(source, drop, "drop", &["std::mem::drop", "core::mem::drop"])
        || !same_binding(source, one_argument(release)?, permit)
    {
        return None;
    }
    Some((receive, [channel, reserve, close, release]))
}

fn drain_receive<'t>(source: &Source<'t, '_>, drain: Node<'t>) -> Option<Node<'t>> {
    let condition = drain.child_by_field_name("condition")?;
    let pattern = condition.child_by_field_name("pattern")?;
    let variant = pattern.child_by_field_name("type")?;
    if condition.kind() == "let_condition"
        && pattern.kind() == "tuple_struct_pattern"
        && is_standard(
            source,
            variant,
            "Some",
            &["std::option::Option::Some", "core::option::Option::Some"],
        )
    {
        await_operand(condition.child_by_field_name("value")?)
    } else {
        None
    }
}

pub(super) fn pair_names(pair: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    let tuple = pair.child_by_field_name("pattern")?;
    if tuple.kind() != "tuple_pattern" {
        return None;
    }
    let mut parts = children(tuple);
    let sender = unwrap_mut_pattern(parts.next()?)?;
    let receiver = unwrap_mut_pattern(parts.next()?)?;
    parts.next().is_none().then_some((sender, receiver))
}

fn unwrap_mut_pattern(pattern: Node<'_>) -> Option<Node<'_>> {
    match pattern.kind() {
        "identifier" => Some(pattern),
        "mut_pattern" => children(pattern).find(|part| part.kind() == "identifier"),
        _ => None,
    }
}

pub(super) fn tuple_receiver<'t>(
    source: &Source<'t, '_>,
    actual: Node<'t>,
    expected: Node<'t>,
    pair: Node<'t>,
) -> bool {
    actual.kind() == "identifier"
        && source.text(actual) == source.text(expected)
        && source.pattern_declaration(actual) == Some(pair)
}

fn receiver_method<'t>(source: &Source<'t, '_>, call: Node<'t>, name: &str) -> Option<Node<'t>> {
    let (receiver, method) = method_call(call)?;
    (source.text(method) == name && arguments(call).next().is_none()).then_some(receiver)
}

#[cfg(test)]
mod tests {
    use super::super::super::test_support::count_rule;
    use super::super::DRAIN;

    #[test]
    fn drain_retains_a_permit_for_its_fresh_empty_channel() {
        let source = r#"
use tokio::sync::mpsc;
async fn drain() -> Result<(), Error> {
    let (tx, mut rx) = mpsc::channel::<u8>(1);
    let permit = tx.reserve().await?;
    rx.close();
    while let Some(value) = rx.recv().await { consume(value); }
    drop(permit);
    Ok(())
}
async fn release_first() -> Result<(), Error> {
    let (tx, mut rx) = mpsc::channel::<u8>(1);
    let permit = tx.reserve().await?;
    drop(permit);
    rx.close();
    while let Some(value) = rx.recv().await { consume(value); }
    Ok(())
}
async fn distinct(mut other: mpsc::Receiver<u8>) -> Result<(), Error> {
    let (tx, mut rx) = mpsc::channel::<u8>(1);
    let permit = tx.reserve().await?;
    rx.close();
    while let Some(value) = other.recv().await { consume(value); }
    drop(permit);
    Ok(())
}
"#;
        assert_eq!(count_rule(source, DRAIN.id), 1);
    }
}
