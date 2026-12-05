use tree_sitter::Node;

use super::super::syntax::{
    Source, arguments, direct_block_statement, direct_result_call, following, is_standard,
    method_call, preceding,
};
use super::mpsc::{pair_names, tuple_receiver};
use super::{call_path, initializer, one_argument, same_binding, statement_expression};

pub(super) fn held_watch_borrow<'t>(
    source: &Source<'t, '_>,
    send: Node<'t>,
) -> Option<[Node<'t>; 3]> {
    let (sender, name) = method_call(send)?;
    if source.text(name) != "send" || one_argument(send)?.kind() != "integer_literal" {
        return None;
    }
    let parent = send.parent()?;
    let operation = match parent.kind() {
        "field_expression" => parent.parent()?,
        "try_expression" => parent,
        _ => send,
    };
    if operation != send && direct_result_call(source, operation) != Some(send) {
        return None;
    }
    let statement = direct_block_statement(operation)?;
    if statement_expression(statement)? != operation {
        return None;
    }
    let guard = preceding(statement)?;
    let borrow = initializer(guard)?;
    let (receiver, name) = method_call(borrow)?;
    if !matches!(source.text(name), "borrow" | "borrow_and_update")
        || arguments(borrow).next().is_some()
    {
        return None;
    }
    let pair = preceding(guard)?;
    let channel = initializer(pair)?;
    let (tx, rx) = pair_names(pair)?;
    if call_path(source, channel).as_deref() != Some("tokio::sync::watch::channel")
        || !tuple_receiver(source, sender, tx, pair)
        || !tuple_receiver(source, receiver, rx, pair)
    {
        return None;
    }
    let drop = statement_expression(following(statement)?)?;
    let function = drop.child_by_field_name("function")?;
    if !is_standard(
        source,
        function,
        "drop",
        &["std::mem::drop", "core::mem::drop"],
    ) || !same_binding(source, one_argument(drop)?, guard)
    {
        return None;
    }
    Some([channel, borrow, drop])
}

#[cfg(test)]
mod tests {
    use super::super::super::test_support::count_rule;
    use super::super::WATCH;

    #[test]
    fn finds_send_before_drop_on_the_same_channel_only() {
        let source = r#"
use tokio::sync::watch::channel as watch;
fn bad() {
    let (tx, rx) = watch(0);
    let current = rx.borrow();
    tx.send(1).unwrap();
    drop(current);
}
fn fixed() {
    let (tx, rx) = watch(0);
    let current = rx.borrow();
    drop(current);
    tx.send(1).unwrap();
}
fn unknown() {
    let (tx, rx) = my_channel(0);
    let current = rx.borrow();
    tx.send(1).unwrap();
    drop(current);
}
"#;
        assert_eq!(count_rule(source, WATCH.id), 1);
    }
}
