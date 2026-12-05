use autoreview_schema::Severity;
use tree_sitter::Node;

use super::async_shutdown::await_operand;
use super::basics::call_path;
use super::syntax::{
    arguments, attributes, children, descendants, following, is_standard, method_call, preceding,
    try_operand, unit_success, Source,
};
use super::{Review, RustReviewRule};

pub(super) const INTERVAL: RustReviewRule = RustReviewRule {
    id: "rust-tokio-interval-restarts-before-delayed-tick",
    category: "correctness",
    severity: Severity::Medium,
    semantic: false,
    title: "Recreating a Tokio interval makes its only tick immediate",
    message: "Each iteration creates a new interval and only awaits its immediate first tick. Retain the interval across iterations or use a sleep for a delay between operations.",
    reference: "https://docs.rs/tokio/latest/tokio/time/fn.interval.html",
    cwe: None,
};

pub(super) const TRACKER: RustReviewRule = RustReviewRule {
    id: "rust-tokio-task-tracker-waits-before-close",
    category: "correctness",
    severity: Severity::Medium,
    semantic: false,
    title: "Waiting on a fresh open TaskTracker cannot finish",
    message: "This local tracker has no other closer. Waiting requires closure even after all tracked tasks have exited. Close this tracker before awaiting it.",
    reference: "https://docs.rs/tokio-util/latest/tokio_util/task/task_tracker/struct.TaskTracker.html#method.wait",
    cwe: None,
};

pub(super) const DRAIN: RustReviewRule = RustReviewRule {
    id: "rust-tokio-mpsc-drain-waits-on-local-permit",
    category: "correctness",
    severity: Severity::Medium,
    semantic: false,
    title: "Tokio channel drain waits for a permit this task still holds",
    message: "Closing the receiver does not release this permit. The empty receive waits for it, but the same task only drops it after the drain. Release the permit before draining.",
    reference: "https://docs.rs/tokio/latest/tokio/sync/mpsc/struct.Receiver.html#method.close",
    cwe: None,
};

pub(super) const BUFFER: RustReviewRule = RustReviewRule {
    id: "rust-tokio-buffered-writer-drops-pending-output",
    category: "correctness",
    severity: Severity::Medium,
    semantic: false,
    title: "Tokio BufWriter is dropped with a buffered write",
    message: "This successful write fits in the fresh buffer, and the function returns success while dropping the writer. Flush or shut down the same writer and propagate any error.",
    reference: "https://docs.rs/tokio/latest/tokio/io/struct.BufWriter.html",
    cwe: None,
};

pub(super) fn check<'t>(review: &mut Review<'t, '_>, node: Node<'t>) {
    let source = &review.source;
    match node.kind() {
        "await_expression" => {
            if let Some(related) = interval_tick(source, node) {
                review.report_related(&INTERVAL, node, &related);
            }
            if let Some(related) = tracker_wait(&review.source, node) {
                review.report_related(&TRACKER, node, &related);
            }
        }
        "while_expression" => {
            if let Some((receive, related)) = drain_with_permit(source, node) {
                review.report_related(&DRAIN, receive, &related);
            }
        }
        "try_expression" => {
            if let Some((write, related)) = dropped_buffer(source, node) {
                review.report_related(&BUFFER, write, &related);
            }
        }
        _ => {}
    }
}

fn interval_tick<'t>(source: &Source<'t, '_>, tick: Node<'t>) -> Option<[Node<'t>; 2]> {
    let statement = statement_owner(tick)?;
    let binding = preceding(statement)?;
    let call = initializer(binding)?;
    let (receiver, name) = method_call(await_operand(tick)?)?;
    let loop_node = statement.parent()?.parent()?;
    if !matches!(
        loop_node.kind(),
        "loop_expression" | "while_expression" | "for_expression"
    ) || !same_binding(source, receiver, binding)
        || source.text(name) != "tick"
        || arguments(await_operand(tick)?).next().is_some()
        || call_path(source, call).as_deref() != Some("tokio::time::interval")
    {
        return None;
    }
    let duration = arguments(call).next()?;
    if !positive_duration(source, duration) {
        return None;
    }
    let spelling = source.text(receiver);
    let body = statement.parent()?;
    // A second tick, transfer, or hidden macro use can provide real pacing.
    let later_use = descendants(body)
        .filter(|part| part.start_byte() >= statement.end_byte())
        .any(|part| match part.kind() {
            "identifier" => source.text(part) == spelling,
            "macro_invocation" => source.text(part).contains(spelling),
            _ => false,
        });
    (!later_use).then_some([loop_node, call])
}

fn positive_duration(source: &Source<'_, '_>, call: Node<'_>) -> bool {
    let Some(path) = call_path(source, call) else {
        return false;
    };
    let Some((owner, name)) = path.rsplit_once("::") else {
        return false;
    };
    matches!(
        owner,
        "std::time::Duration" | "core::time::Duration" | "tokio::time::Duration"
    ) && matches!(
        name,
        "from_secs" | "from_millis" | "from_micros" | "from_nanos"
    ) && one_argument(call)
        .and_then(|value| decimal(source, value))
        .is_some_and(|value| value > 0)
}

fn tracker_wait<'t>(source: &Source<'t, '_>, wait: Node<'t>) -> Option<[Node<'t>; 1]> {
    let statement = statement_owner(wait)?;
    let call = await_operand(wait)?;
    let (receiver, name) = method_call(call)?;
    if source.text(name) != "wait" || arguments(call).next().is_some() {
        return None;
    }
    let tracker = source.local_binding(receiver)?;
    let init = initializer(tracker)?;
    if call_path(source, init).as_deref() != Some("tokio_util::task::TaskTracker::new") {
        return None;
    }
    let mut previous = preceding(statement)?;
    while previous != tracker {
        let call = statement_expression(previous)?;
        let (owner, method) = method_call(call)?;
        let task = one_argument(call)?;
        if source.text(method) != "spawn"
            || !same_binding(source, owner, tracker)
            || task.kind() != "async_block"
            || source.text(task).contains(source.text(receiver))
        {
            return None;
        }
        previous = preceding(previous)?;
    }
    Some([init])
}

fn drain_with_permit<'t>(
    source: &Source<'t, '_>,
    drain: Node<'t>,
) -> Option<(Node<'t>, [Node<'t>; 4])> {
    let statement = statement_owner(drain)?;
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

fn pair_names(pair: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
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

fn tuple_receiver<'t>(
    source: &Source<'t, '_>,
    actual: Node<'t>,
    expected: Node<'t>,
    pair: Node<'t>,
) -> bool {
    actual.kind() == "identifier"
        && source.text(actual) == source.text(expected)
        && source.pattern_declaration(actual) == Some(pair)
}

fn dropped_buffer<'t>(
    source: &Source<'t, '_>,
    checked: Node<'t>,
) -> Option<(Node<'t>, [Node<'t>; 2])> {
    let statement = statement_owner(checked)?;
    let block = statement.parent()?;
    let function = block.parent()?;
    if function.kind() != "function_item" || function.child_by_field_name("body")? != block {
        return None;
    }
    let local = preceding(statement)?;
    let writer = initializer(local)?;
    if call_path(source, writer).as_deref() != Some("tokio::io::BufWriter::with_capacity") {
        return None;
    }
    let write = await_operand(try_operand(checked)?)?;
    let payload = buffered_payload(source, write, local)?;
    let capacity = decimal(source, arguments(writer).next()?)?;
    if !literal_fits(source, payload, capacity) {
        return None;
    }
    let success = following(statement)?;
    if following(success).is_some() || !unit_success(source, success) {
        return None;
    }
    Some((write, [writer, success]))
}

fn buffered_payload<'t>(
    source: &Source<'t, '_>,
    write: Node<'t>,
    writer: Node<'t>,
) -> Option<Node<'t>> {
    if let Some((owner, method)) = method_call(write) {
        if source.text(method) == "write_all"
            && same_binding(source, owner, writer)
            && source.visible_import(owner, "tokio::io::AsyncWriteExt")
        {
            return one_argument(write);
        }
        return None;
    }
    if call_path(source, write).as_deref() != Some("tokio::io::AsyncWriteExt::write_all") {
        return None;
    }
    let mut args = arguments(write);
    let borrowed = args.next()?;
    let payload = args.next()?;
    (super::syntax::borrowed_binding(source, borrowed, true)? == writer && args.next().is_none())
        .then_some(payload)
}

fn literal_fits(source: &Source<'_, '_>, payload: Node<'_>, capacity: u128) -> bool {
    let Some(bytes) = source
        .text(payload)
        .strip_prefix("b\"")
        .and_then(|text| text.strip_suffix('"'))
    else {
        return false;
    };
    !bytes.is_empty() && !bytes.contains(['\\', '\n', '\r']) && (bytes.len() as u128) < capacity
}

fn decimal(source: &Source<'_, '_>, value: Node<'_>) -> Option<u128> {
    (value.kind() == "integer_literal")
        .then(|| source.text(value).replace('_', "").parse().ok())
        .flatten()
}

fn one_argument(call: Node<'_>) -> Option<Node<'_>> {
    let mut args = arguments(call);
    let arg = args.next()?;
    args.next().is_none().then_some(arg)
}

fn receiver_method<'t>(source: &Source<'t, '_>, call: Node<'t>, name: &str) -> Option<Node<'t>> {
    let (receiver, method) = method_call(call)?;
    (source.text(method) == name && arguments(call).next().is_none()).then_some(receiver)
}

fn same_binding<'t>(source: &Source<'t, '_>, use_: Node<'t>, binding: Node<'t>) -> bool {
    use_.kind() == "identifier" && source.local_binding(use_) == Some(binding)
}

fn initializer(node: Node<'_>) -> Option<Node<'_>> {
    (node.kind() == "let_declaration" && attributes(node).next().is_none())
        .then(|| node.child_by_field_name("value"))
        .flatten()
}

fn statement_owner(expression: Node<'_>) -> Option<Node<'_>> {
    let parent = expression.parent()?;
    let statement = if parent.kind() == "expression_statement" {
        parent
    } else {
        expression
    };
    (statement.parent()?.kind() == "block" && attributes(statement).next().is_none())
        .then_some(statement)
}

fn statement_expression(statement: Node<'_>) -> Option<Node<'_>> {
    (statement.kind() == "expression_statement" && attributes(statement).next().is_none())
        .then(|| statement.named_child(0))
        .flatten()
}

#[cfg(test)]
mod tests {
    use super::super::test_support::count_rule;
    use super::*;

    #[test]
    fn interval_must_be_fresh_and_have_only_one_tick() {
        let source = r#"
use std::time::Duration;
use tokio::time::interval as timer;
async fn paced() {
    loop {
        let mut clock = timer(Duration::from_millis(5));
        clock.tick().await;
        work().await;
    }
}
async fn retained() {
    let mut clock = timer(Duration::from_millis(5));
    loop { clock.tick().await; work().await; }
}
async fn delayed_tick() {
    loop {
        let mut clock = timer(Duration::from_millis(5));
        clock.tick().await;
        clock.tick().await;
    }
}
async fn foreign() {
    mod timer { pub fn interval(_: std::time::Duration) -> Clock { todo!() } }
    loop {
        let mut clock = timer::interval(Duration::from_millis(5));
        clock.tick().await;
    }
}
"#;
        assert_eq!(count_rule(source, INTERVAL.id), 1);
    }

    #[test]
    fn tracker_must_be_open_and_locally_owned() {
        let source = r#"
use tokio_util::task::TaskTracker;
async fn waits() {
    let tracker = TaskTracker::new();
    tracker.spawn(async { do_work().await });
    tracker.wait().await;
}
async fn closed() {
    let tracker = TaskTracker::new();
    tracker.close();
    tracker.wait().await;
}
async fn escaped() {
    let tracker = TaskTracker::new();
    enqueue_shutdown(tracker.clone()).await;
    tracker.wait().await;
}
"#;
        assert_eq!(count_rule(source, TRACKER.id), 1);
    }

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

    #[test]
    fn fresh_buffer_drops_a_provably_buffered_write() {
        let source = r#"
use tokio::io::{AsyncWriteExt, BufWriter};
async fn loses_output(output: tokio::fs::File) -> std::io::Result<()> {
    let mut writer = BufWriter::with_capacity(64, output);
    AsyncWriteExt::write_all(&mut writer, b"data").await?;
    Ok(())
}
async fn direct_write(output: tokio::fs::File) -> std::io::Result<()> {
    let mut writer = BufWriter::with_capacity(4, output);
    AsyncWriteExt::write_all(&mut writer, b"data").await?;
    Ok(())
}
async fn flushes(output: tokio::fs::File) -> std::io::Result<()> {
    let mut writer = BufWriter::with_capacity(64, output);
    AsyncWriteExt::write_all(&mut writer, b"data").await?;
    writer.flush().await?;
    Ok(())
}
"#;
        assert_eq!(count_rule(source, BUFFER.id), 1);
    }
}
