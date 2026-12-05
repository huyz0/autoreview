mod mpsc;
mod runtime;
mod watch;

use autoreview_schema::Severity;
use tree_sitter::Node;

use super::async_shutdown::await_operand;
use super::basics::call_path;
use super::syntax::{
    arguments, attributes, descendants, direct_block_statement, following, method_call, preceding,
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

pub(super) const WATCH: RustReviewRule = RustReviewRule {
    id: "rust-tokio-watch-send-holds-own-borrow",
    category: "correctness",
    severity: Severity::Medium,
    semantic: false,
    title: "Tokio watch send waits for its own read guard",
    message: "The receiver borrow still holds the read lock for this watch channel. Sending on its paired sender needs the write lock, but this task drops the read guard only after the send. End the borrow before sending.",
    reference: "https://docs.rs/tokio/latest/tokio/sync/watch/struct.Receiver.html#method.borrow",
    cwe: None,
};

pub(super) const SEMAPHORE: RustReviewRule = RustReviewRule {
    id: "rust-tokio-private-semaphore-acquisition-exceeds-capacity",
    category: "correctness",
    severity: Severity::Medium,
    semantic: false,
    title: "Tokio semaphore acquisition exceeds its private capacity",
    message: "This fresh semaphore has fewer permits than the acquisition requests. The semaphore is still private and the wait can never finish. Use a smaller request or capacity that can satisfy it.",
    reference: "https://docs.rs/tokio/latest/tokio/sync/struct.Semaphore.html#method.acquire_many",
    cwe: None,
};

pub(super) const NESTED_RUNTIME: RustReviewRule = RustReviewRule {
    id: "rust-tokio-runtime-block-on-reenters-active-runtime",
    category: "correctness",
    severity: Severity::Medium,
    semantic: false,
    title: "Tokio block_on starts inside an active Tokio runtime",
    message: "The outer runtime is already driving this async block. Starting another Runtime::block_on on the same thread panics. Await the nested operation on the current runtime.",
    reference: "https://docs.rs/tokio/latest/tokio/runtime/struct.Runtime.html#method.block_on",
    cwe: None,
};

pub(super) fn subcategories(id: &str) -> Option<&'static [&'static str]> {
    Some(match id {
        "rust-tokio-task-tracker-waits-before-close" => &["concurrency.task-lifecycle"],
        "rust-tokio-mpsc-drain-waits-on-local-permit"
        | "rust-tokio-watch-send-holds-own-borrow" => &["concurrency.channel-lifecycle"],
        "rust-tokio-interval-restarts-before-delayed-tick"
        | "rust-tokio-private-semaphore-acquisition-exceeds-capacity"
        | "rust-tokio-runtime-block-on-reenters-active-runtime" => &["concurrency.scheduling"],
        _ => return None,
    })
}

pub(super) fn check<'t>(review: &mut Review<'t, '_>, node: Node<'t>) {
    runtime::check(review, node);
    match node.kind() {
        "await_expression" => {
            if let Some(related) = interval_tick(&review.source, node) {
                review.report_related(&INTERVAL, node, &related);
            }
            if let Some(related) = tracker_wait(&review.source, node) {
                review.report_related(&TRACKER, node, &related);
            }
        }
        "while_expression" => {
            if let Some((receive, related)) = mpsc::drain_with_permit(&review.source, node) {
                review.report_related(&DRAIN, receive, &related);
            }
        }
        "try_expression" => {
            if let Some((write, related)) = dropped_buffer(&review.source, node) {
                review.report_related(&BUFFER, write, &related);
            }
        }
        "call_expression" => {
            if let Some(related) = watch::held_watch_borrow(&review.source, node) {
                review.report_related(&WATCH, node, &related);
            }
        }
        _ => {}
    }
}

fn interval_tick<'t>(source: &Source<'t, '_>, tick: Node<'t>) -> Option<[Node<'t>; 2]> {
    let statement = direct_block_statement(tick)?;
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
    let statement = direct_block_statement(wait)?;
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

fn dropped_buffer<'t>(
    source: &Source<'t, '_>,
    checked: Node<'t>,
) -> Option<(Node<'t>, [Node<'t>; 2])> {
    let statement = direct_block_statement(checked)?;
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

fn same_binding<'t>(source: &Source<'t, '_>, use_: Node<'t>, binding: Node<'t>) -> bool {
    use_.kind() == "identifier" && source.local_binding(use_) == Some(binding)
}

fn initializer(node: Node<'_>) -> Option<Node<'_>> {
    (node.kind() == "let_declaration" && attributes(node).next().is_none())
        .then(|| node.child_by_field_name("value"))
        .flatten()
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
    fn fresh_semaphore_cannot_satisfy_a_larger_acquisition() {
        let source = r#"
use tokio::sync::Semaphore;
async fn oversubscribed() {
    let permits = Semaphore::new(1);
    let _permit = permits.acquire_many(2).await.unwrap();
}
async fn within_capacity() {
    let permits = Semaphore::new(2);
    let _permit = permits.acquire_many(2).await.unwrap();
}
async fn supplies_more() {
    let permits = Semaphore::new(1);
    permits.add_permits(1);
    let _permit = permits.acquire_many(2).await.unwrap();
}
async fn unresolved() {
    let permits = FakeSemaphore::new(1);
    let _permit = permits.acquire_many(2).await.unwrap();
}
"#;
        assert_eq!(count_rule(source, SEMAPHORE.id), 1);
    }

    #[test]
    fn block_on_is_nested_only_inside_a_proven_tokio_runtime() {
        let source = r#"
use tokio::runtime::Runtime;
fn reentered() {
    let outer = Runtime::new().unwrap();
    let nested = Runtime::new().unwrap();
    outer.block_on(async { nested.block_on(async { 1 }) });
}
fn awaited() {
    let outer = Runtime::new().unwrap();
    outer.block_on(async { async { 1 }.await });
}
fn unresolved() {
    let outer = LocalRuntime::new().unwrap();
    let nested = Runtime::new().unwrap();
    outer.block_on(async { nested.block_on(async { 1 }) });
}
"#;
        assert_eq!(count_rule(source, NESTED_RUNTIME.id), 1);
    }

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
