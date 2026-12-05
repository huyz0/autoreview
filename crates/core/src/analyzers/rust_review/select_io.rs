use autoreview_schema::Severity;
use tree_sitter::Node;

use super::syntax::{ancestors, children, is_comment, Source};
use super::{Review, RustReviewRule};

pub(super) const RULE: RustReviewRule = RustReviewRule {
    id: "rust-tokio-select-restarts-read-exact",
    category: "correctness",
    severity: Severity::Medium,
    semantic: true,
    title: "Tokio select loop can restart a partially completed read",
    message: "A competing branch can drop this read_exact future after it consumes bytes. Retain a pinned read across iterations or read into a buffer that tracks progress.",
    reference: "https://docs.rs/tokio/latest/tokio/macro.select.html#cancellation-safety",
    cwe: None,
};

pub(super) const WRITE: RustReviewRule = RustReviewRule {
    id: "rust-tokio-select-restarts-write-all",
    category: "correctness",
    severity: Severity::Medium,
    semantic: false,
    title: "Tokio select loop can repeat partially written bytes",
    message: "A competing arm can continue the loop after write_all has written part of the buffer. Retain the pending future or track and resume from the number of bytes already written.",
    reference: "https://docs.rs/tokio/latest/tokio/macro.select.html#cancellation-safety",
    cwe: None,
};

pub(super) const EAGER_SPAWN: RustReviewRule = RustReviewRule {
    id: "rust-tokio-select-disabled-branch-spawns-task",
    category: "correctness",
    severity: Severity::Medium,
    semantic: false,
    title: "A disabled Tokio select branch still spawns a task",
    message: "select evaluates this branch expression even when the guard is false. Move task creation into the body of an async block to defer it until the branch is polled.",
    reference: "https://docs.rs/tokio/latest/tokio/macro.select.html#lifecycle",
    cwe: None,
};

pub(super) fn check<'t>(review: &mut Review<'t, '_>, node: Node<'t>) {
    let Some(tree) = select_tokens(&review.source, node) else {
        return;
    };
    let tokens = tokens(tree);
    for (spawn, guard) in disabled_spawns(&review.source, &tokens) {
        review.report_related(&EAGER_SPAWN, spawn, &[guard]);
    }
    let Some(loop_node) = containing_loop(node) else {
        return;
    };
    for method in read_exact_arms(&review.source, &tokens) {
        review.report_related(&RULE, method, &[loop_node]);
    }
    if loop_node.kind() == "loop_expression" {
        for (write, continued) in restarted_writes(&review.source, &tokens) {
            review.report_related(&WRITE, write, &[loop_node, continued]);
        }
    }
}

fn select_tokens<'t>(source: &Source<'t, '_>, node: Node<'t>) -> Option<Node<'t>> {
    if node.kind() != "macro_invocation" {
        return None;
    }
    let mac = node.child_by_field_name("macro")?;
    if source.external_path(mac).as_deref() != Some("tokio::select") {
        return None;
    }
    children(node).find(|child| child.kind() == "token_tree")
}

fn tokens(tree: Node<'_>) -> Vec<Node<'_>> {
    let mut cursor = tree.walk();
    tree.children(&mut cursor)
        .filter(|child| !is_comment(*child))
        .collect()
}

fn read_exact_arms<'t>(source: &Source<'t, '_>, tokens: &[Node<'t>]) -> Vec<Node<'t>> {
    if tokens.iter().filter(|token| token.kind() == "=>").count() < 2 {
        return Vec::new();
    }
    tokens
        .windows(6)
        .filter_map(|arm| read_exact_arm(source, arm))
        .collect()
}

fn disabled_spawns<'t>(source: &Source<'t, '_>, tokens: &[Node<'t>]) -> Vec<(Node<'t>, Node<'t>)> {
    tokens
        .iter()
        .enumerate()
        .filter_map(|(index, part)| {
            if part.kind() != "=" {
                return None;
            }
            let branch = tokens.get(index + 1..)?;
            let end = branch.iter().position(|part| part.kind() == "token_tree")?;
            let [arguments, comma, condition, guard, arrow, ..] = branch.get(end..)? else {
                return None;
            };
            if arguments.child(0)?.kind() != "("
                || comma.kind() != ","
                || condition.kind() != "if"
                || source.text(*guard) != "false"
                || arrow.kind() != "=>"
            {
                return None;
            }
            let path = &branch[..end];
            matches!(
                source.token_path(path).as_deref(),
                Some("tokio::spawn" | "tokio::task::spawn")
            )
            .then_some((*path.last()?, *guard))
        })
        .collect()
}

fn restarted_writes<'t>(source: &Source<'t, '_>, tokens: &[Node<'t>]) -> Vec<(Node<'t>, Node<'t>)> {
    let Some(continued) = continuation(source, tokens) else {
        return Vec::new();
    };
    tokens
        .windows(7)
        .filter_map(|arm| {
            let [equals, writer, dot, method, arguments, arrow, body] = arm else {
                return None;
            };
            if equals.kind() != "="
                || writer.kind() != "identifier"
                || dot.kind() != "."
                || source.text(*method) != "write_all"
                || arguments.kind() != "token_tree"
                || arrow.kind() != "=>"
                || !known_writer(source, *writer)
                || !source.visible_import(*writer, "tokio::io::AsyncWriteExt")
                || !stable_write_input(source, *arguments)
                || continued == *body
            {
                return None;
            }
            Some((*method, continued))
        })
        .collect()
}

fn continuation<'t>(source: &Source<'t, '_>, branch_tokens: &[Node<'t>]) -> Option<Node<'t>> {
    branch_tokens.iter().enumerate().find_map(|(index, part)| {
        if part.kind() != "=" {
            return None;
        }
        let branch = branch_tokens.get(index + 1..)?;
        let end = branch.iter().position(|part| part.kind() == "token_tree")?;
        let [args, arrow, body, ..] = branch.get(end..)? else {
            return None;
        };
        if args.child(0)?.kind() != "("
            || arrow.kind() != "=>"
            || !matches!(
                source.token_path(&branch[..end]).as_deref(),
                Some("tokio::time::sleep" | "tokio::task::yield_now")
            )
        {
            return None;
        }
        let body_tokens = tokens(*body);
        let kinds: Vec<_> = body_tokens.iter().map(Node::kind).collect();
        (body.kind() == "continue"
            || matches!(
                kinds.as_slice(),
                ["{", "continue", ";", "}"] | ["{", "continue", "}"]
            ))
        .then_some(*body)
    })
}

fn stable_write_input<'t>(source: &Source<'t, '_>, arguments: Node<'t>) -> bool {
    let args = tokens(arguments);
    let [open, value, close] = args.as_slice() else {
        return false;
    };
    if open.kind() != "(" || close.kind() != ")" {
        return false;
    }
    let Some(declaration) = source.declaration(*value) else {
        return false;
    };
    if declaration.kind() != "parameter"
        || children(declaration).any(|part| part.kind() == "mutable_specifier")
    {
        return false;
    }
    let Some(reference) = declaration.child_by_field_name("type") else {
        return false;
    };
    reference.kind() == "reference_type"
        && reference.child_by_field_name("type").is_some_and(|slice| {
            slice.kind() == "array_type"
                && slice.child_by_field_name("length").is_none()
                && slice
                    .child_by_field_name("element")
                    .is_some_and(|ty| source.unshadowed_primitive(ty, "u8"))
        })
        && !children(reference).any(|part| part.kind() == "mutable_specifier")
}

fn read_exact_arm<'t>(source: &Source<'t, '_>, arm: &[Node<'t>]) -> Option<Node<'t>> {
    let [equals, reader, dot, method, arguments, arrow] = arm else {
        return None;
    };
    (equals.kind() == "="
        && reader.kind() == "identifier"
        && dot.kind() == "."
        && source.text(*method) == "read_exact"
        && arguments.kind() == "token_tree"
        && arrow.kind() == "=>"
        && known_reader(source, *reader))
    .then_some(*method)
}

fn containing_loop(node: Node<'_>) -> Option<Node<'_>> {
    ancestors(node)
        .find(|parent| {
            matches!(
                parent.kind(),
                "loop_expression"
                    | "while_expression"
                    | "for_expression"
                    | "function_item"
                    | "closure_expression"
                    | "async_block"
            )
        })
        .filter(|parent| {
            matches!(
                parent.kind(),
                "loop_expression" | "while_expression" | "for_expression"
            )
        })
}

fn known_reader<'t>(source: &Source<'t, '_>, reader: Node<'t>) -> bool {
    matches!(
        io_type(source, reader).as_deref(),
        Some(
            "tokio::net::TcpStream"
                | "tokio::net::UnixStream"
                | "tokio::fs::File"
                | "tokio::io::DuplexStream"
                | "tokio::io::BufReader"
                | "tokio::io::BufStream"
        )
    )
}

fn known_writer<'t>(source: &Source<'t, '_>, writer: Node<'t>) -> bool {
    matches!(
        io_type(source, writer).as_deref(),
        Some(
            "tokio::net::TcpStream"
                | "tokio::net::UnixStream"
                | "tokio::fs::File"
                | "tokio::io::DuplexStream"
                | "tokio::io::BufWriter"
                | "tokio::io::BufStream"
        )
    )
}

fn io_type<'t>(source: &Source<'t, '_>, binding: Node<'t>) -> Option<String> {
    let mut ty = source.declaration(binding)?.child_by_field_name("type")?;
    while matches!(ty.kind(), "reference_type" | "generic_type") {
        ty = ty.child_by_field_name("type")?;
    }
    source.external_path(ty)
}

#[cfg(test)]
mod tests {
    use super::super::analyze_file;

    #[test]
    fn flags_direct_reads_but_allows_retained_futures_and_read() {
        let source = r#"
use tokio::{select as race, io::AsyncReadExt, net::TcpStream};

async fn restarted(mut stream: TcpStream, buf: &mut [u8]) {
    loop {
        race! {
            result = stream.read_exact(buf) => { handle(result); }
            _ = tick() => { continue; }
        }
    }
}

async fn retained(mut stream: TcpStream, buf: &mut [u8]) {
    let read = stream.read_exact(buf);
    tokio::pin!(read);
    loop {
        tokio::select! {
            _ = &mut read => { break; }
            _ = tick() => {}
        }
    }
}

async fn safe(mut stream: TcpStream, buf: &mut [u8]) {
    loop {
        tokio::select! {
            _ = stream.read(buf) => {}
            _ = tick() => {}
        }
    }
}

async fn unrelated(mut reader: Reader, buf: &mut [u8]) {
    loop {
        race! {
            _ = reader.read_exact(buf) => {}
            _ = tick() => {}
        }
    }
}
"#;
        let found = analyze_file("read.rs", source);
        assert_eq!(found.len(), 1, "{found:#?}");
        assert_eq!(found[0].source.rule_id.as_deref(), Some(super::RULE.id));
        assert_eq!(found[0].location.snippet, "read_exact");
    }
}

#[cfg(test)]
mod lifecycle_tests {
    use super::super::test_support::count_rule;

    #[test]
    fn disabled_branch_evaluates_qualified_and_aliased_spawn() {
        let source = r#"
use tokio::spawn as launch;
async fn check() {
    tokio::select! { _ = launch(work()), if false => {}, _ = other() => {} }
    tokio::select! { _ = tokio::task::spawn(work()), if false => {}, _ = other() => {} }
    tokio::select! { _ = async { launch(work()); }, if false => {}, _ = other() => {} }
    tokio::select! { _ = launch(work()), if enabled => {}, _ = other() => {} }
    tokio::select! { _ = local::spawn(work()), if false => {}, _ = other() => {} }
}
"#;
        assert_eq!(count_rule(source, super::EAGER_SPAWN.id), 2);
    }

    #[test]
    fn only_a_competing_back_edge_restarts_the_write() {
        let source = r#"
use tokio::{io::{AsyncWriteExt, DuplexStream}, task::yield_now};
async fn restarted(mut stream: DuplexStream, data: &[u8]) {
    loop {
        tokio::select! {
            _ = stream.write_all(data) => { break; }
            _ = yield_now() => { continue; }
        }
    }
}
async fn retained(mut stream: DuplexStream, data: &[u8]) {
    let write = stream.write_all(data);
    tokio::pin!(write);
    loop {
        tokio::select! {
            _ = &mut write => { break; }
            _ = yield_now() => { continue; }
        }
    }
}
async fn exits(mut stream: DuplexStream, data: &[u8]) {
    loop {
        tokio::select! {
            _ = stream.write_all(data) => { break; }
            _ = yield_now() => { break; }
        }
    }
}
"#;
        assert_eq!(count_rule(source, super::WRITE.id), 1);
    }
}
