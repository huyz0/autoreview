use autoreview_schema::Severity;
use tree_sitter::Node;

use super::basics::call_path;
use super::syntax::{
    arguments, attributes, borrowed_binding, children, is_comment, method_call, preceding,
    try_operand, Source,
};
use super::{Review, RustReviewRule};

pub(super) const RULE: RustReviewRule = RustReviewRule {
    id: "rust-child-wait-retains-piped-stdin",
    category: "correctness",
    severity: Severity::Medium,
    semantic: false,
    title: "Waiting for cat keeps its extracted stdin open",
    message: "This cat invocation reads from piped stdin until EOF. Child::wait cannot close the writer that was taken out of the Child. Drop the extracted writer before waiting.",
    reference: "https://doc.rust-lang.org/std/process/struct.Child.html#method.wait",
    cwe: None,
};

pub(super) fn check<'t>(review: &mut Review<'t, '_>, node: Node<'t>) {
    if !matches!(node.kind(), "let_declaration" | "expression_statement") {
        return;
    }
    if let Some((wait, proof)) = retains_stdin(&review.source, node) {
        review.report_related(&RULE, wait, &proof);
    }
}

fn retains_stdin<'t>(
    source: &Source<'t, '_>,
    waiting: Node<'t>,
) -> Option<(Node<'t>, [Node<'t>; 3])> {
    let expression = match waiting.kind() {
        "let_declaration" => waiting.child_by_field_name("value")?,
        "expression_statement" => waiting.named_child(0)?,
        _ => return None,
    };
    let wait = try_operand(expression)?;
    if call_path(source, wait).as_deref() != Some("std::process::Child::wait") {
        return None;
    }
    let child = borrowed_binding(source, arguments(wait).next()?, true)?;
    let input = preceding(waiting)?;
    if input.kind() != "let_declaration"
        || preceding(input)? != child
        || attributes(child).next().is_some()
    {
        return None;
    }
    let extract = input.child_by_field_name("value")?;
    if stdin_owner(source, extract)? != child {
        return None;
    }
    let drop_statement = std::iter::successors(waiting.next_named_sibling(), |node| {
        node.next_named_sibling()
    })
    .find(|node| !is_comment(*node))?;
    if drop_statement.kind() != "expression_statement" {
        return None;
    }
    let close = drop_statement.named_child(0)?;
    if !matches!(
        call_path(source, close).as_deref(),
        Some("std::mem::drop" | "core::mem::drop")
    ) || source.local_binding(arguments(close).next()?)? != input
    {
        return None;
    }
    let spawn = try_operand(child.child_by_field_name("value")?)?;
    let command = piped_cat(source, child, spawn)?;
    Some((wait, [command, extract, close]))
}

fn stdin_owner<'t>(source: &Source<'t, '_>, extract: Node<'t>) -> Option<Node<'t>> {
    let (take, unwrap) = method_call(extract)?;
    if source.text(unwrap) != "unwrap"
        || !matches!(
            call_path(source, take).as_deref(),
            Some("std::option::Option::take" | "core::option::Option::take")
        )
    {
        return None;
    }
    let borrow = arguments(take).next()?;
    if borrow.kind() != "reference_expression"
        || !children(borrow).any(|part| part.kind() == "mutable_specifier")
    {
        return None;
    }
    let field = borrow.child_by_field_name("value")?;
    if field.kind() != "field_expression"
        || source.text(field.child_by_field_name("field")?) != "stdin"
    {
        return None;
    }
    source.local_binding(field.child_by_field_name("value")?)
}

fn piped_cat<'t>(source: &Source<'t, '_>, child: Node<'t>, spawn: Node<'t>) -> Option<Node<'t>> {
    if call_path(source, spawn).as_deref() != Some("std::process::Command::spawn") {
        return None;
    }
    let command = borrowed_binding(source, arguments(spawn).next()?, true)?;
    let configured = preceding(child)?;
    if configured.kind() != "expression_statement"
        || preceding(configured)? != command
        || attributes(command).next().is_some()
    {
        return None;
    }
    let stdin = configured.named_child(0)?;
    if call_path(source, stdin).as_deref() != Some("std::process::Command::stdin") {
        return None;
    }
    let mut args = arguments(stdin);
    if borrowed_binding(source, args.next()?, true)? != command
        || call_path(source, args.next()?).as_deref() != Some("std::process::Stdio::piped")
    {
        return None;
    }
    let new = command.child_by_field_name("value")?;
    if call_path(source, new).as_deref() != Some("std::process::Command::new") {
        return None;
    }
    let executable = arguments(new).next()?;
    (executable.kind() == "string_literal"
        && matches!(source.text(executable), "\"/bin/cat\"" | "\"/usr/bin/cat\""))
    .then_some(new)
}

#[cfg(test)]
mod tests {
    use super::RULE;
    use crate::analyzers::rust_review::analyze_file;

    fn hits(source: &str) -> usize {
        analyze_file("src/lib.rs", source)
            .iter()
            .filter(|finding| finding.source.rule_id.as_deref() == Some(RULE.id))
            .count()
    }

    #[test]
    fn checks_known_eof_protocol_and_the_same_extracted_stdin() {
        let source = r#"
            use std::{io, process::{Child, Command as Process, Stdio}};
            pub fn run() -> io::Result<()> {
                let mut command = Process::new("/bin/cat");
                Process::stdin(&mut command, Stdio::piped());
                let mut child = Process::spawn(&mut command)?;
                let writer = std::option::Option::take(&mut child.stdin).unwrap();
                Child::wait(&mut child)?;
                std::mem::drop(writer);
                Ok(())
            }
        "#;
        assert_eq!(hits(source), 1);
        assert_eq!(
            hits(&source.replace(
                "Child::wait(&mut child)?;",
                "let status = Child::wait(&mut child)?;"
            )),
            1
        );
        for clean in [
            source.replace(
                "Child::wait(&mut child)?;\n                std::mem::drop(writer);",
                "std::mem::drop(writer);\n                Child::wait(&mut child)?;",
            ),
            source.replace("/bin/cat", "/bin/true"),
            source.replace("/bin/cat", "cat"),
            source.replace("Stdio::piped", "Stdio::null"),
            source.replace("drop(writer)", "drop(different)"),
            source.replace("wait(&mut child)", "wait(&mut different)"),
            source.replace("child.stdin", "unrelated.stdin"),
            source.replace(
                "let mut child",
                "Process::arg(&mut command, \"some-file\"); let mut child",
            ),
        ] {
            assert_eq!(hits(&clean), 0, "{clean}");
        }
    }
}
