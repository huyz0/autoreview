use autoreview_schema::Severity;
use tree_sitter::Node;

use super::basics::call_path;
use super::syntax::{
    arguments, attributes, children, direct_result_call, is_comment, method_call, Source,
};
use super::{Review, RustReviewRule};

pub(super) const RULE: RustReviewRule = RustReviewRule {
    id: "rust-process-launch-uses-unverified-executable-origin",
    category: "security",
    severity: Severity::Medium,
    semantic: false,
    title: "Rust process launch relies on an unverified executable path",
    message: "Use a trusted executable path or verify its identity before launching it. Process arguments and current_exe do not establish executable identity.",
    reference: "https://doc.rust-lang.org/std/env/fn.current_exe.html#security",
    cwe: Some("CWE-807"),
};

pub(super) fn check<'tree>(review: &mut Review<'tree, '_>, call: Node<'tree>) {
    let Some((mut builder, operation)) = method_call(call) else {
        return;
    };
    let source = &review.source;
    if !matches!(source.text(operation), "spawn" | "status" | "output")
        || arguments(call).next().is_some()
    {
        return;
    }
    while let Some((receiver, method)) = method_call(builder) {
        if !matches!(source.text(method), "arg" | "args") || arguments(builder).count() != 1 {
            return;
        }
        builder = receiver;
    }
    if call_path(source, builder).as_deref() != Some("std::process::Command::new") {
        return;
    }
    let mut operands = arguments(builder);
    let Some(program) = operands.next().filter(|_| operands.next().is_none()) else {
        return;
    };
    let program = unparenthesized(program);
    let value = if program.kind() == "identifier" {
        let Some(initializer) = immediately_used_initializer(source, program, call) else {
            return;
        };
        initializer
    } else {
        program
    };
    if let Some(origin) = origin(source, value) {
        review.report_related(&RULE, operation, &[origin]);
    }
}

fn origin<'tree>(source: &Source<'tree, '_>, value: Node<'tree>) -> Option<Node<'tree>> {
    let extracted = unparenthesized(direct_result_call(source, unparenthesized(value))?);
    if call_path(source, extracted).as_deref() == Some("std::env::current_exe")
        && arguments(extracted).next().is_none()
    {
        return Some(extracted);
    }
    let (iterator, method) = method_call(extracted)?;
    let mut operands = arguments(extracted);
    let first = match source.text(method) {
        "next" => operands.next().is_none(),
        "nth" => {
            operands.next().is_some_and(|node| source.text(node) == "0")
                && operands.next().is_none()
        }
        _ => false,
    };
    (first
        && matches!(
            call_path(source, iterator).as_deref(),
            Some("std::env::args" | "std::env::args_os")
        )
        && arguments(iterator).next().is_none())
    .then_some(iterator)
}

fn immediately_used_initializer<'tree>(
    source: &Source<'tree, '_>,
    program: Node<'tree>,
    launch: Node<'tree>,
) -> Option<Node<'tree>> {
    let declaration = source.local_binding(program)?;
    let block = declaration.parent().filter(|node| node.kind() == "block")?;
    if attributes(declaration).next().is_some()
        || children(declaration).any(|node| node.kind() == "mutable_specifier")
    {
        return None;
    }
    let mut statement = launch;
    let mut parent = statement.parent()?;
    while parent != block {
        if !matches!(
            parent.kind(),
            "parenthesized_expression"
                | "try_expression"
                | "return_expression"
                | "expression_statement"
        ) && !(parent.kind() == "let_declaration"
            && parent.child_by_field_name("value") == Some(statement))
        {
            return None;
        }
        statement = parent;
        parent = statement.parent()?;
    }
    let preceding = std::iter::successors(statement.prev_named_sibling(), |node| {
        node.prev_named_sibling()
    })
    .find(|node| !is_comment(*node))?;
    (preceding == declaration)
        .then(|| declaration.child_by_field_name("value"))
        .flatten()
}

fn unparenthesized(mut node: Node<'_>) -> Node<'_> {
    while node.kind() == "parenthesized_expression" {
        let Some(inner) = children(node).find(|node| !is_comment(*node)) else {
            break;
        };
        node = inner;
    }
    node
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn executable_origin_requires_bound_argv_zero_or_current_exe_at_launch() {
        let source = r#"
use std::env::{args, args_os, current_exe as active_executable};
use std::process::Command as Process;

fn from_executable() -> std::io::Result<()> {
    let path = active_executable()?;
    Process::new(path).arg("--version").status()?;
    Ok(())
}

fn from_os_args() -> std::io::Result<()> {
    Process::new(args_os().next().expect("program name")).status()?;
    Ok(())
}

fn from_utf8_args() -> std::io::Result<()> {
    Process::new(args().nth(0).unwrap()).output()?;
    Ok(())
}

fn display_only() {
    println!("{:?}", active_executable());
}

fn validated() -> std::io::Result<()> {
    let path = active_executable()?;
    if is_verified(&path) {
        Process::new(path).status()?;
    }
    Ok(())
}

fn no_launch() {
    let _builder = Process::new(args_os().next().unwrap());
}

fn different_position() -> std::io::Result<()> {
    Process::new(args_os().nth(1).expect("command")).status()?;
    Ok(())
}

fn local_names(args_os: impl Fn() -> std::vec::IntoIter<String>) -> std::io::Result<()> {
    Process::new(args_os().next().unwrap()).status()?;
    Ok(())
}
"#;
        let found: Vec<_> = super::super::analyze_file("src/main.rs", source)
            .into_iter()
            .filter(|finding| finding.source.rule_id.as_deref() == Some(RULE.id))
            .map(|finding| {
                let origin = finding.related_locations.unwrap();
                assert_eq!(origin.len(), 1);
                (
                    finding.location.range.start_line,
                    origin[0].range.start_line,
                )
            })
            .collect();
        assert_eq!(found, [(7, 6), (12, 12), (17, 17)]);
    }
}
