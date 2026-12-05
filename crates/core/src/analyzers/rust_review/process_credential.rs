use autoreview_schema::Severity;
use tree_sitter::Node;

use super::basics::call_path;
use super::syntax::{
    arguments, attributes, borrowed_binding, children, preceding, try_operand, Source,
};
use super::{Review, RustReviewRule};

pub(super) const RULE: RustReviewRule = RustReviewRule {
    id: "rust-command-argument-exposes-credential",
    category: "security",
    severity: Severity::Medium,
    semantic: false,
    title: "Subprocess argument contains a credential",
    message: "This subprocess receives a credential in its argument list, which can be exposed by process inspection and logging. Use a secret input channel supported by the child.",
    reference: "https://doc.rust-lang.org/std/process/struct.Command.html#method.arg",
    cwe: Some("CWE-214"),
};

pub(super) fn check<'t>(review: &mut Review<'t, '_>, node: Node<'t>) {
    if !matches!(node.kind(), "let_declaration" | "expression_statement") {
        return;
    }
    if let Some((argument, proof)) = credential_argument(&review.source, node) {
        review.report_related(&RULE, argument, &proof);
    }
}

fn credential_argument<'t>(
    source: &Source<'t, '_>,
    statement: Node<'t>,
) -> Option<(Node<'t>, [Node<'t>; 2])> {
    let expression = if statement.kind() == "let_declaration" {
        statement.child_by_field_name("value")?
    } else {
        statement.named_child(0)?
    };
    let launch = try_operand(expression)?;
    if !matches!(
        call_path(source, launch).as_deref(),
        Some(
            "std::process::Command::spawn"
                | "std::process::Command::status"
                | "std::process::Command::output"
        )
    ) {
        return None;
    }

    let command = borrowed_binding(source, arguments(launch).next()?, true)?;
    let configured = preceding(statement)?;
    if configured.kind() != "expression_statement"
        || preceding(configured)? != command
        || attributes(command).next().is_some()
    {
        return None;
    }
    let append = configured.named_child(0)?;
    if call_path(source, append).as_deref() != Some("std::process::Command::arg") {
        return None;
    }
    let mut args = arguments(append);
    if borrowed_binding(source, args.next()?, true)? != command {
        return None;
    }
    let argument = args.next()?;
    let secret = source.local_binding(argument)?;
    if preceding(command)? != secret
        || call_path(source, command.child_by_field_name("value")?).as_deref()
            != Some("std::process::Command::new")
    {
        return None;
    }
    let read = credential_source(source, secret)?;
    Some((argument, [read, launch]))
}

pub(super) fn credential_source<'t>(
    source: &Source<'t, '_>,
    binding: Node<'t>,
) -> Option<Node<'t>> {
    if binding.kind() != "let_declaration"
        || attributes(binding).next().is_some()
        || children(binding).any(|part| part.kind() == "mutable_specifier")
    {
        return None;
    }
    let read = try_operand(binding.child_by_field_name("value")?)?;
    if call_path(source, read).as_deref() != Some("std::env::var") {
        return None;
    }
    let name = arguments(read).next()?;
    if name.kind() != "string_literal"
        || !matches!(
            source.text(name),
            "\"AWS_SECRET_ACCESS_KEY\""
                | "\"AWS_SESSION_TOKEN\""
                | "\"GITHUB_TOKEN\""
                | "\"GH_TOKEN\""
                | "\"OPENAI_API_KEY\""
        )
    {
        return None;
    }
    Some(read)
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
    fn follows_a_named_credential_to_the_same_launched_command() {
        let source = r#"
            use std::{env, process::Command};
            pub fn run(program: &str) -> Result<(), Box<dyn std::error::Error>> {
                let value = env::var("GH_TOKEN")?;
                let mut command = Command::new(program);
                Command::arg(&mut command, value);
                let _result = Command::output(&mut command)?;
                Ok(())
            }
        "#;
        assert_eq!(hits(source), 1);
        for clean in [
            source.replace("GH_TOKEN", "LOCALE"),
            source.replace("env::var", "custom::var"),
            source.replace(
                "arg(&mut command, value)",
                "arg(&mut command, \"--verbose\")",
            ),
            source.replace("output(&mut command)", "output(&mut other)"),
            source.replace("let _result = Command::output(&mut command)?;", ""),
            source.replace("let value =", "let mut value ="),
        ] {
            assert_eq!(hits(&clean), 0, "{clean}");
        }
    }
}
