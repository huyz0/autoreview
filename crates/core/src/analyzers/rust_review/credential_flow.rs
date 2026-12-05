use autoreview_schema::Severity;
use tree_sitter::Node;

use super::basics::call_path;
use super::process_credential::credential_source;
use super::syntax::{
    arguments, attributes, borrowed_binding, children, is_comment, preceding, try_operand, Source,
};
use super::{Review, RustReviewRule};

pub(super) const PANIC_CONTENTS: RustReviewRule = RustReviewRule {
    id: "rust-panic-discloses-service-account-token",
    category: "security",
    severity: Severity::High,
    semantic: false,
    title: "Panic message includes the service-account token",
    message: "The panic message formats the contents of the Kubernetes service-account token file. Report the error with an opaque identifier or a redacted value.",
    reference: "https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/",
    cwe: Some("CWE-209"),
};

pub(super) const COMPARE: RustReviewRule = RustReviewRule {
    id: "rust-credential-verdict-uses-byte-equality",
    category: "security",
    severity: Severity::Medium,
    semantic: false,
    title: "Credential verdict uses ordinary byte equality",
    message: "This function returns ordinary equality between a credential and caller-supplied bytes. Use a constant-time comparison or an approved verifier for the authentication decision.",
    reference: "https://cwe.mitre.org/data/definitions/208.html",
    cwe: Some("CWE-208"),
};

pub(super) const REINTRODUCED_ENV: RustReviewRule = RustReviewRule {
    id: "rust-command-reintroduces-removed-credential-env",
    category: "security",
    severity: Severity::Medium,
    semantic: false,
    title: "Subprocess receives a credential explicitly removed from its environment",
    message: "This command removes a credential variable and then restores its original environment value before launch. Keep the removal effective or supply only the environment the child is authorized to receive.",
    reference: "https://doc.rust-lang.org/std/process/struct.Command.html#method.env_remove",
    cwe: Some("CWE-200"),
};

pub(super) fn check<'t>(review: &mut Review<'t, '_>, node: Node<'t>) {
    if node.kind() == "macro_invocation" {
        if let Some((token, read)) = leaked_file(&review.source, node) {
            review.report_related(&PANIC_CONTENTS, token, &[read, node]);
        }
    } else if node.kind() == "binary_expression" {
        if let Some(read) = credential_equality(&review.source, node) {
            review.report_related(&COMPARE, node, &[read]);
        }
    } else if matches!(node.kind(), "let_declaration" | "expression_statement") {
        if let Some((restored, proof)) = restored_credential(&review.source, node) {
            review.report_related(&REINTRODUCED_ENV, restored, &proof);
        }
    }
}

fn leaked_file<'t>(source: &Source<'t, '_>, panic: Node<'t>) -> Option<(Node<'t>, Node<'t>)> {
    if !source.standard_macro(panic.child_by_field_name("macro")?, &["panic"]) {
        return None;
    }
    let statement = panic
        .parent()
        .filter(|node| node.kind() == "expression_statement")
        .unwrap_or(panic);
    let binding = preceding(statement)?;
    if binding.kind() != "let_declaration" || attributes(binding).next().is_some() {
        return None;
    }
    let token = binding.child_by_field_name("pattern")?;
    if token.kind() != "identifier" {
        return None;
    }
    let read = try_operand(binding.child_by_field_name("value")?)?;
    if call_path(source, read).as_deref() != Some("std::fs::read_to_string") {
        return None;
    }
    let file = arguments(read).next()?;
    if file.kind() != "string_literal"
        || !matches!(
            source.text(file),
            "\"/var/run/secrets/kubernetes.io/serviceaccount/token\""
                | "\"/run/secrets/kubernetes.io/serviceaccount/token\""
        )
    {
        return None;
    }

    let tree = children(panic).find(|node| node.kind() == "token_tree")?;
    let mut tokens = children(tree).filter(|node| !is_comment(*node));
    let format = tokens.next()?;
    if format.kind() != "string_literal" {
        return None;
    }
    let format_text = source.text(format).strip_prefix('"')?.strip_suffix('"')?;
    let (head, tail) = format_text.split_once('{')?;
    let (slot, rest) = tail.split_once('}')?;
    if head.contains('}') || rest.contains(['{', '}']) {
        return None;
    }
    // A one-argument panic can treat braces as literal text before edition
    // 2021. The explicit formatting argument gives this check edition-independent evidence.
    let argument = tokens.next()?;
    (tokens.next().is_none()
        && source.local_binding(argument) == Some(binding)
        && matches!(slot, "" | ":?" | "0" | "0:?"))
    .then_some((argument, read))
}

fn credential_equality<'t>(source: &Source<'t, '_>, comparison: Node<'t>) -> Option<Node<'t>> {
    if comparison.child_by_field_name("operator")?.kind() != "==" {
        return None;
    }
    let result = comparison.parent()?.parent()?;
    let ctor = result.child_by_field_name("function")?;
    if !(matches!(
        source.external_path(ctor).as_deref(),
        Some("std::result::Result::Ok" | "core::result::Result::Ok")
    ) || source.unshadowed_prelude(ctor, "Ok") && source.declaration(ctor).is_none())
        || arguments(result).next()? != comparison
    {
        return None;
    }
    let body = result.parent()?;
    let statement = if body.kind() == "return_expression" {
        body.parent()?
    } else {
        result
    };
    if body.kind() != "return_expression"
        && (body.kind() != "block"
            || children(body).filter(|node| !is_comment(*node)).last() != Some(result))
    {
        return None;
    }

    let mut supplied = comparison.child_by_field_name("left")?;
    let mut expected = comparison.child_by_field_name("right")?;
    if supplied.kind() != "identifier" {
        std::mem::swap(&mut supplied, &mut expected);
    }
    if !byte_slice_parameter(source, source.declaration(supplied)?) {
        return None;
    }
    if !matches!(
        call_path(source, expected).as_deref(),
        Some("std::string::String::as_bytes" | "alloc::string::String::as_bytes")
    ) {
        return None;
    }
    let secret = borrowed_binding(source, arguments(expected).next()?, false)?;
    if preceding(statement)? != secret {
        return None;
    }
    credential_source(source, secret)
}

fn byte_slice_parameter<'t>(source: &Source<'t, '_>, binding: Node<'t>) -> bool {
    if binding.kind() != "parameter" || attributes(binding).next().is_some() {
        return false;
    }
    let Some(reference) = binding.child_by_field_name("type") else {
        return false;
    };
    reference.kind() == "reference_type"
        && !children(reference).any(|part| part.kind() == "mutable_specifier")
        && reference.child_by_field_name("type").is_some_and(|slice| {
            slice.kind() == "array_type"
                && slice.child_by_field_name("length").is_none()
                && slice.child_by_field_name("element").is_some_and(|element| {
                    source.unshadowed_primitive(element, "u8")
                        || matches!(
                            source.external_path(element).as_deref(),
                            Some("std::primitive::u8" | "core::primitive::u8")
                        )
                })
        })
}

fn restored_credential<'t>(
    source: &Source<'t, '_>,
    launch_statement: Node<'t>,
) -> Option<(Node<'t>, [Node<'t>; 3])> {
    let launch = if launch_statement.kind() == "let_declaration" {
        try_operand(launch_statement.child_by_field_name("value")?)?
    } else {
        try_operand(launch_statement.named_child(0)?)?
    };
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
    let builder = borrowed_binding(source, arguments(launch).next()?, true)?;
    let restored_statement = preceding(launch_statement)?;
    let removed_statement = preceding(restored_statement)?;
    if restored_statement.kind() != "expression_statement"
        || removed_statement.kind() != "expression_statement"
        || preceding(removed_statement)? != builder
        || attributes(builder).next().is_some()
        || call_path(source, builder.child_by_field_name("value")?).as_deref()
            != Some("std::process::Command::new")
    {
        return None;
    }
    let remove = removed_statement.named_child(0)?;
    let mut removed = arguments(remove);
    if call_path(source, remove).as_deref() != Some("std::process::Command::env_remove")
        || borrowed_binding(source, removed.next()?, true)? != builder
    {
        return None;
    }
    let name = removed.next()?;
    let restore = restored_statement.named_child(0)?;
    let mut restored = arguments(restore);
    if call_path(source, restore).as_deref() != Some("std::process::Command::env")
        || borrowed_binding(source, restored.next()?, true)? != builder
    {
        return None;
    }
    let restored_name = restored.next()?;
    let secret = source.local_binding(restored.next()?)?;
    if preceding(builder)? != secret {
        return None;
    }
    let read = credential_source(source, secret)?;
    let original = arguments(read).next()?;
    (name.kind() == "string_literal"
        && restored_name.kind() == "string_literal"
        && source.text(original) == source.text(name)
        && source.text(original) == source.text(restored_name))
    .then_some((restore, [read, remove, launch]))
}

#[cfg(test)]
mod tests {
    use super::{COMPARE, PANIC_CONTENTS, REINTRODUCED_ENV};
    use crate::analyzers::rust_review::analyze_file;

    fn hits(source: &str, id: &str) -> usize {
        analyze_file("src/lib.rs", source)
            .iter()
            .filter(|finding| finding.source.rule_id.as_deref() == Some(id))
            .count()
    }

    #[test]
    fn requires_the_known_token_file_and_an_unredacted_format_argument() {
        let source = r#"
            use std::{fs, io};
            pub fn fail() -> io::Result<()> {
                let token = fs::read_to_string("/var/run/secrets/kubernetes.io/serviceaccount/token")?;
                panic!("initialization failed: {}", token);
            }
        "#;
        assert_eq!(hits(source, PANIC_CONTENTS.id), 1);

        for clean in [
            source.replace("{}", "redacted").replace(", token", ""),
            source.replace("{}", "{token}").replace(", token", ""),
            source.replace("panic!", "log::error!"),
            source.replace("serviceaccount/token", "serviceaccount/namespace"),
            source.replace(", token", ", redact(token)"),
            source.replace("{}", "{{token}}").replace(", token", ""),
        ] {
            assert_eq!(hits(&clean, PANIC_CONTENTS.id), 0, "{clean}");
        }
    }

    #[test]
    fn checks_byte_equality_only_for_a_returned_verdict_and_a_known_secret() {
        let source = r#"
            use std::{env, string::String as Text};
            pub fn accepts(supplied: &[u8]) -> Result<bool, env::VarError> {
                let expected = env::var("GH_TOKEN")?;
                Ok(supplied == Text::as_bytes(&expected))
            }
        "#;
        assert_eq!(hits(source, COMPARE.id), 1);
        assert_eq!(
            hits(
                &source.replace(
                    "supplied == Text::as_bytes(&expected)",
                    "Text::as_bytes(&expected) == supplied"
                ),
                COMPARE.id
            ),
            1
        );
        for clean in [
            source.replace("GH_TOKEN", "PUBLIC_NAME"),
            source.replace("supplied: &[u8]", "supplied: CustomBuffer"),
            source.replace(
                "supplied == Text::as_bytes(&expected)",
                "verifier::constant_time(supplied, Text::as_bytes(&expected))",
            ),
            source.replace("Ok(supplied", "record(supplied"),
            source.replace("Text::as_bytes(&expected)", "Text::as_bytes(&different)"),
        ] {
            assert_eq!(hits(&clean, COMPARE.id), 0, "{clean}");
        }
    }

    #[test]
    fn follows_explicit_removal_and_reintroduction_for_the_same_launched_command() {
        let source = r#"
            use std::{env, process::Command};
            pub fn run(program: &str) -> Result<(), Box<dyn std::error::Error>> {
                let original = env::var("GH_TOKEN")?;
                let mut child = Command::new(program);
                Command::env_remove(&mut child, "GH_TOKEN");
                Command::env(&mut child, "GH_TOKEN", original);
                let _output = Command::output(&mut child)?;
                Ok(())
            }
        "#;
        assert_eq!(hits(source, REINTRODUCED_ENV.id), 1);
        for clean in [
            source.replace("Command::env(&mut child, \"GH_TOKEN\", original);", ""),
            source.replace(
                "env_remove(&mut child, \"GH_TOKEN\")",
                "env_remove(&mut child, \"LOCALE\")",
            ),
            source.replace(
                "env(&mut child, \"GH_TOKEN\", original)",
                "env(&mut child, \"GH_TOKEN\", replacement)",
            ),
            source.replace("output(&mut child)", "output(&mut other)"),
            source.replace("env(&mut child", "env(&mut other"),
        ] {
            assert_eq!(hits(&clean, REINTRODUCED_ENV.id), 0, "{clean}");
        }
    }
}
