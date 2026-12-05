use autoreview_schema::Severity;
use tree_sitter::Node;

use super::basics::call_path;
use super::syntax::{
    ancestors, arguments, attributes, borrowed_binding, children, is_comment, method_call,
    preceding, try_operand, Source,
};
use super::{Review, RustReviewRule};

pub(super) const SEARCH_PATH: RustReviewRule = RustReviewRule {
    id: "rust-bare-command-uses-argument-search-path",
    category: "security",
    severity: Severity::Medium,
    semantic: false,
    title: "Bare command searches a caller-supplied PATH",
    message: "The command has a bare executable name and uses PATH directly from a command-line argument. Use an approved executable path and a trusted search configuration.",
    reference: "https://doc.rust-lang.org/std/process/struct.Command.html#method.new",
    cwe: Some("CWE-426"),
};

pub(super) const UNCONSTRAINED_DELETE: RustReviewRule = RustReviewRule {
    id: "rust-recursive-delete-uses-unchecked-temp-path-join",
    category: "security",
    severity: Severity::High,
    semantic: false,
    title: "Recursive deletion uses a caller-controlled path join",
    message: "Joining a command-line argument to the temporary directory does not confine the result to that directory. Resolve the deletion target within a verified boundary or retain ownership of the temporary directory.",
    reference: "https://doc.rust-lang.org/std/path/struct.Path.html#method.join",
    cwe: Some("CWE-22"),
};

pub(super) const CHECKED_BEFORE_CANONICALIZATION: RustReviewRule = RustReviewRule {
    id: "rust-path-prefix-checked-before-canonical-open",
    category: "security",
    severity: Severity::Medium,
    semantic: false,
    title: "File open uses a canonical path after checking the incoming prefix",
    message: "The containment check compares the incoming path. The file open uses its canonical form, which can resolve outside the checked prefix. Check the resolved path against a trusted root before opening it.",
    reference: "https://doc.rust-lang.org/std/fs/fn.canonicalize.html",
    cwe: Some("CWE-180"),
};

pub(super) fn check<'t>(review: &mut Review<'t, '_>, node: Node<'t>) {
    if matches!(node.kind(), "let_declaration" | "expression_statement") {
        if let Some((launch, evidence)) = searches_command_line_path(&review.source, node) {
            review.report_related(&SEARCH_PATH, launch, &evidence);
        }
        if let Some((delete, evidence)) = deletes_joined_argument(&review.source, node) {
            review.report_related(&UNCONSTRAINED_DELETE, delete, &evidence);
        }
    } else if node.kind() == "if_expression" {
        if let Some((open, evidence)) = opens_after_lexical_check(&review.source, node) {
            review.report_related(&CHECKED_BEFORE_CANONICALIZATION, open, &evidence);
        }
    }
}

fn searches_command_line_path<'t>(
    source: &Source<'t, '_>,
    statement: Node<'t>,
) -> Option<(Node<'t>, [Node<'t>; 3])> {
    let launch = checked_statement_value(statement)?;
    if !matches!(
        call_path(source, launch).as_deref(),
        Some(
            "std::process::Command::spawn"
                | "std::process::Command::status"
                | "std::process::Command::output"
        )
    ) || !ancestors(statement).any(|node| {
        attributes(node).any(|attribute| {
            source
                .text(attribute)
                .split_whitespace()
                .collect::<String>()
                == "cfg(unix)"
        })
    }) {
        return None;
    }

    let command = borrowed_binding(source, arguments(launch).next()?, true)?;
    let configuration = preceding(statement)?;
    if configuration.kind() != "expression_statement"
        || preceding(configuration)? != command
        || attributes(command).next().is_some()
    {
        return None;
    }
    let new = command.child_by_field_name("value")?;
    if call_path(source, new).as_deref() != Some("std::process::Command::new") {
        return None;
    }
    let file = arguments(new).next()?;
    if file.kind() != "string_literal" {
        return None;
    }
    let name = source.text(file).strip_prefix('"')?.strip_suffix('"')?;
    if name.is_empty()
        || matches!(name, "." | "..")
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return None;
    }

    let set_env = configuration.named_child(0)?;
    if call_path(source, set_env).as_deref() != Some("std::process::Command::env") {
        return None;
    }
    let mut args = arguments(set_env);
    if borrowed_binding(source, args.next()?, true)? != command
        || source.text(args.next()?) != "\"PATH\""
    {
        return None;
    }
    let input = source.local_binding(args.next()?)?;
    if preceding(command)? != input {
        return None;
    }
    let origin = command_line_argument(source, input)?;
    Some((launch, [origin, new, set_env]))
}

fn deletes_joined_argument<'t>(
    source: &Source<'t, '_>,
    statement: Node<'t>,
) -> Option<(Node<'t>, [Node<'t>; 3])> {
    let delete = checked_statement_value(statement)?;
    if call_path(source, delete).as_deref() != Some("std::fs::remove_dir_all") {
        return None;
    }
    let path = source.local_binding(arguments(delete).next()?)?;
    if preceding(statement)? != path || attributes(path).next().is_some() {
        return None;
    }
    let join = path.child_by_field_name("value")?;
    if call_path(source, join).as_deref() != Some("std::path::Path::join") {
        return None;
    }

    let mut args = arguments(join);
    let directory = args.next()?;
    let root = shared_operand(directory)?;
    if call_path(source, root).as_deref() != Some("std::env::temp_dir") {
        return None;
    }
    let supplied = args.next()?;
    let supplied = shared_operand(supplied).unwrap_or(supplied);
    let binding = source.local_binding(supplied)?;
    if preceding(path)? != binding {
        return None;
    }
    let origin = command_line_argument(source, binding)?;
    Some((delete, [origin, root, join]))
}

fn opens_after_lexical_check<'t>(
    source: &Source<'t, '_>,
    branch: Node<'t>,
) -> Option<(Node<'t>, [Node<'t>; 2])> {
    let check = branch.child_by_field_name("condition")?;
    if call_path(source, check).as_deref() != Some("std::path::Path::starts_with") {
        return None;
    }
    let mut args = arguments(check);
    let candidate = path_parameter(source, args.next()?)?;
    let root = path_parameter(source, args.next()?)?;
    if root == candidate {
        return None;
    }
    let body = branch.child_by_field_name("consequence")?;
    let mut statements = children(body).filter(|node| !is_comment(*node));
    let resolved = statements.next()?;
    let use_path = statements.next()?;
    if resolved.kind() != "let_declaration" || statements.next().is_some() {
        return None;
    }
    let canonical = try_operand(resolved.child_by_field_name("value")?)?;
    if call_path(source, canonical).as_deref() != Some("std::fs::canonicalize")
        || source.declaration(arguments(canonical).next()?)? != candidate
    {
        return None;
    }
    let use_path = if use_path.kind() == "expression_statement" {
        use_path.named_child(0)?
    } else {
        use_path
    };
    let open = if use_path.kind() == "return_expression" {
        children(use_path).find(|node| !is_comment(*node))?
    } else {
        use_path
    };
    let open = try_operand(open).unwrap_or(open);
    if call_path(source, open).as_deref() != Some("std::fs::File::open") {
        return None;
    }
    let path = arguments(open).next()?;
    let path = shared_operand(path).unwrap_or(path);
    (source.local_binding(path)? == resolved).then_some((open, [check, canonical]))
}

fn path_parameter<'t>(source: &Source<'t, '_>, arg: Node<'t>) -> Option<Node<'t>> {
    let binding = source.declaration(arg)?;
    let reference = binding.child_by_field_name("type")?;
    if binding.kind() != "parameter"
        || reference.kind() != "reference_type"
        || attributes(binding).next().is_some()
    {
        return None;
    }
    (source
        .external_path(reference.child_by_field_name("type")?)
        .as_deref()
        == Some("std::path::Path"))
    .then_some(binding)
}

fn command_line_argument<'t>(source: &Source<'t, '_>, binding: Node<'t>) -> Option<Node<'t>> {
    if binding.kind() != "let_declaration"
        || attributes(binding).next().is_some()
        || children(binding).any(|node| node.kind() == "mutable_specifier")
    {
        return None;
    }
    let extract = binding.child_by_field_name("value")?;
    let (nth, method) = method_call(extract)?;
    if source.text(method) != "unwrap"
        || !matches!(
            call_path(source, nth).as_deref(),
            Some("std::iter::Iterator::nth" | "core::iter::Iterator::nth")
        )
    {
        return None;
    }
    let mut args = arguments(nth);
    let input = args.next()?;
    if input.kind() != "reference_expression"
        || !children(input).any(|node| node.kind() == "mutable_specifier")
    {
        return None;
    }
    let input = input.child_by_field_name("value")?;
    let index = args.next()?;
    (call_path(source, input).as_deref() == Some("std::env::args_os")
        && index.kind() == "integer_literal"
        && matches!(source.text(index), "1" | "1usize" | "1_usize"))
    .then_some(input)
}

fn checked_statement_value(statement: Node<'_>) -> Option<Node<'_>> {
    match statement.kind() {
        "let_declaration" => try_operand(statement.child_by_field_name("value")?),
        "expression_statement" => try_operand(statement.named_child(0)?),
        _ => None,
    }
}

fn shared_operand(node: Node<'_>) -> Option<Node<'_>> {
    if node.kind() != "reference_expression"
        || children(node).any(|part| part.kind() == "mutable_specifier")
    {
        return None;
    }
    node.child_by_field_name("value")
}

#[cfg(test)]
mod tests {
    use super::{CHECKED_BEFORE_CANONICALIZATION, SEARCH_PATH, UNCONSTRAINED_DELETE};
    use crate::analyzers::rust_review::analyze_file;

    fn hits(text: &str, id: &str) -> usize {
        analyze_file("src/lib.rs", text)
            .iter()
            .filter(|finding| finding.source.rule_id.as_deref() == Some(id))
            .count()
    }

    #[test]
    fn resolves_a_bare_command_and_the_caller_supplied_path_on_unix() {
        let source = r#"
            use std::{env, io, iter::Iterator, process::Command};
            #[cfg(unix)]
            pub fn start() -> io::Result<()> {
                let search = Iterator::nth(&mut env::args_os(), 1).unwrap();
                let mut cmd = Command::new("worker");
                Command::env(&mut cmd, "PATH", search);
                let _result = Command::status(&mut cmd)?;
                Ok(())
            }
        "#;
        assert_eq!(hits(source, SEARCH_PATH.id), 1);
        for clean in [
            source.replace("\"worker\"", "\"/usr/bin/worker\""),
            source.replace("\"PATH\"", "\"LOCALE\""),
            source.replace("status(&mut cmd)", "status(&mut other)"),
            source.replace("env::args_os", "custom::args_os"),
            source.replace("args_os(), 1", "args_os(), 0"),
            source.replace("#[cfg(unix)]", "#[cfg(windows)]"),
        ] {
            assert_eq!(hits(&clean, SEARCH_PATH.id), 0, "{clean}");
        }
    }

    #[test]
    fn follows_an_unchecked_temp_path_argument_into_recursive_deletion() {
        let source = r#"
            use std::{env, fs, io, iter::Iterator, path::Path};
            pub fn cleanup() -> io::Result<()> {
                let relative = Iterator::nth(&mut env::args_os(), 1).unwrap();
                let selected = Path::join(&env::temp_dir(), &relative);
                fs::remove_dir_all(selected)?;
                Ok(())
            }
        "#;
        assert_eq!(hits(source, UNCONSTRAINED_DELETE.id), 1);
        for clean in [
            source.replace("fs::remove_dir_all", "fs::remove_file"),
            source.replace("env::temp_dir()", "env::current_dir()?"),
            source.replace("remove_dir_all(selected)", "remove_dir_all(other)"),
            source.replace("Path::join", "owned::join_checked"),
            source.replace("    let selected", "    validate(&relative)?; let selected"),
        ] {
            assert_eq!(hits(&clean, UNCONSTRAINED_DELETE.id), 0, "{clean}");
        }
    }

    #[test]
    fn distinguishes_the_checked_representation_from_the_path_opened() {
        let source = r#"
            use std::{fs::{self, File}, io, path::Path};
            pub fn open(root: &Path, incoming: &Path) -> io::Result<File> {
                if Path::starts_with(incoming, root) {
                    let resolved = fs::canonicalize(incoming)?;
                    return File::open(resolved);
                }
                Err(io::ErrorKind::PermissionDenied.into())
            }
        "#;
        assert_eq!(hits(source, CHECKED_BEFORE_CANONICALIZATION.id), 1);
        for clean in [
            source.replace("starts_with(incoming, root)", "starts_with(resolved, root)"),
            source.replace(
                "if Path::starts_with(incoming, root) {\n                    let resolved = fs::canonicalize(incoming)?;",
                "let resolved = fs::canonicalize(incoming)?;\n                if Path::starts_with(&resolved, root) {",
            ),
            source.replace("canonicalize(incoming)", "canonicalize(other)"),
            source.replace("File::open(resolved)", "File::open(different)"),
            source.replace("File::open(resolved)", "owned::open_checked(resolved)"),
            source.replace("starts_with(incoming, root)", "starts_with(incoming, incoming)"),
        ] {
            assert_eq!(hits(&clean, CHECKED_BEFORE_CANONICALIZATION.id), 0, "{clean}");
        }
    }
}
