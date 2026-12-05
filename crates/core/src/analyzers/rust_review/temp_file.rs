use autoreview_schema::Severity;
use tree_sitter::Node;

use super::basics::call_path;
use super::syntax::{
    ancestors, arguments, attributes, children, direct_result_call, is_comment,
    is_execution_boundary, method_call, preceding, try_operand, Source,
};
use super::{Review, RustReviewRule};

pub(super) const RULE: RustReviewRule = RustReviewRule {
    id: "rust-predictable-shared-temp-file",
    category: "security",
    severity: Severity::Medium,
    semantic: false,
    title: "Rust may create a predictable file in a shared temporary directory",
    message: "Create the file atomically with OpenOptions::create_new, or use tempfile to create and retain a unique file.",
    reference: "https://doc.rust-lang.org/std/env/fn.temp_dir.html",
    cwe: Some("CWE-377"),
};

pub(super) const CHECKED_OPEN: RustReviewRule = RustReviewRule {
    id: "rust-shared-temp-symlink-check-reopens-path",
    category: "security",
    severity: Severity::Medium,
    semantic: false,
    title: "Opening a shared temporary path repeats resolution after a symlink check",
    message: "The symlink check and the open resolve the same pathname separately. A writer with access to the directory can change the entry between them. Use a private directory or enforce the link policy when opening the file.",
    reference: "https://doc.rust-lang.org/std/fs/index.html#time-of-check-to-time-of-use-toctou",
    cwe: Some("CWE-367"),
};

pub(super) fn check<'tree>(review: &mut Review<'tree, '_>, call: Node<'tree>) {
    if call.kind() == "if_expression" {
        if let Some((create, guard, origin)) = checked_then_created(&review.source, call) {
            review.report_related(&RULE, create, &[guard, origin]);
        }
        if let Some((open, guard, origin)) = checked_then_opened(&review.source, call) {
            review.report_related(&CHECKED_OPEN, open, &[guard, origin]);
        }
        return;
    }
    let Some((builder, method)) = method_call(call) else {
        return;
    };
    let source = &review.source;
    if source.text(method) != "open" {
        return;
    }
    let mut operands = arguments(call);
    let Some(path) = operands.next() else {
        return;
    };
    if operands.next().is_some() || nonexclusive_create(source, builder) != Some(true) {
        return;
    }
    let Some(origin) = temp_directory(source, path) else {
        return;
    };
    review.report_related(&RULE, method, &[origin]);
}

fn checked_then_created<'t>(
    source: &Source<'t, '_>,
    branch: Node<'t>,
) -> Option<(Node<'t>, Node<'t>, Node<'t>)> {
    let guard = branch.child_by_field_name("condition")?;
    if guard.kind() != "unary_expression" || guard.child(0)?.kind() != "!" {
        return None;
    }
    let test = guard.named_child(0)?;
    let exists = if call_path(source, test).as_deref() == Some("std::path::Path::exists") {
        test
    } else {
        let checked = direct_result_call(source, test)?;
        if call_path(source, checked).as_deref() != Some("std::path::Path::try_exists") {
            return None;
        }
        checked
    };
    let tested = shared_path_binding(source, exists)?;
    let initializer = directly_preceding_initializer(source, tested)?;
    let origin = temp_directory(source, initializer)?;

    let body = branch.child_by_field_name("consequence")?;
    let result = super::syntax::only_expression(body)?;
    let create = direct_result_call(source, result).unwrap_or(result);
    if call_path(source, create).as_deref() != Some("std::fs::File::create") {
        return None;
    }
    let destination = shared_path_binding(source, create)?;
    (source.local_binding(tested)? == source.local_binding(destination)?)
        .then_some((create, guard, origin))
}

fn checked_then_opened<'t>(
    source: &Source<'t, '_>,
    branch: Node<'t>,
) -> Option<(Node<'t>, Node<'t>, Node<'t>)> {
    let guard = branch.child_by_field_name("condition")?;
    if guard.kind() != "unary_expression" || guard.child(0)?.kind() != "!" {
        return None;
    }
    let link_test = guard.named_child(0)?;
    if call_path(source, link_test).as_deref() != Some("std::fs::FileType::is_symlink") {
        return None;
    }
    let file_type = shared_operand(arguments(link_test).next()?)?;
    if call_path(source, file_type).as_deref() != Some("std::fs::Metadata::file_type") {
        return None;
    }

    let metadata = shared_operand(arguments(file_type).next()?)?;
    let check = if metadata.kind() == "identifier" {
        let binding = source.local_binding(metadata)?;
        let statement = branch
            .parent()
            .filter(|node| node.kind() == "expression_statement")
            .unwrap_or(branch);
        if preceding(statement)? != binding || attributes(binding).next().is_some() {
            return None;
        }
        try_operand(binding.child_by_field_name("value")?)?
    } else {
        try_operand(metadata)?
    };
    if call_path(source, check).as_deref() != Some("std::fs::symlink_metadata") {
        return None;
    }
    let tested = shared_path_binding(source, check)?;
    let origin = temp_directory(source, tested)?;

    let consequence = branch.child_by_field_name("consequence")?;
    let action = super::syntax::only_expression(consequence)?;
    let open = try_operand(action).unwrap_or(action);
    if call_path(source, open).as_deref() != Some("std::fs::File::open") {
        return None;
    }
    let destination = shared_path_binding(source, open)?;
    (source.local_binding(tested)? == source.local_binding(destination)?)
        .then_some((open, guard, origin))
}

fn shared_operand(reference: Node<'_>) -> Option<Node<'_>> {
    if reference.kind() != "reference_expression"
        || children(reference).any(|node| node.kind() == "mutable_specifier")
    {
        return None;
    }
    reference.child_by_field_name("value")
}

fn shared_path_binding<'t>(source: &Source<'t, '_>, call: Node<'t>) -> Option<Node<'t>> {
    let mut args = arguments(call);
    let reference = args.next()?;
    if args.next().is_some() {
        return None;
    }
    Some(shared_operand(reference)?).filter(|path| source.local_binding(*path).is_some())
}

#[derive(Default)]
struct Options {
    create: Option<bool>,
    exclusive: Option<bool>,
    write: Option<bool>,
    append: Option<bool>,
    truncate: Option<bool>,
}

fn nonexclusive_create<'tree>(
    source: &Source<'tree, '_>,
    mut builder: Node<'tree>,
) -> Option<bool> {
    let mut options = Options::default();
    // Follow a single builder chain backwards so the last value of each option wins.
    while let Some((receiver, method)) = method_call(builder) {
        let mut operands = arguments(builder);
        let value = operands.next()?;
        if operands.next().is_some() {
            return None;
        }
        let slot = match source.text(method) {
            "create" => Some(&mut options.create),
            "create_new" => Some(&mut options.exclusive),
            "write" => Some(&mut options.write),
            "append" => Some(&mut options.append),
            "truncate" => Some(&mut options.truncate),
            "read" => None,
            _ => return None,
        };
        if let Some(slot) = slot.filter(|slot| slot.is_none()) {
            *slot = Some(match source.text(value) {
                "true" => true,
                "false" => false,
                _ => return None,
            });
        }
        builder = receiver;
    }
    if call_path(source, builder).as_deref() != Some("std::fs::OpenOptions::new")
        || arguments(builder).next().is_some()
    {
        return None;
    }

    let write = options.write.unwrap_or(false);
    let append = options.append.unwrap_or(false);
    let truncate = options.truncate.unwrap_or(false);
    Some(
        options.create == Some(true)
            && options.exclusive != Some(true)
            && (write || append)
            && (!truncate || write && !append),
    )
}

pub(super) fn temp_directory<'tree>(
    source: &Source<'tree, '_>,
    path: Node<'tree>,
) -> Option<Node<'tree>> {
    let path = if path.kind() == "identifier" {
        directly_preceding_initializer(source, path)?
    } else {
        path
    };
    let (directory, join) = method_call(path)?;
    if source.text(join) != "join"
        || call_path(source, directory).as_deref() != Some("std::env::temp_dir")
        || arguments(directory).next().is_some()
    {
        return None;
    }
    let mut components = arguments(path);
    let component = components.next()?;
    if components.next().is_some() || component.kind() != "string_literal" {
        return None;
    }
    let name = source
        .text(component)
        .strip_prefix('"')?
        .strip_suffix('"')?;
    single_component(name).then_some(directory)
}

fn directly_preceding_initializer<'tree>(
    source: &Source<'tree, '_>,
    path: Node<'tree>,
) -> Option<Node<'tree>> {
    let declaration = source.local_binding(path)?;
    let block = declaration.parent().filter(|node| node.kind() == "block")?;
    if attributes(declaration).next().is_some()
        || children(declaration).any(|node| node.kind() == "mutable_specifier")
    {
        return None;
    }
    let statement = ancestors(path)
        .take_while(|node| !is_execution_boundary(*node))
        .find(|node| node.parent() == Some(block))?;
    let preceding = std::iter::successors(statement.prev_named_sibling(), |node| {
        node.prev_named_sibling()
    })
    .find(|node| !is_comment(*node))?;
    if preceding != declaration {
        return None;
    }
    declaration.child_by_field_name("value")
}

fn single_component(name: &str) -> bool {
    !name.is_empty()
        && !matches!(name, "." | "..")
        && name
            .bytes()
            .all(|part| part.is_ascii_alphanumeric() || matches!(part, b'-' | b'_' | b'.'))
}

#[cfg(test)]
mod checked_create_tests {
    use super::{CHECKED_OPEN, RULE};
    use crate::analyzers::rust_review::analyze_file;

    #[test]
    fn validates_same_shared_temp_path_before_nonexclusive_file_create() {
        let source = r#"
            use std::fs::File;
            use std::io;
            use std::path::Path;
            fn create() -> io::Result<()> {
                let other = std::env::temp_dir().join("other.json");
                let path = std::env::temp_dir().join("report.json");
                if !Path::try_exists(&path)? {
                    File::create(&path)?;
                }
                Ok(())
            }
        "#;
        let hits = |text: &str| {
            analyze_file("src/lib.rs", text)
                .iter()
                .filter(|finding| finding.source.rule_id.as_deref() == Some(RULE.id))
                .count()
        };
        assert_eq!(hits(source), 1);
        assert_eq!(
            hits(&source.replace("try_exists(&path)?", "exists(&path)")),
            1
        );
        for control in [
            source.replace("File::create", "File::create_new"),
            source.replace("File::create(&path)", "File::create(&other)"),
            source.replace(
                "let path = std::env::temp_dir()",
                r#"let path = Path::new("private")"#,
            ),
            source.replace("use std::fs::File", "use crate::custom::File"),
            source.replace("let path =", "let mut path ="),
        ] {
            assert_eq!(hits(&control), 0, "{control}");
        }
    }

    #[test]
    fn uses_separate_resolutions_for_a_checked_shared_temp_path() {
        let source = r#"
            use std::fs::{self, File, FileType, Metadata};
            use std::io;
            pub fn read() -> io::Result<File> {
                let other = std::env::temp_dir().join("other.txt");
                let path = std::env::temp_dir().join("record.txt");
                let info = fs::symlink_metadata(&path)?;
                if !FileType::is_symlink(&Metadata::file_type(&info)) {
                    return File::open(&path);
                }
                Err(io::ErrorKind::InvalidInput.into())
            }
        "#;
        fn hits(text: &str) -> usize {
            analyze_file("src/lib.rs", text)
                .iter()
                .filter(|finding| finding.source.rule_id.as_deref() == Some(CHECKED_OPEN.id))
                .count()
        }

        assert_eq!(hits(source), 1);
        assert_eq!(
            hits(
                &source
                    .replace("let info = fs::symlink_metadata(&path)?;", "")
                    .replace("&info", "&fs::symlink_metadata(&path)?")
            ),
            1
        );
        for clean in [
            source.replace("File::open(&path)", "File::open(&other)"),
            source.replace("fs::symlink_metadata", "fs::metadata"),
            source.replace("!FileType", "FileType"),
            source.replace(
                r#"temp_dir().join("record.txt")"#,
                r#"current_dir()?.join("record.txt")"#,
            ),
            source.replace("return File::open", "return own::open_checked"),
        ] {
            assert_eq!(hits(&clean), 0, "{clean}");
        }
    }
}
