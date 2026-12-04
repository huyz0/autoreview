use autoreview_schema::Severity;
use tree_sitter::Node;

use super::basics::call_path;
use super::syntax::{
    ancestors, arguments, attributes, children, is_comment, is_execution_boundary, method_call,
    Source,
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

pub(super) fn check<'tree>(review: &mut Review<'tree, '_>, call: Node<'tree>) {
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

fn temp_directory<'tree>(source: &Source<'tree, '_>, path: Node<'tree>) -> Option<Node<'tree>> {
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
