use autoreview_schema::Severity;
use tree_sitter::Node;

use super::basics::call_path;
use super::syntax::{
    arguments, attributes, children, descendants, is_comment, preceding, try_operand, Source,
};
use super::{Review, RustReviewRule};

pub(super) const RULE: RustReviewRule = RustReviewRule {
    id: "rust-directory-verdict-discards-entry-errors",
    category: "correctness",
    severity: Severity::Medium,
    semantic: false,
    title: "Directory scan can report success after dropping entry errors",
    message: "The universal check evaluates only entries whose reads succeeded. An entry error can disappear and leave a successful true verdict. Propagate iterator errors or account for incomplete results explicitly.",
    reference: "https://doc.rust-lang.org/std/fs/fn.read_dir.html",
    cwe: None,
};

pub(super) fn check<'t>(review: &mut Review<'t, '_>, node: Node<'t>) {
    if node.kind() != "call_expression" {
        return;
    }
    if let Some((filter, read_dir)) = unchecked_directory(&review.source, node) {
        review.report_related(&RULE, filter, &[read_dir, node]);
    }
}

fn unchecked_directory<'t>(source: &Source<'t, '_>, all: Node<'t>) -> Option<(Node<'t>, Node<'t>)> {
    if !is_iterator_call(source, all, "all") {
        return None;
    }
    let success = all.parent()?.parent()?;
    let constructor = success.child_by_field_name("function")?;
    if !(matches!(
        source.external_path(constructor).as_deref(),
        Some("std::result::Result::Ok" | "core::result::Result::Ok")
    ) || source.unshadowed_prelude(constructor, "Ok")
        && source.declaration(constructor).is_none())
        || arguments(success).next()? != all
    {
        return None;
    }
    let result = success.parent()?;
    if result.kind() != "return_expression"
        && (result.kind() != "block"
            || children(result).filter(|node| !is_comment(*node)).last() != Some(success))
    {
        return None;
    }

    let mut args = arguments(all);
    let receiver = args.next()?;
    if receiver.kind() != "reference_expression"
        || !children(receiver).any(|node| node.kind() == "mutable_specifier")
    {
        return None;
    }
    let filter = receiver.child_by_field_name("value")?;
    if !drops_errors(source, filter) || !uses_directory_entry(source, args.next()?) {
        return None;
    }

    let input = arguments(filter).next()?;
    let origin = if input.kind() == "identifier" {
        let binding = source.local_binding(input)?;
        let statement = if result.kind() == "return_expression" {
            result.parent()?
        } else {
            success
        };
        if preceding(statement)? != binding || attributes(binding).next().is_some() {
            return None;
        }
        try_operand(binding.child_by_field_name("value")?)?
    } else {
        try_operand(input)?
    };
    (call_path(source, origin).as_deref() == Some("std::fs::read_dir")).then_some((filter, origin))
}

fn drops_errors<'t>(source: &Source<'t, '_>, filter: Node<'t>) -> bool {
    if is_iterator_call(source, filter, "flatten") {
        return true;
    }
    is_iterator_call(source, filter, "filter_map")
        && arguments(filter).nth(1).is_some_and(|convert| {
            matches!(
                source.external_path(convert).as_deref(),
                Some("std::result::Result::ok" | "core::result::Result::ok")
            )
        })
}

fn uses_directory_entry<'t>(source: &Source<'t, '_>, closure: Node<'t>) -> bool {
    if closure.kind() != "closure_expression" {
        return false;
    }
    let Some(parameters) = closure.child_by_field_name("parameters") else {
        return false;
    };
    let mut inputs = children(parameters).filter(|node| !is_comment(*node));
    let Some(input) = inputs.next() else {
        return false;
    };
    if input.kind() != "identifier" || inputs.next().is_some() {
        return false;
    }
    closure
        .child_by_field_name("body")
        .is_some_and(|expression| {
            descendants(expression)
                .any(|node| node.kind() == "identifier" && source.text(node) == source.text(input))
        })
}

fn is_iterator_call<'t>(source: &Source<'t, '_>, call: Node<'t>, method: &str) -> bool {
    call_path(source, call).is_some_and(|path| {
        ["std::iter::Iterator::", "core::iter::Iterator::"]
            .into_iter()
            .any(|prefix| path.strip_prefix(prefix) == Some(method))
    })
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
    fn ties_the_discarded_error_to_a_successful_universal_verdict() {
        let source = r#"
            use std::{fs::{self, DirEntry}, io, iter::Iterator, path::Path};
            pub fn check(dir: &Path) -> io::Result<bool> {
                let entries = fs::read_dir(dir)?;
                Ok(Iterator::all(&mut Iterator::flatten(entries), |entry| {
                    DirEntry::file_type(&entry).is_ok()
                }))
            }
        "#;
        assert_eq!(hits(source), 1);
        assert_eq!(
            hits(&source.replace(
                "Iterator::flatten(entries)",
                "Iterator::filter_map(entries, std::result::Result::ok)"
            )),
            1
        );
        for clean in [
            source.replace("Iterator::all", "Iterator::any"),
            source.replace("fs::read_dir", "custom::read_dir"),
            source.replace("Ok(Iterator::all", "report(Iterator::all"),
            source.replace("DirEntry::file_type(&entry).is_ok()", "true"),
            source.replace("Iterator::flatten", "custom::flatten"),
        ] {
            assert_eq!(hits(&clean), 0, "{clean}");
        }
    }
}
