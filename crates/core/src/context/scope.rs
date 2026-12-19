//! Front matter that limits a context document to some changed paths.

use globset::Glob;

use super::{truncate, ContextItem, MAX_ITEM_CHARS};

/// Front matter a context document can start with to limit it to some files:
///
/// ```text
/// ---
/// paths: ["src/payments/**", "**/*.sql"]
/// ---
/// ```
///
/// A document with `paths` is given to specialists only when the change
/// touches a matching file. This is how a team writes review rules that
/// apply to one part of the codebase, the way OpenCodeReview binds its
/// review checklists to path globs, without spending prompt budget on rules
/// that cannot apply to the change.
#[derive(Debug, serde::Deserialize)]
struct DocScope {
    #[serde(default)]
    paths: Vec<String>,
}

/// Whether a document applies to the change, and its text without any
/// front matter.
#[derive(Debug, PartialEq)]
enum ScopedDoc {
    /// No `paths`: the document always applies.
    Unscoped(String),
    /// `paths` matched a changed file.
    Matched { content: String, paths: Vec<String> },
    /// `paths` matched no changed file.
    Skipped,
}

/// Splits a leading `---` front matter block from `contents`.
fn split_front_matter(contents: &str) -> Option<(&str, &str)> {
    let rest = contents
        .strip_prefix("---\n")
        .or_else(|| contents.strip_prefix("---\r\n"))?;
    let mut offset = 0;
    for line in rest.split_inclusive('\n') {
        if line.trim_end() == "---" {
            return Some((&rest[..offset], &rest[offset + line.len()..]));
        }
        offset += line.len();
    }
    None
}

fn scope_doc(contents: &str, changed_paths: &[&str]) -> ScopedDoc {
    let Some((header, body)) = split_front_matter(contents) else {
        return ScopedDoc::Unscoped(contents.to_string());
    };
    let Ok(scope) = serde_yaml::from_str::<DocScope>(header) else {
        return ScopedDoc::Unscoped(contents.to_string());
    };
    if scope.paths.is_empty() {
        return ScopedDoc::Unscoped(body.trim_start().to_string());
    }
    let mut builder = globset::GlobSetBuilder::new();
    for pattern in &scope.paths {
        if let Ok(glob) = Glob::new(pattern) {
            builder.add(glob);
        }
    }
    let Ok(matcher) = builder.build() else {
        return ScopedDoc::Skipped;
    };
    if changed_paths.iter().any(|path| matcher.is_match(path)) {
        ScopedDoc::Matched {
            content: body.trim_start().to_string(),
            paths: scope.paths,
        }
    } else {
        ScopedDoc::Skipped
    }
}

/// Builds the context item for one document, or `None` when its `paths`
/// match nothing in the change. Scoped documents are labelled with their
/// paths so the specialist knows which files they govern.
pub(super) fn doc_item(
    label: String,
    contents: &str,
    changed_paths: &[&str],
) -> Option<(bool, ContextItem)> {
    match scope_doc(contents, changed_paths) {
        ScopedDoc::Unscoped(content) => Some((
            false,
            ContextItem {
                label,
                content: truncate(&content, MAX_ITEM_CHARS),
            },
        )),
        ScopedDoc::Matched { content, paths } => Some((
            true,
            ContextItem {
                label: format!(
                    "{label} (review rules for files matching {})",
                    paths.join(", ")
                ),
                content: truncate(&content, MAX_ITEM_CHARS),
            },
        )),
        ScopedDoc::Skipped => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn front_matter_without_paths_or_unparseable_is_not_a_scope() {
        assert_eq!(
            scope_doc("---\ntitle: notes\n---\nbody", &[]),
            ScopedDoc::Unscoped("body".into())
        );
        let unparseable = "---\npaths: [unterminated\n---\nbody";
        assert_eq!(
            scope_doc(unparseable, &[]),
            ScopedDoc::Unscoped(unparseable.into())
        );
        assert_eq!(scope_doc("plain", &[]), ScopedDoc::Unscoped("plain".into()));
        assert_eq!(
            scope_doc("---\npaths: [\"a/**\"]\n---\nbody", &["b/c"]),
            ScopedDoc::Skipped
        );
    }
}
