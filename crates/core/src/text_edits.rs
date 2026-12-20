//! Turns a tool's own suggested edits (byte ranges plus replacement text,
//! as clippy, golangci-lint and ast-grep `fix:` report them) into a
//! unified diff that `autoreview apply` can apply and `apply --check` can
//! run. Only edits the tool rates safe to apply without a human are used.

use std::path::Path;

use autoreview_schema::{PatchSafety, Suggestion};

/// Replace `start..end` (byte offsets into the file) with `text`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TextEdit {
    pub start: usize,
    pub end: usize,
    pub text: String,
}

/// Applies non-overlapping edits. `None` when an edit is out of range,
/// splits a character, or overlaps another.
pub fn apply_edits(content: &str, edits: &[TextEdit]) -> Option<String> {
    let mut sorted: Vec<&TextEdit> = edits.iter().collect();
    sorted.sort_by_key(|edit| (edit.start, edit.end));
    let mut out = String::with_capacity(content.len());
    let mut cursor = 0;
    for edit in sorted {
        if edit.start < cursor
            || edit.end < edit.start
            || edit.end > content.len()
            || !content.is_char_boundary(edit.start)
            || !content.is_char_boundary(edit.end)
        {
            return None;
        }
        out.push_str(&content[cursor..edit.start]);
        out.push_str(&edit.text);
        cursor = edit.end;
    }
    out.push_str(&content[cursor..]);
    Some(out)
}

const CONTEXT: usize = 3;

/// A one-hunk unified diff from `old` to `new` for `path`, with three
/// lines of context. `None` when nothing changed or either side lacks a
/// final newline (kept out rather than emitting `\ No newline` markers).
pub fn unified_diff(path: &str, old: &str, new: &str) -> Option<String> {
    if old == new || !old.ends_with('\n') || !new.ends_with('\n') {
        return None;
    }
    let a: Vec<&str> = old.split_inclusive('\n').collect();
    let b: Vec<&str> = new.split_inclusive('\n').collect();
    let prefix = a.iter().zip(&b).take_while(|(x, y)| x == y).count();
    let suffix = a[prefix..]
        .iter()
        .rev()
        .zip(b[prefix..].iter().rev())
        .take_while(|(x, y)| x == y)
        .count();
    let start = prefix.saturating_sub(CONTEXT);
    let after = suffix.min(CONTEXT);
    let (a_end, b_end) = (a.len() - suffix + after, b.len() - suffix + after);
    let header = |from: usize, count: usize| {
        if count == 0 {
            format!("{from},0")
        } else {
            format!("{},{count}", from + 1)
        }
    };
    let mut patch = format!(
        "diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n@@ -{} +{} @@\n",
        header(start, a_end - start),
        header(start, b_end - start)
    );
    for line in &a[start..prefix] {
        patch.push(' ');
        patch.push_str(line);
    }
    for line in &a[prefix..a.len() - suffix] {
        patch.push('-');
        patch.push_str(line);
    }
    for line in &b[prefix..b.len() - suffix] {
        patch.push('+');
        patch.push_str(line);
    }
    for line in &a[a.len() - suffix..a_end] {
        patch.push(' ');
        patch.push_str(line);
    }
    Some(patch)
}

/// The diff `edits` make to `path` (relative to `root`), or `None` when the
/// file can't be read or the edits don't apply.
pub fn patch_for_edits(root: &Path, path: &str, edits: &[TextEdit]) -> Option<String> {
    if edits.is_empty() {
        return None;
    }
    let old = std::fs::read_to_string(root.join(path)).ok()?;
    let new = apply_edits(&old, edits)?;
    unified_diff(path, &old, &new)
}

/// A suggestion carrying a tool's own fix. It still needs review until
/// `apply --check` (or `diff --fix`) has run it.
pub fn tool_suggestion(description: impl Into<String>, patch: String) -> Suggestion {
    Suggestion {
        description: description.into(),
        patch: Some(patch),
        safety: PatchSafety::NeedsReview,
    }
}

/// Decodes standard base64 (golangci-lint's JSON encodes `NewText` bytes
/// this way). `None` on any character outside the alphabet.
pub fn decode_base64(text: &str) -> Option<Vec<u8>> {
    let value = |c: u8| -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        } as u32)
    };
    let bytes: Vec<u8> = text.bytes().filter(|c| !c.is_ascii_whitespace()).collect();
    let trimmed = bytes
        .strip_suffix(b"==")
        .or_else(|| bytes.strip_suffix(b"="))
        .unwrap_or(&bytes);
    let mut out = Vec::with_capacity(trimmed.len() * 3 / 4);
    for chunk in trimmed.chunks(4) {
        let mut acc = 0u32;
        for (i, &c) in chunk.iter().enumerate() {
            acc |= value(c)? << (18 - 6 * i);
        }
        let take = match chunk.len() {
            4 => 3,
            3 => 2,
            2 => 1,
            _ => return None,
        };
        out.extend_from_slice(&acc.to_be_bytes()[1..1 + take]);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn edits_apply_in_order_and_refuse_overlaps() {
        let edits = [
            TextEdit {
                start: 6,
                end: 11,
                text: "there".into(),
            },
            TextEdit {
                start: 0,
                end: 5,
                text: "hi".into(),
            },
        ];
        assert_eq!(
            apply_edits("hello world", &edits).as_deref(),
            Some("hi there")
        );
        let overlapping = [
            TextEdit {
                start: 0,
                end: 5,
                text: "".into(),
            },
            TextEdit {
                start: 3,
                end: 7,
                text: "".into(),
            },
        ];
        assert_eq!(apply_edits("hello world", &overlapping), None);
        assert_eq!(
            apply_edits(
                "é",
                &[TextEdit {
                    start: 1,
                    end: 2,
                    text: "".into()
                }]
            ),
            None
        );
    }

    #[test]
    fn diff_has_three_lines_of_context_and_applies() {
        let old = "1\n2\n3\n4\n5\n6\n7\n8\n9\n";
        let new = "1\n2\n3\n4\nfive\n6\n7\n8\n9\n";
        let patch = unified_diff("f.txt", old, new).unwrap();
        assert!(
            patch.contains("@@ -2,7 +2,7 @@\n 2\n 3\n 4\n-5\n+five\n 6\n 7\n 8\n"),
            "{patch}"
        );
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("f.txt"), old).unwrap();
        std::fs::write(dir.path().join("p.diff"), &patch).unwrap();
        let status = std::process::Command::new("git")
            .args(["apply", "p.diff"])
            .current_dir(dir.path())
            .status()
            .unwrap();
        assert!(status.success());
        assert_eq!(
            std::fs::read_to_string(dir.path().join("f.txt")).unwrap(),
            new
        );
    }

    #[test]
    fn diff_handles_insertions_at_the_edges() {
        let patch = unified_diff("f", "a\n", "a\nb\n").unwrap();
        assert!(patch.ends_with("@@ -1,1 +1,2 @@\n a\n+b\n"), "{patch}");
        let patch = unified_diff("f", "b\n", "a\nb\n").unwrap();
        assert!(patch.ends_with("@@ -1,1 +1,2 @@\n+a\n b\n"), "{patch}");
        assert_eq!(unified_diff("f", "a", "b"), None);
    }

    #[test]
    fn decodes_base64() {
        assert_eq!(decode_base64("Cg==").unwrap(), b"\n");
        assert_eq!(decode_base64("aGVsbG8=").unwrap(), b"hello");
        assert_eq!(decode_base64("aGk").unwrap(), b"hi");
        assert_eq!(decode_base64("a$=="), None);
    }
}
