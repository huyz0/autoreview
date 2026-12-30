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
/// With more added and removed lines than this, the part that differs is
/// replaced as one block (the search would take too much memory).
const MAX_CHANGES: usize = 4_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    Equal,
    Delete,
    Insert,
}

/// The line-level edit script from `a` to `b`: a shortest one, or all of the
/// part that differs if that would take more than `MAX_CHANGES`.
fn line_ops(a: &[&str], b: &[&str]) -> Vec<Op> {
    let prefix = a.iter().zip(b).take_while(|(x, y)| x == y).count();
    let suffix = a[prefix..]
        .iter()
        .rev()
        .zip(b[prefix..].iter().rev())
        .take_while(|(x, y)| x == y)
        .count();
    let (x, y) = (&a[prefix..a.len() - suffix], &b[prefix..b.len() - suffix]);
    let mut ops = vec![Op::Equal; prefix];
    let changed = shortest_ops(x, y).unwrap_or_else(|| [vec![Op::Delete; x.len()], vec![Op::Insert; y.len()]].concat());
    // What replaces lines comes after them.
    for run in changed.chunk_by(|left, right| (*left == Op::Equal) == (*right == Op::Equal)) {
        for kind in [Op::Equal, Op::Delete, Op::Insert] {
            ops.extend(run.iter().filter(|op| **op == kind));
        }
    }
    ops.extend(std::iter::repeat_n(Op::Equal, suffix));
    ops
}

/// Myers' greedy algorithm: for each number of changes, how many lines of `x`
/// can be used up on each diagonal, where a diagonal is how many more lines of
/// `x` than of `y` that is, plus `origin`.
fn shortest_ops(x: &[&str], y: &[&str]) -> Option<Vec<Op>> {
    let limit = (x.len() + y.len()).min(MAX_CHANGES);
    let origin = limit + 1;
    // `window` is what was reached before the last change, from one diagonal
    // below those that it can lead to, up to one above. Whether that change
    // inserts a line, and how many lines of `x` were used up before it.
    let last_change = |window: &[u32], at: usize| {
        let (deleted, inserted) = (window[at - 1], window[at + 1]);
        let inserts = at == 1 || (at + 2 != window.len() && deleted < inserted);
        (inserts, if inserts { inserted } else { deleted } as usize)
    };
    let mut reached = vec![0u32; 2 * limit + 3];
    let mut windows: Vec<Vec<u32>> = Vec::new();
    'search: loop {
        let changes = windows.len();
        if changes > limit {
            return None;
        }
        let lowest = origin - changes - 1;
        let window = reached[lowest..=origin + changes + 1].to_vec();
        for at in (1..window.len() - 1).step_by(2) {
            let (inserts, before) = last_change(&window, at);
            let mut row = before + usize::from(!inserts);
            let mut column = row + origin - (lowest + at);
            while row < x.len() && column < y.len() && x[row] == y[column] {
                (row, column) = (row + 1, column + 1);
            }
            reached[lowest + at] = row as u32;
            if row >= x.len() && column >= y.len() {
                windows.push(window);
                break 'search;
            }
        }
        windows.push(window);
    }
    let (mut ops, mut row, mut diagonal) = (Vec::new(), x.len(), x.len() + origin - y.len());
    for (changes, window) in windows.iter().enumerate().skip(1).rev() {
        let (inserts, before) = last_change(window, diagonal + changes + 1 - origin);
        let (op, equal) = if inserts { (Op::Insert, row - before) } else { (Op::Delete, row - before - 1) };
        ops.extend(std::iter::repeat_n(Op::Equal, equal));
        ops.push(op);
        row = before;
        diagonal = if inserts { diagonal + 1 } else { diagonal - 1 };
    }
    ops.extend(std::iter::repeat_n(Op::Equal, row));
    ops.reverse();
    Some(ops)
}

/// Ranges of `ops` that make up each hunk: every change with up to
/// `CONTEXT` equal lines around it, merging changes that are closer than
/// twice that.
fn hunk_ranges(ops: &[Op]) -> Vec<std::ops::Range<usize>> {
    let mut ranges: Vec<std::ops::Range<usize>> = Vec::new();
    for (index, op) in ops.iter().enumerate() {
        if *op == Op::Equal {
            continue;
        }
        let start = index.saturating_sub(CONTEXT);
        let end = (index + 1 + CONTEXT).min(ops.len());
        match ranges.last_mut() {
            Some(last) if start <= last.end => last.end = end,
            _ => ranges.push(start..end),
        }
    }
    ranges
}

/// For each line of `new`, the line of `old` that it is, counted from 1.
/// `None` for a new one. Line endings don't count.
pub fn unchanged_lines(old: &str, new: &str) -> Vec<Option<u32>> {
    let (a, b): (Vec<&str>, Vec<&str>) = (old.lines().collect(), new.lines().collect());
    let (mut line, mut found) = (0, Vec::with_capacity(b.len()));
    for op in line_ops(&a, &b) {
        line += u32::from(op != Op::Insert);
        if op != Op::Delete {
            found.push((op == Op::Equal).then_some(line));
        }
    }
    found
}

/// A unified diff from `old` to `new` for `path`, one hunk per group of
/// nearby changes, with three lines of context. `None` when nothing
/// changed or either side is empty (that would create or delete the file).
pub fn unified_diff(path: &str, old: &str, new: &str) -> Option<String> {
    if old == new || old.is_empty() || new.is_empty() {
        return None;
    }
    let a: Vec<&str> = old.split_inclusive('\n').collect();
    let b: Vec<&str> = new.split_inclusive('\n').collect();
    let ops = line_ops(&a, &b);
    // Lines of `a` and `b` consumed before each op.
    let mut positions = Vec::with_capacity(ops.len() + 1);
    let (mut ai, mut bi) = (0, 0);
    for op in &ops {
        positions.push((ai, bi));
        ai += usize::from(*op != Op::Insert);
        bi += usize::from(*op != Op::Delete);
    }
    positions.push((ai, bi));
    let header = |from: usize, count: usize| {
        if count == 0 {
            format!("{from},0")
        } else {
            format!("{},{count}", from + 1)
        }
    };
    let mut patch = format!("diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n");
    for range in hunk_ranges(&ops) {
        let ((a0, b0), (a1, b1)) = (positions[range.start], positions[range.end]);
        patch.push_str(&format!(
            "@@ -{} +{} @@\n",
            header(a0, a1 - a0),
            header(b0, b1 - b0)
        ));
        for (op, &(ai, bi)) in ops[range.clone()].iter().zip(&positions[range]) {
            let (mark, line) = match op {
                Op::Equal => (' ', a[ai]),
                Op::Delete => ('-', a[ai]),
                Op::Insert => ('+', b[bi]),
            };
            patch.push(mark);
            patch.push_str(line);
            if !line.ends_with('\n') {
                patch.push_str("\n\\ No newline at end of file\n");
            }
        }
    }
    Some(patch)
}

/// The diff `edits` make to `path` (relative to `root`), or `None` when the
/// file can't be read or the edits don't apply. Not for a link that leads elsewhere:
/// the reviewed code can have a say in the edits, and the patch quotes the file.
pub fn patch_for_edits(root: &Path, path: &str, edits: &[TextEdit]) -> Option<String> {
    if edits.is_empty() {
        return None;
    }
    let file = root.join(path).canonicalize().ok()?;
    if !file.starts_with(root.canonicalize().ok()?) || !file.is_file() {
        return None;
    }
    let old = std::fs::read_to_string(file).ok()?;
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

    #[cfg(unix)]
    #[test]
    fn a_patch_quotes_no_file_from_elsewhere() {
        let all = tempfile::tempdir().unwrap();
        let root = all.path().join("repo");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(all.path().join("secret"), "secret\n").unwrap();
        std::fs::write(root.join("a.rs"), "old\n").unwrap();
        std::os::unix::fs::symlink("../secret", root.join("b.rs")).unwrap();
        let patch = |path: &str| patch_for_edits(&root, path, &[TextEdit { start: 0, end: 3, text: "new".into() }]);
        assert!(patch("a.rs").is_some_and(|patch| patch.contains("-old")));
        assert_eq!([patch("b.rs"), patch("../secret"), patch("none.rs")], [None, None, None]);
    }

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

    /// Applies `patch` to `old` with git and returns the result.
    fn git_apply(old: &str, patch: &str) -> String {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("f.txt"), old).unwrap();
        std::fs::write(dir.path().join("p.diff"), patch).unwrap();
        let output = std::process::Command::new("git")
            .args(["apply", "p.diff"])
            .current_dir(dir.path())
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}\n{patch}",
            String::from_utf8_lossy(&output.stderr)
        );
        std::fs::read_to_string(dir.path().join("f.txt")).unwrap()
    }

    #[test]
    fn far_apart_changes_get_their_own_small_hunks() {
        let old: String = (1..=300).map(|n| format!("line {n}\n")).collect();
        let new = old
            .replace("line 10\n", "line 10\ndefer a.Close()\n")
            .replace("line 150\n", "")
            .replace("line 290\n", "line 290\ndefer b.Close()\n");
        let patch = unified_diff("f.txt", &old, &new).unwrap();
        assert_eq!(
            patch.matches("\n@@ ").count() + usize::from(patch.starts_with("@@")),
            3,
            "{patch}"
        );
        let changed = patch
            .lines()
            .filter(|l| l.starts_with(['+', '-']) && !l.starts_with("+++") && !l.starts_with("---"))
            .count();
        assert_eq!(changed, 3, "{patch}");
        assert!(patch.contains("@@ -8,6 +8,7 @@\n"), "{patch}");
        assert_eq!(git_apply(&old, &patch), new);
    }

    #[test]
    fn small_changes_far_apart_stay_small() {
        let old: String = (0..20_000).map(|line| format!("line {}\n", line % 9_000)).collect();
        let new = old.replacen("line 3\n", "line three\n", 1) + "end\n";
        let new = new.replacen("line 8000\n", "", 1);
        let patch = unified_diff("f.txt", &old, &new).unwrap();
        assert_eq!(patch.lines().filter(|line| line.starts_with(['+', '-'])).count(), 2 + 4, "{patch}");
        assert_eq!(git_apply(&old, &patch), new);
        // Too many changes to look for the shortest way.
        let other: String = (0..5_000).map(|line| format!("other {line}\n")).collect();
        let patch = unified_diff("f.txt", &old, &other).unwrap();
        assert_eq!(git_apply(&old, &patch), other);
    }

    #[test]
    fn random_diffs_are_the_shortest() {
        let mut state = 9u32;
        let mut random = |below: usize| {
            state = state.wrapping_mul(1_103_515_245).wrapping_add(12345);
            (state >> 16) as usize % below
        };
        for _ in 0..3_000 {
            let mut lines = |letters: usize| -> Vec<&str> { (0..random(12)).map(|_| ["a", "b", "c", "d"][random(letters)]).collect() };
            let (x, y) = (lines(4), lines(3));
            let ops = shortest_ops(&x, &y).unwrap();
            let count = |kind: Op| ops.iter().filter(|op| **op == kind).count();
            assert_eq!((count(Op::Equal) + count(Op::Delete), count(Op::Equal) + count(Op::Insert)), (x.len(), y.len()));
            let (mut row, mut column) = (0, 0);
            for op in &ops {
                assert!(*op != Op::Equal || x[row] == y[column], "{x:?} {y:?} {ops:?}");
                row += usize::from(*op != Op::Insert);
                column += usize::from(*op != Op::Delete);
            }
            // The longest common part, by its definition.
            let mut common = vec![vec![0; y.len() + 1]; x.len() + 1];
            for (i, left) in x.iter().enumerate() {
                for (j, right) in y.iter().enumerate() {
                    common[i + 1][j + 1] = if left == right { common[i][j] + 1 } else { common[i][j + 1].max(common[i + 1][j]) };
                }
            }
            assert_eq!(count(Op::Equal), common[x.len()][y.len()], "{x:?} {y:?} {ops:?}");
        }
    }

    /// With and without a newline at the end, and with either line ending.
    #[test]
    fn git_makes_the_same_of_random_diffs() {
        let mut state = 5u32;
        let mut random = |below: usize| {
            state = state.wrapping_mul(1_103_515_245).wrapping_add(12345);
            (state >> 16) as usize % below
        };
        for _ in 0..150 {
            let mut file = || {
                let end = ["\n", "\r\n"][random(2)];
                let lines: Vec<&str> = (0..=random(12)).map(|_| ["a", "", "-- b", "\\ c", "d"][random(5)]).collect();
                lines.join(end) + if random(2) == 0 { "x" } else { end }
            };
            let (old, new) = (file(), file());
            if let Some(patch) = unified_diff("f.txt", &old, &new) {
                assert_eq!(git_apply(&old, &patch), new, "{patch}");
            }
        }
    }

    #[test]
    fn interleaved_edits_apply_cleanly() {
        let old = "a\nb\nc\nd\ne\nf\ng\n";
        let new = "a\nB\nc\nd\nx\ne\ng\nh\n";
        let patch = unified_diff("f.txt", old, new).unwrap();
        assert_eq!(git_apply(old, &patch), new);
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
        // That would create or delete the file.
        assert_eq!((unified_diff("f", "", "b"), unified_diff("f", "a", "")), (None, None));
    }

    #[test]
    fn decodes_base64() {
        assert_eq!(decode_base64("Cg==").unwrap(), b"\n");
        assert_eq!(decode_base64("aGVsbG8=").unwrap(), b"hello");
        assert_eq!(decode_base64("aGk").unwrap(), b"hi");
        assert_eq!(decode_base64("a$=="), None);
    }
}
