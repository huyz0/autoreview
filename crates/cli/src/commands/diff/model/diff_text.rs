//! The diff text handed to model stages: inlined with new-file line
//! numbers when it is small enough, otherwise a list of changed files.

use std::path::Path;
use std::process::Command;

const MAX_INLINE_DIFF_CHARS: usize = 20_000;

/// The diff text handed to specialists: inline if small enough, otherwise
/// just the changed-file list (the specialist can still Read/Grep the repo
/// itself for anything it needs — this only bounds what's pushed into the
/// prompt up front, per the plan's "inline up to a threshold, paths beyond it").
pub(super) fn diff_context(
    repo_root: &Path,
    base_ref: &str,
    head_ref: &str,
    files: &[autoreview_core::FileChange],
) -> String {
    review_diff(repo_root, base_ref, head_ref).ok().map_or_else(|| changed_file_context(files), |text| inline_diff(text, files))
}

pub(super) fn review_diff(repo_root: &Path, base_ref: &str, head_ref: &str) -> anyhow::Result<String> {
    review_diff_for_paths(repo_root, base_ref, head_ref, &[])
}

pub(super) fn review_diff_for_paths(
    repo_root: &Path,
    base_ref: &str,
    head_ref: &str,
    paths: &[&str],
) -> anyhow::Result<String> {
    let output = Command::new("git")
        .args([
            "--literal-pathspecs",
            "diff",
            "--no-ext-diff",
            "--no-textconv",
            &format!("{base_ref}...{head_ref}"),
            "--",
        ])
        .args(paths)
        .current_dir(repo_root)
        .output()?;
    anyhow::ensure!(output.status.success(), "Could not read the reviewed diff: {}", String::from_utf8_lossy(&output.stderr).trim());
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

pub(super) fn inline_diff(text: String, files: &[autoreview_core::FileChange]) -> String {
    if text.chars().count() <= MAX_INLINE_DIFF_CHARS {
        number_diff_lines(&text)
    } else {
        changed_file_context(files)
    }
}

/// Prefixes each hunk line with its line number in the new file, so a model
/// can cite locations without counting from the `@@` header. Removed lines
/// have no new-file line and get a blank number. File and hunk headers pass
/// through unchanged.
fn number_diff_lines(diff: &str) -> String {
    let mut out = String::with_capacity(diff.len() + diff.len() / 4);
    let mut next_new: Option<u32> = None;
    for line in diff.split_inclusive('\n') {
        if let Some(header) = line.strip_prefix("@@ ") {
            next_new = header
                .split_whitespace()
                .find_map(|part| part.strip_prefix('+'))
                .and_then(|range| range.split(',').next())
                .and_then(|start| start.parse().ok());
            out.push_str(line);
            continue;
        }
        let Some(number) = next_new else {
            out.push_str(line);
            continue;
        };
        match line.as_bytes().first() {
            Some(b'+') => {
                out.push_str(&format!("{number:>6} + {}", &line[1..]));
                next_new = Some(number + 1);
            }
            Some(b' ') => {
                out.push_str(&format!("{number:>6}   {}", &line[1..]));
                next_new = Some(number + 1);
            }
            Some(b'-') => out.push_str(&format!("{:>6} - {}", "", &line[1..])),
            Some(b'\\') => out.push_str(line),
            _ => {
                // A new file header ("diff --git") ends the hunk.
                next_new = None;
                out.push_str(line);
            }
        }
    }
    out
}

pub(super) fn changed_file_context(files: &[autoreview_core::FileChange]) -> String {
    let file_list: String = files
        .iter()
        .map(|f| format!("- {} (+{} -{})", f.path, f.additions, f.deletions))
        .collect::<Vec<_>>()
        .join("\n");
    format!("The diff is too large to inline here. Changed files:\n{file_list}\n\nUse Read/Grep to inspect the files you need.")
}

#[cfg(test)]
mod numbering_tests {
    #[test]
    fn numbers_new_file_lines_and_leaves_headers_alone() {
        let diff = "diff --git a/a.rs b/a.rs\n--- a/a.rs\n+++ b/a.rs\n@@ -10,3 +10,3 @@ fn f() {\n keep\n-old\n+new\n tail\n\\ No newline at end of file\ndiff --git a/b.rs b/b.rs\n";
        assert_eq!(
            super::number_diff_lines(diff),
            "diff --git a/a.rs b/a.rs\n--- a/a.rs\n+++ b/a.rs\n@@ -10,3 +10,3 @@ fn f() {\n    10   keep\n       - old\n    11 + new\n    12   tail\n\\ No newline at end of file\ndiff --git a/b.rs b/b.rs\n"
        );
    }

    #[test]
    fn a_single_line_hunk_has_no_count() {
        assert_eq!(
            super::number_diff_lines("@@ -0,0 +1 @@\n+only\n"),
            "@@ -0,0 +1 @@\n     1 + only\n"
        );
    }
}
