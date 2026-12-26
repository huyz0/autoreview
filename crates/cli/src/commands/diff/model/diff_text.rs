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

/// The diff for a model that has no tools and is asked about `path`: all of
/// it if it is small enough, otherwise that file's part and the names of the
/// other changed files.
pub(super) fn diff_about(
    repo_root: &Path,
    base_ref: &str,
    head_ref: &str,
    files: &[autoreview_core::FileChange],
    path: &str,
) -> String {
    let fits = |diff: &String| diff.chars().count() <= MAX_INLINE_DIFF_CHARS;
    if let Some(diff) = review_diff(repo_root, base_ref, head_ref).ok().filter(fits) {
        return number_diff_lines(&diff);
    }
    let (about, others): (Vec<_>, Vec<_>) = files.iter().cloned().partition(|file| file.path == path);
    // With both names git shows a renamed file as changed, not as new.
    let names: Vec<_> = about.iter().flat_map(|file| [Some(file.path.as_str()), file.old_path.as_deref()]).flatten().collect();
    let part = if names.is_empty() { None } else { review_diff_for_paths(repo_root, base_ref, head_ref, &names).ok().filter(fits) };
    let Some(part) = part else {
        return format!("(The diff is too large to show. Changed files:\n{})", file_list(files));
    };
    format!(
        "{}\n(The rest of the diff is too large to show. Other changed files:\n{})",
        number_diff_lines(&part),
        file_list(&others)
    )
}

fn file_list(files: &[autoreview_core::FileChange]) -> String {
    files
        .iter()
        .map(|f| format!("- {} (+{} -{})", f.path, f.additions, f.deletions))
        .collect::<Vec<_>>()
        .join("\n")
}

pub(super) fn changed_file_context(files: &[autoreview_core::FileChange]) -> String {
    let file_list = file_list(files);
    format!("The diff is too large to inline here. Changed files:\n{file_list}\n\nUse Read/Grep to inspect the files you need.")
}

#[cfg(test)]
mod about_tests {
    use std::process::Command;

    use autoreview_core::FileChange;

    /// The diff about each of `paths` after a change of `lines` lines in
    /// `big.txt` and a rename with one new line in `new.txt`.
    fn about(lines: usize, paths: [&str; 3]) -> [String; 3] {
        let repo = tempfile::tempdir().unwrap();
        let git = |args: &[&str]| {
            let identity = ["-c", "user.name=t", "-c", "user.email=t@example.invalid"];
            assert!(Command::new("git").args(identity).args(args).current_dir(repo.path()).status().unwrap().success());
        };
        let write = |name: &str, text: String| std::fs::write(repo.path().join(name), text).unwrap();
        git(&["init", "-q"]);
        write("old.txt", "same\n".repeat(20));
        git(&["add", "-A"]);
        git(&["commit", "-qm", "base"]);
        git(&["mv", "old.txt", "new.txt"]);
        write("new.txt", "same\n".repeat(20) + "added\n");
        write("big.txt", "a line of the big file\n".repeat(lines));
        git(&["add", "-A"]);
        git(&["commit", "-qm", "head"]);
        let change = |path: &str, old_path: Option<&str>| FileChange {
            path: path.into(),
            old_path: old_path.map(Into::into),
            additions: 1,
            deletions: 0,
        };
        let files = [change("big.txt", None), change("new.txt", Some("old.txt"))];
        paths.map(|path| super::diff_about(repo.path(), "HEAD~1", "HEAD", &files, path))
    }

    #[test]
    fn a_small_diff_is_shown_whole() {
        let [new, big, other] = about(2, ["new.txt", "big.txt", "other.txt"]);
        assert!(new.contains("+ added") && new.contains("+ a line of the big file"), "{new}");
        assert!(new == big && big == other);
    }

    #[test]
    fn a_large_diff_is_shown_for_the_file_it_is_about() {
        let [new, big, other] = about(2_000, ["new.txt", "big.txt", "other.txt"]);
        assert!(new.contains("+ added") && new.contains("rename from old.txt") && new.contains("- big.txt"), "{new}");
        assert!(!new.contains("a line of the big file") && !new.contains("- new.txt"), "{new}");
        for text in [big, other] {
            assert!(text.contains("too large to show") && text.contains("- big.txt") && !text.contains("Read/Grep"), "{text}");
        }
    }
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
