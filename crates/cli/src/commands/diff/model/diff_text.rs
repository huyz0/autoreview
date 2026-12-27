//! The diff text handed to model stages: inlined with new-file line
//! numbers when it is small enough, otherwise a list of changed files.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;

const MAX_INLINE_DIFF_CHARS: usize = 20_000;
const MAX_LISTED_FILES: usize = 500;
const LEFT_OUT: &str = "(lines left out)\n";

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
            "-c",
            "core.quotePath=false",
            // Or a blank line would look like the end of a hunk.
            "-c",
            "diff.suppressBlankEmpty=false",
            "diff",
            "--no-color",
            "--find-renames",
            "--src-prefix=a/",
            "--dst-prefix=b/",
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

/// The diff for a model that is asked about `line` of `path`: all of it if it is small enough. Otherwise that file's part, cut
/// around the line if need be, and as much of the other files as fits.
pub(in crate::commands) fn diff_about(
    repo_root: &Path,
    base_ref: &str,
    head_ref: &str,
    files: &[autoreview_core::FileChange],
    (path, line): (&str, u32),
) -> String {
    let Ok(whole) = review_diff(repo_root, base_ref, head_ref) else {
        return format!("(The diff could not be read. Changed files:\n{})", short_file_list(files));
    };
    if whole.chars().count() <= MAX_INLINE_DIFF_CHARS {
        return number_diff_lines(&whole);
    }
    let shown = part_about(&whole, path, line);
    format!(
        "{shown}\n(Only a part of the diff is shown, as it is too large. Tests or documents that are not shown may say more about what is meant to change. All changed files:\n{})",
        short_file_list(files)
    )
}

fn part_about(whole: &str, path: &str, line: u32) -> String {
    let path = path.trim_start_matches("./");
    let (about, others): (Vec<_>, Vec<_>) = split_by_file(whole).into_iter().partition(|part| is_about(part, path));
    // Leaves room for other files.
    let shown = cut_around(&number_diff_lines(&about.concat()), line, MAX_INLINE_DIFF_CHARS / 4 * 3);
    let room = MAX_INLINE_DIFF_CHARS.saturating_sub(shown.len());
    shown + &most_telling(&others, room)
}

/// As much of `files` as fits in `room`. Changed tests come first, as they
/// say best what the change is meant to do, then the others.
fn most_telling(files: &[&str], mut room: usize) -> String {
    let (tests, others): (Vec<_>, Vec<_>) = files.iter().map(|file| number_diff_lines(file)).partition(|file| is_test(file));
    let (whole_tests, large_tests) = whole_files(tests, &mut room);
    let hunks = some_hunks(&large_tests, &mut room);
    whole_tests + &hunks + &whole_files(others, &mut room).0
}

/// The files that fit in `room` whole, small ones first, and the rest.
fn whole_files(mut files: Vec<String>, room: &mut usize) -> (String, Vec<String>) {
    files.sort_by_key(String::len);
    let (mut shown, mut rest) = (String::new(), Vec::new());
    for file in files {
        if file.len() <= *room {
            *room -= file.len();
            shown.push_str(&file);
        } else {
            rest.push(file);
        }
    }
    (shown, rest)
}

/// The hunks of `files` that take lines away and fit in `room`, small ones
/// first. They hold what used to be expected; hunks that only add are left
/// out for the sake of other files, which can say what is meant as well.
fn some_hunks(files: &[String], room: &mut usize) -> String {
    let files: Vec<_> = files.iter().map(|file| split_before(file, "@@ ")).collect();
    let mut order = Vec::new();
    for (index, file) in files.iter().enumerate() {
        // The first piece is the file's header.
        for (at, hunk) in file.iter().enumerate().skip(1) {
            if hunk.lines().any(|line| line.starts_with("       - ")) {
                order.push((hunk.len(), index, at));
            }
        }
    }
    order.sort_unstable();
    let mut chosen: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); files.len()];
    for (len, index, at) in order {
        // Each hunk can leave a gap behind it, and the first one before it.
        let header = if chosen[index].is_empty() { files[index][0].len() + LEFT_OUT.len() } else { 0 };
        let cost = header + len + LEFT_OUT.len();
        if cost <= *room {
            *room -= cost;
            chosen[index].insert(at);
        }
    }
    let mut shown = String::new();
    for (file, chosen) in files.iter().zip(&chosen).filter(|(_, chosen)| !chosen.is_empty()) {
        shown.push_str(file[0]);
        for (at, hunk) in file.iter().enumerate().skip(1) {
            if chosen.contains(&at) {
                shown.push_str(hunk);
            } else if at == 1 || chosen.contains(&(at - 1)) {
                shown.push_str(LEFT_OUT);
            }
        }
    }
    shown
}

/// The parts of a diff that are about one file each. No line of a file's
/// contents starts like a header, as each has a mark in front.
fn split_by_file(diff: &str) -> Vec<&str> {
    split_before(diff, "diff --git ")
}

/// `text` in pieces that start with each line that starts with `mark`.
fn split_before<'a>(text: &'a str, mark: &str) -> Vec<&'a str> {
    let starts: Vec<_> = std::iter::once(0)
        .chain(text.match_indices(&format!("\n{mark}")).map(|(at, _)| at + 1))
        .chain([text.len()])
        .collect();
    starts.windows(2).map(|range| &text[range[0]..range[1]]).collect()
}

/// The lines of a file's part of a diff before its first hunk. Git ends a
/// name that has spaces with a tab, which is left out.
fn header(part: &str) -> impl Iterator<Item = &str> {
    part.lines().take_while(|line| !line.starts_with("@@ ")).map(|line| line.trim_end_matches('\t'))
}

fn is_test(part: &str) -> bool {
    header(part)
        .filter_map(|line| line.strip_prefix("+++ b/").or_else(|| line.strip_prefix("--- a/")))
        .any(autoreview_core::is_test_source)
}

/// Whether a file's part of a diff is about `path`, by its header.
fn is_about(part: &str, path: &str) -> bool {
    let quoted = in_quotes(path);
    if quoted != path {
        // Git writes such a name in quotes, the `b/` as well.
        let starts = ["+++ \"b/", "--- \"a/", "rename to \"", "copy to \""];
        return header(part).any(|line| starts.iter().any(|start| line.strip_prefix(start).and_then(|rest| rest.strip_suffix('"')) == Some(&quoted)));
    }
    let whole = format!("diff --git a/{path} b/{path}");
    let deleted = format!("--- a/{path}");
    let names = ["+++ b/", "rename to ", "copy to "];
    let header: Vec<_> = header(part).collect();
    header.contains(&whole.as_str())
        || header.contains(&deleted.as_str()) && header.contains(&"+++ /dev/null")
        || header.iter().any(|line| names.iter().any(|name| line.strip_prefix(name) == Some(path)))
}

/// What git writes for `path` between quotes, if it needs any.
fn in_quotes(path: &str) -> String {
    let mut out = String::new();
    for c in path.chars() {
        match c {
            '"' | '\\' => out.extend(['\\', c]),
            // `\a` to `\r`, and the rest as a number.
            '\u{7}'..='\r' => out.extend(['\\', b"abtnvfr"[c as usize - 7] as char]),
            c if c.is_ascii_control() => out.push_str(&format!("\\{:03o}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// The lines of one file's numbered diff that are nearest to `line` of the
/// new file, about `limit` bytes of them, under the file's header.
fn cut_around(diff: &str, line: u32, limit: usize) -> String {
    if diff.len() <= limit {
        return diff.to_string();
    }
    let lines: Vec<_> = diff.split_inclusive('\n').map(shorten).collect();
    let first = lines.iter().position(|text| text.starts_with("@@ ")).unwrap_or(0);
    let nearest = (first..lines.len())
        .filter_map(|at| Some((new_line_number(&lines[at])?.abs_diff(line), at)))
        .min()
        .map_or(first, |(_, at)| at);
    let (mut from, mut to) = (nearest, nearest);
    let mut room = limit;
    // One line before and one after in turn, until neither fits.
    loop {
        let before = (from > first).then(|| from - 1).filter(|at| lines[*at].len() <= room);
        if let Some(at) = before {
            from = at;
            room -= lines[at].len();
        }
        let after = Some(to).filter(|at| *at < lines.len() && lines[*at].len() <= room);
        if let Some(at) = after {
            to = at + 1;
            room -= lines[at].len();
        }
        if before.is_none() && after.is_none() {
            break;
        }
    }
    let gap = |cut: bool| if cut { LEFT_OUT } else { "" };
    format!("{}{}{}{}", lines[..first].concat(), gap(from > first), lines[from..to].concat(), gap(to < lines.len()))
}

/// The number that `number_diff_lines` put before a line of the new file.
fn new_line_number(text: &str) -> Option<u32> {
    let text = text.trim_start();
    text[..text.find(' ')?].parse().ok()
}

/// A line without the end of a very long one, such as minified code.
fn shorten(line: &str) -> Cow<'_, str> {
    const LONGEST: usize = 2_000;
    if line.len() <= LONGEST {
        return line.into();
    }
    let end = (0..=LONGEST).rev().find(|at| line.is_char_boundary(*at)).unwrap_or(0);
    format!("{} (rest of the line left out)\n", &line[..end]).into()
}

fn file_list(files: &[autoreview_core::FileChange]) -> String {
    files
        .iter()
        .map(|f| format!("- {} (+{} -{})", f.path, f.additions, f.deletions))
        .collect::<Vec<_>>()
        .join("\n")
}

/// `file_list` for a prompt that also shows the part that matters. Thousands
/// of names would say little more.
fn short_file_list(files: &[autoreview_core::FileChange]) -> String {
    match files.get(..MAX_LISTED_FILES) {
        Some(first) if first.len() < files.len() => format!("{}\n- and {} more", file_list(first), files.len() - first.len()),
        _ => file_list(files),
    }
}

pub(super) fn changed_file_context(files: &[autoreview_core::FileChange]) -> String {
    let file_list = file_list(files);
    format!("The diff is too large to inline here. Changed files:\n{file_list}\n\nUse Read/Grep to inspect the files you need.")
}

#[cfg(test)]
mod about_tests {
    use std::process::Command;

    use autoreview_core::FileChange;

    /// The diffs about some lines, after a change that adds `lines` lines
    /// to `big.txt`, one to a renamed file, and one to a test.
    fn about<const N: usize>(lines: usize, places: [(&str, u32); N]) -> [String; N] {
        let repo = tempfile::tempdir().unwrap();
        let git = |args: &[&str]| {
            assert!(Command::new("git").args(args).current_dir(repo.path()).status().unwrap().success());
        };
        let write = |name: &str, text: String| std::fs::write(repo.path().join(name), text).unwrap();
        git(&["init", "-q"]);
        for setting in ["user.name=t", "user.email=t@example.invalid", "color.ui=always", "diff.renames=false", "diff.noprefix=true", "diff.suppressBlankEmpty=true"] {
            let (key, value) = setting.split_once('=').unwrap();
            git(&["config", key, value]);
        }
        write("old.txt", "same\n".repeat(19) + "\n");
        write("usunięty.txt", "gone\n".repeat(3_000));
        git(&["add", "-A"]);
        git(&["commit", "-qm", "base"]);
        git(&["mv", "old.txt", "new.txt"]);
        write("new.txt", "same\n".repeat(19) + "\nadded\n");
        git(&["rm", "-q", "usunięty.txt"]);
        write("big.txt", (1..=lines).map(|line| format!("line {line} of the big file\n")).collect());
        write("test.txt", "the test\n".into());
        git(&["add", "-A"]);
        git(&["commit", "-qm", "head"]);
        let change = |path: &str, old_path: Option<&str>| FileChange {
            path: path.into(),
            old_path: old_path.map(Into::into),
            additions: 1,
            deletions: 0,
        };
        let files = [change("big.txt", None), change("new.txt", Some("old.txt")), change("test.txt", None)];
        places.map(|place| super::diff_about(repo.path(), "HEAD~1", "HEAD", &files, place))
    }

    /// Git's own quotes, for all that needs them.
    #[test]
    fn a_name_that_git_quotes_is_known() {
        let repo = tempfile::tempdir().unwrap();
        let git = |args: &[&str]| {
            let output = Command::new("git").args(["-c", "user.name=t", "-c", "user.email=t@example.invalid"]).args(args).current_dir(repo.path()).output().unwrap();
            assert!(output.status.success());
        };
        git(&["init", "-q"]);
        git(&["commit", "-q", "--allow-empty", "-m", "base"]);
        let special = (1..=0x20).chain([b'"', b'\\', 0x7f]).map(|byte| format!("a{}b.go", byte as char));
        let names: Vec<String> = special.chain(["é\"b.go".into()]).collect();
        for name in &names {
            std::fs::write(repo.path().join(name), "x\n").unwrap();
        }
        git(&["add", "-A"]);
        git(&["commit", "-qm", "head"]);
        let added = super::review_diff(repo.path(), "HEAD~1", "HEAD").unwrap();
        git(&["rm", "-q", "--", "a*", "é*"]);
        git(&["commit", "-qm", "none"]);
        let deleted = super::review_diff(repo.path(), "HEAD~1", "HEAD").unwrap();
        for diff in [added, deleted] {
            for name in &names {
                assert_eq!(super::split_by_file(&diff).iter().filter(|part| super::is_about(part, name)).count(), 1, "{name:?} {diff}");
            }
        }
    }

    #[test]
    fn a_long_list_of_files_is_cut() {
        let change = |at: usize| FileChange { path: format!("{at}.txt"), old_path: None, additions: 1, deletions: 0 };
        let files: Vec<_> = (1..=502).map(change).collect();
        let list = |count: usize| super::short_file_list(&files[..count]);
        assert!(list(500).ends_with("- 500.txt (+1 -0)"));
        assert!(list(502).ends_with("- 500.txt (+1 -0)\n- and 2 more"));
        assert!(list(3).ends_with("- 3.txt (+1 -0)"));
        // A reviewer has nothing else to go by.
        assert!(super::changed_file_context(&files).contains("- 502.txt"));
    }

    #[test]
    fn a_small_diff_is_shown_whole() {
        let [new, other] = about(2, [("new.txt", 21), ("other.txt", 1)]);
        assert!(new.contains("    21 + added") && new.contains("+ line 2 of the big file") && !new.contains("Only a part"), "{new}");
        assert_eq!(new, other);
    }

    #[test]
    fn of_a_large_diff_the_file_it_is_about_and_small_ones_are_shown() {
        for text in about(5_000, [("new.txt", 21), ("./new.txt", 21), ("other.txt", 1)]) {
            assert_eq!(text.matches("+ added").count(), 1, "{text}");
            assert!(text.contains("rename from old.txt") && text.contains("+ the test"), "{text}");
            assert!(!text.contains("of the big file") && text.contains("- big.txt"), "{text}");
            assert!(!text.contains("Read/Grep"), "{text}");
        }
    }

    #[test]
    fn a_file_that_is_too_large_itself_is_cut_around_the_line() {
        let [start, middle, end, beyond] =
            about(5_000, [("big.txt", 1), ("big.txt", 2_500), ("./big.txt", 5_000), ("big.txt", 9_000)]);
        for (text, line, cuts) in [(&start, 1, 1), (&middle, 2_500, 2), (&end, 5_000, 1), (&beyond, 5_000, 1)] {
            assert!(text.contains(&format!("{line:>6} + line {line} of the big file\n")), "{line}: {text}");
            assert!(text.contains("+++ b/big.txt"), "{text}");
            assert_eq!(text.matches("(lines left out)").count(), cuts, "{line}");
            assert!(text.contains("+ the test") && text.contains("+ added"), "small files still fit: {text}");
            assert!((super::MAX_INLINE_DIFF_CHARS / 2..super::MAX_INLINE_DIFF_CHARS).contains(&text.len()));
        }
    }

    /// A file's part of a diff with these hunks.
    fn part(path: &str, hunks: &[String]) -> String {
        let hunks: String = hunks.iter().map(|hunk| format!("@@ -1,9 +1,9 @@\n{hunk}")).collect();
        format!("diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n{hunks}")
    }

    #[test]
    fn of_other_files_the_changed_tests_come_first() {
        let whole = [
            part("src/a.py", &["+asked\n".repeat(700)]),
            part("CHANGELOG", &["+what changes\n".into()]),
            part("docs/a.md", &["+document\n".repeat(400)]),
            part("tests/test_a.py", &["+a new test\n".repeat(300), "-old result\n+new result\n".into(), "+more\n".repeat(5_000)]),
            part("tests/test b.py\t", &["-another\n".repeat(150)]),
        ]
        .concat();
        let shown = super::part_about(&whole, "src/a.py", 3);
        let count = |text: &str| shown.matches(text).count();
        assert_eq!((count("+ asked"), count(" - another")), (700, 150), "{shown}");
        assert_eq!((count(" - old result"), count("+ a new test"), count("+ more")), (1, 0, 0), "{shown}");
        assert_eq!((count("(lines left out)"), count("+++ b/tests/test_a.py")), (2, 1), "{shown}");
        assert_eq!((count("+ what changes"), count("docs/a.md")), (1, 0), "{shown}");
        assert!(shown.len() <= super::MAX_INLINE_DIFF_CHARS, "{}", shown.len());
        let at = |text: &str| shown.find(text);
        assert!(at("+ asked") < at(" - another") && at(" - another") < at(" - old result") && at(" - old result") < at("CHANGELOG"));
    }

    #[test]
    fn whole_tests_come_before_parts_of_large_ones_and_small_ones_first() {
        let hunk = |lines: usize| format!("-old {lines}\n{}", "+new\n".repeat(lines));
        let large = part("a_test.go", &["+added\n".repeat(20), hunk(40), "+added\n".repeat(60)]);
        let [small, medium] = [30, 32].map(|lines| part(&format!("b{lines}_test.go"), &[hunk(lines)]));
        let only = super::most_telling(&[&large], 1_000);
        assert!(only.contains(" - old 40") && !only.contains("+ added"), "{only}");
        assert_eq!(only.matches("(lines left out)").count(), 2, "{only}");
        // Exactly as much room as the hunk with its header and marks takes.
        assert_eq!(super::most_telling(&[&large], only.len()), only);
        assert_eq!(super::most_telling(&[&large], only.len() - 1), "");
        let both = super::most_telling(&[&large, &medium, &small], 600);
        assert!(both.contains(" - old 30") && !both.contains(" - old 32") && !both.contains(" - old 40"), "{both}");
    }

    #[test]
    fn many_small_hunks_stay_within_the_room() {
        let test = part("a_test.go", &std::array::from_fn::<_, 200, _>(|at| format!("-\n+{}\n", "x".repeat(at % 2 * 30))));
        let shown = super::most_telling(&[&test], 5_000);
        assert!(shown.len() <= 5_000 && shown.len() > 4_800, "{}", shown.len());
        assert!(shown.matches("(lines left out)").count() > 20, "{shown}");
        // Data of tests is not a test.
        let data = part("tests/all.json", &std::array::from_fn::<_, 200, _>(|_| "-1\n+2\n".into()));
        let deleted = "diff --git a/tests/b.py b/tests/b.py\n--- a/tests/b.py\n+++ /dev/null\n@@ -1 +0,0 @@\n-gone\n";
        let shown = super::most_telling(&[&data, &test, deleted], 5_000);
        assert!(shown.contains(" - gone") && shown.contains("a_test.go") && !shown.contains("all.json"), "{shown}");
    }

    #[test]
    fn hunks_that_take_expected_results_away_come_before_new_tests() {
        let hunk = |lines: usize| format!("-old {lines}\n{}", "+new\n".repeat(lines));
        let test = part("a_test.go", &["+added\n".repeat(20), hunk(40), "+added\n".repeat(20), "+added\n".repeat(20)]);
        let shown = super::most_telling(&[&test, "diff --git a/x b/x\nBinary files differ\n"], 900);
        assert!(shown.contains(" - old 40") && !shown.contains("+ added"), "{shown}");
        assert_eq!(shown.matches("(lines left out)").count(), 2, "{shown}");
        assert!(shown.contains("Binary files differ\n"), "{shown}");
        assert_eq!(super::most_telling(&[&test], 100), "");
        // A test that fits whole goes before the small hunks of one that
        // doesn't.
        let whole = part("b_test.go", &[hunk(60)]);
        let shown = super::most_telling(&[&test, &whole], 1_000);
        assert!(shown.contains(" - old 60") && !shown.contains(" - old 40"), "{shown}");
    }

    #[test]
    fn a_deleted_file_is_shown_from_its_start() {
        let [text] = about(5_000, [("usunięty.txt", 7)]);
        assert!(text.starts_with("diff --git a/usunięty.txt b/usunięty.txt\n") && text.contains(" - gone\n"), "{text}");
    }

    #[test]
    fn a_part_is_found_by_the_name_of_its_file() {
        let named = |header: &str| super::is_about(&format!("{header}\n@@ -1 +1 @@\n+++ b/other\n"), "a b.txt");
        assert!(named("diff --git a/x b/a b.txt\nrename from x\nrename to a b.txt"));
        assert!(named("diff --git a/a b.txt b/a b.txt\nold mode 100644\nnew mode 100755"));
        assert!(named("diff --git a/a b.txt b/a b.txt\n--- a/a b.txt\t\n+++ /dev/null"));
        assert!(!named("diff --git a/a b.txt/c b/a b.txt/c\n--- /dev/null\n+++ b/a b.txt/c\t"));
        assert!(!named("diff --git a/a b.txt b/x\nrename from a b.txt\nrename to x\n--- a/a b.txt\t\n+++ b/x"));
        assert!(!super::is_about("diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -1 +1 @@\n+++ b/a b.txt\n", "a b.txt"));
    }

    #[test]
    fn a_very_long_line_is_shown_in_part() {
        let long = "ż".repeat(20_000);
        let diff = format!("+++ b/a.js\n@@ -0,0 +1,3 @@\n     1 + first\n1234567 + {long}\n1234568 + last\n");
        let cut = super::cut_around(&diff, 1_234_567, 10_000);
        assert!(cut.contains("1234567 + żżż") && cut.contains("(rest of the line left out)\n1234568 + last"), "{cut}");
        assert!(cut.len() < 3_000);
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
