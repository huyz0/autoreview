use std::process::Command;

use super::*;

const FILE: &str = "package demo\n\nfunc A() int {\n\treturn 1\n}\n\nfunc B() int {\n\treturn 1\n}\n-- end\n";

fn rebuilt(path: &str, content: &str, patch: &str) -> Result<String, String> {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join(path);
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    std::fs::write(file, content).unwrap();
    commit(dir.path());
    rebuild(dir.path(), path, patch)
}

fn commit(dir: &Path) {
    for args in [["init", "-q"], ["add", "."]] {
        assert!(Command::new("git").current_dir(dir).args(args).status().unwrap().success());
    }
}

/// The patch shows lines of the file, so it must be one of the project's.
#[cfg(unix)]
#[test]
fn only_committed_files_are_read() {
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("project");
    for name in ["secret.go", "project/a.go", "project/deep/b.go"] {
        std::fs::create_dir_all(dir.path().join(name).parent().unwrap()).unwrap();
        std::fs::write(dir.path().join(name), "a\nb\n").unwrap();
    }
    std::os::unix::fs::symlink(dir.path(), project.join("link")).unwrap();
    std::os::unix::fs::symlink("a.go", project.join("same.go")).unwrap();
    commit(&project);
    std::fs::write(project.join("new.go"), "a\nb\n").unwrap();
    let absolute = dir.path().join("secret.go").to_str().unwrap().to_string();
    for path in ["../secret.go", "link/secret.go", "link/../a.go", "same.go", "new.go", "deep/../a.go", "none.go", &absolute] {
        let patch = format!("--- a/{path}\n+++ b/{path}\n@@ -1 +1 @@\n-a\n+c\n");
        assert_eq!(rebuild(&project, path, &patch), Err(format!("{path} is not a committed file")));
    }
    assert!(rebuild(&project, "deep/b.go", "--- a/deep/b.go\n+++ b/deep/b.go\n@@ -1 +1 @@\n-a\n+c\n").is_ok());
}

/// What a model gets wrong about the form doesn't matter if it is clear which
/// lines are meant.
#[test]
fn a_patch_with_clear_lines_is_rebuilt() {
    let right = unified_diff("a b.go", FILE, &FILE.replacen("1", "2", 1)).unwrap();
    let edit = " func A() int {\n-\treturn 1\n+\treturn 2\n";
    for patch in [
        format!("--- a/a b.go\n+++ b/a b.go\n@@ -3,2 +3,2 @@\n{edit}"),
        format!("--- a/a b.go\t\n+++ b/a b.go\t\n@@ -703,9 +1,2 @@ x\n{edit}"),
        format!("--- a b.go\t2024-01-01\n+++ a b.go\n@@ ... @@\n{edit}\n\n"),
        format!("diff --git a/a b.go b/a b.go\nindex 1..2 100644\n--- a/a b.go\n+++ b/a b.go\n@@ -3 +3 @@\n{edit} }}\n\n func B() int {{\n"),
    ] {
        assert_eq!(rebuilt("a b.go", FILE, &patch), Ok(right.clone()), "{patch}");
    }
    let both = "--- a/a.go\n+++ b/a.go\n@@ -10 +10 @@\n--- end\n+++ end\n@@ -1 +1 @@\n-package demo\n+package main\n";
    let after = FILE.replace("-- end", "++ end").replace("demo", "main");
    assert_eq!(rebuilt("a.go", FILE, both), Err("it changes end, not only a.go".into()), "looks like the names of another file");
    let both = both.replace("++ end\n@@", "++ end\n \n@@").replace("--- end", " }\n--- end");
    assert!(rebuilt("a.go", FILE, &both).unwrap_err().contains("not in a.go"));
    let both = both.replace("++ end\n \n@@", "++ end\n\n@@");
    assert_eq!(rebuilt("a.go", FILE, &both), Ok(unified_diff("a.go", FILE, &after).unwrap()));
}

#[test]
fn a_patch_that_is_unclear_or_does_more_is_not_used() {
    let names = "--- a/a.go\n+++ b/a.go\n";
    let edit = format!("{names}@@ -3,2 +3,2 @@\n func A() int {{\n-\treturn 1\n+\treturn 2\n");
    for (patch, why) in [
        (format!("{names}@@ -4 +4 @@\n-\treturn 1\n+\treturn 2\n"), "are in a.go 2 times"),
        (format!("{names}@@ -4 +4 @@\n-return 1\n+return 2\n"), "are not in a.go: `return 1`"),
        (format!("{names}@@ -4 +4 @@\n-{}\n-# b\n+x\n", "é".repeat(90)), &format!("are not in a.go: `{}…`", "é".repeat(80))),
        (format!("{names}@@ -4,0 +4 @@\n+\treturn 2\n"), "without saying where"),
        (format!("{names}@@ -1 +1 @@\n-package demo\n+package demo\n"), "changes nothing"),
        (edit.clone() + "@@ -4 +4,2 @@\n \treturn 2\n+x\n", "are not in a.go"),
        (edit.clone() + "@@ -3 +3 @@\n-func A() int {\n+func C() int {\n", "the same lines of a.go twice"),
        (edit.clone() + "--- a/b.go\n+++ b/b.go\n@@ -1 +1 @@\n-a\n+b\n", "it changes b.go, not only a.go"),
        (edit.clone() + "--- /dev/null\n+++ b/b.go\n@@ -0,0 +1 @@\n+b\n", "it creates b.go"),
        ("--- a/a.go\n+++ /dev/null\n@@ -1 +0,0 @@\n-package demo\n".into(), "it deletes a.go"),
        (edit.clone() + "diff --git a/b.go b/b.go\nold mode 100644\nnew mode 100755\n", "does more than edit a.go: `old mode 100644`"),
        (edit.clone() + "diff --git a/b.png b/b.png\nindex 1..2\n", "does more than edit a.go"),
        (edit.clone() + "diff --git a/b.go b/b.go\ndiff --git a/a.go b/a.go\n", "does more than edit a.go"),
        (format!("diff --git a/b.go b/a.go\nrename from b.go\nrename to a.go\n{edit}"), "`rename from b.go`"),
        (edit.replace(" func", "func"), "can't be read: `func A() int {`"),
        (edit.clone() + "\\ No newline at end of file\n", "has no line ending"),
        (edit.trim_end().into(), "has no line ending"),
        ("@@ -1 +1 @@\n-a\n+b\n".into(), "can't be read"),
        ("Use `>` here.".into(), "can't be read"),
        (names.into(), "can't be read"),
        (String::new(), "can't be read"),
    ] {
        let error = rebuilt("a.go", FILE, &patch).expect_err(&patch);
        assert!(error.contains(why), "{error}\n{patch}");
    }
    assert!(rebuilt("a_test.go", FILE, &edit.replace("a.go", "a_test.go")).unwrap_err().contains("not program code"));
    // Nothing says whether the last line should get a line ending.
    let last = format!("{names}@@ -11 +11 @@\n--- end\n+-- End\n");
    assert!(rebuilt("a.go", FILE.trim_end(), &last).is_err());
    assert!(rebuilt("a.go", FILE.trim_end(), &edit).unwrap().ends_with("+\treturn 2\n }\n \n func B() int {\n"));
}

#[test]
fn a_patch_may_leave_out_carriage_returns() {
    let patch = "--- a/a.go\n+++ b/a.go\n@@ -1 +1 @@\n one\n-two\n+2\n+3\n";
    let right = " one\r\n-two\r\n+2\r\n+3\r\n";
    assert!(rebuilt("a.go", "one\r\ntwo\r\n", patch).unwrap().ends_with(right));
    assert!(rebuilt("a.go", "one\r\ntwo\r\n", &patch.replace('\n', "\r\n")).unwrap().ends_with(right));
    // Which ending the new lines should have isn't clear.
    assert!(rebuilt("a.go", "one\r\ntwo\r\n\n", patch).is_err());
}

/// Git's own diffs of random files, with wrong numbers and in another order.
/// Where lines repeat, it is refused or right, never something else.
#[test]
fn random_diffs_come_back_right_or_not_at_all() {
    let dir = tempfile::tempdir().unwrap();
    let mut state = 5u32;
    let mut random = |below: usize| {
        state = state.wrapping_mul(1_103_515_245).wrapping_add(12345);
        (state >> 16) as usize % below
    };
    let mut refused = 0;
    for round in 0..200 {
        let (repeated, end) = (round % 2 == 0, ["\n", "\r\n"][random(2)]);
        let line = |number: usize| if repeated { ["", "a", "-- b", "\tc", "}"][number % 5].to_string() } else { format!("line {number}") };
        let old: Vec<String> = (0..5 + random(30)).map(line).collect();
        let mut new = old.clone();
        for change in 0..=random(4) {
            let at = random(new.len());
            match random(3) {
                0 => new.insert(at, line(100 + change)),
                1 => drop(new.remove(at)),
                _ => new[at] = line(200 + change),
            }
        }
        let (old, new) = (old.join(end) + end, new.join(end) + end);
        for (name, content) in [("old", &old), ("a.go", &new)] {
            std::fs::write(dir.path().join(name), content).unwrap();
        }
        let context = format!("-U{}", 1 + random(3));
        let output = Command::new("git").current_dir(dir.path()).args(["diff", "--no-index", &context, "old", "a.go"]).output().unwrap();
        let diff = String::from_utf8(output.stdout).unwrap();
        let mut hunks: Vec<String> = diff.split("\n@@ -").skip(1).map(|hunk| format!("@@ -9{}\n", hunk.trim_end_matches('\n'))).collect();
        if hunks.is_empty() {
            continue;
        }
        let turn = random(hunks.len());
        hunks.rotate_left(turn);
        let patch = format!("--- a/a.go\n+++ b/a.go\n{}", hunks.concat());
        match rebuilt("a.go", &old, &patch) {
            Ok(right) => assert_eq!(Some(right), unified_diff("a.go", &old, &new), "{patch}"),
            Err(why) => {
                assert!(repeated, "{why}\n{patch}");
                refused += 1;
            }
        }
    }
    assert!((10..90).contains(&refused), "{refused}");
}

#[test]
fn a_patch_that_fits_two_places_is_unclear() {
    let dir = tempfile::tempdir().unwrap();
    let patch = |old: &str| format!("--- a/a.go\n+++ b/a.go\n@@ -8,2 +8,2 @@\n {old}\n-\treturn 1\n+\treturn 2\n");
    for content in [FILE.to_string(), FILE.replace('\n', "\r\n"), FILE.replace("func A", "func B")] {
        std::fs::write(dir.path().join("a.go"), &content).unwrap();
        let unclear = |patch: &str| unclear_place(dir.path(), "a.go", patch);
        assert_eq!(unclear(&patch("func B() int {")).is_some(), !content.contains("func A"));
        assert_eq!(unclear(&patch("func C() int {")), None);
        let bare = "--- a/a.go\n+++ b/a.go\n@@ -8 +8 @@\n-\treturn 1\n+\treturn 2\n";
        assert_eq!(unclear(bare).unwrap(), "the lines it replaces are in a.go 2 times: `return 1`");
        assert_eq!(unclear("--- a/a.go\n+++ b/a.go\n@@ -0,0 +1 @@\n+x\n"), None);
        assert_eq!(unclear("nonsense"), None);
        assert_eq!(unclear_place(dir.path(), "b.go", bare), None);
    }
}
