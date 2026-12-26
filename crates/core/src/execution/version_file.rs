//! Gives the scratch checkouts the version files that a Python project's
//! build writes, such as the `_version.py` of setuptools-scm and hatch-vcs.
//! Git ignores them, and without them the whole package can't be imported.

use std::path::Path;
use std::process::Command;

use super::workspace::{elsewhere, finish, ignored_in, is_directory_in, path_from};

/// Copies the ignored version files of the user's `repo` into those of
/// `checkouts`, of its commits, that lack them.
///
/// Only these, known by their name: what else git ignores can hold secrets,
/// or can be generated from what the change is about, and then the base and
/// the head would each need their own.
pub fn copy_into(checkouts: &[&Path], repo: &Path) -> anyhow::Result<()> {
    let mut git = elsewhere(Command::new("git"));
    // With `--directory`, git doesn't look into the likes of `node_modules`.
    let list = ["ls-files", "-z", "--others", "--ignored", "--exclude-standard", "--directory"];
    let listed = finish(git.args(list).current_dir(repo))?;
    let files: Vec<_> = listed.split(|byte| *byte == 0).filter(|file| is_version_file(&path_from(file))).collect();
    let mut lacking = Vec::new();
    for checkout in checkouts {
        let files: Vec<_> = files.iter().copied().filter(|file| lacks(checkout, &path_from(file))).collect();
        let ignored = if files.is_empty() { Vec::new() } else { ignored_in(checkout, &files)? };
        lacking.push((checkout, files, ignored));
    }
    for file in files {
        let path = path_from(file);
        let takers: Vec<_> = lacking.iter().filter(|(_, files, _)| files.contains(&file)).collect();
        // Where git doesn't ignore the file, it would become a part of a fix.
        // Then no checkout gets it, as a test must not tell them apart by it.
        if !takers.iter().all(|(_, _, ignored)| ignored.iter().any(|found| found == file)) {
            continue;
        }
        let source = repo.join(&path);
        let is_file = source.symlink_metadata().is_ok_and(|meta| meta.is_file());
        if let Some(text) = is_file.then(|| std::fs::read(source).ok()).flatten() {
            for (checkout, ..) in takers {
                std::fs::write(checkout.join(&path), &text)?;
            }
        }
    }
    Ok(())
}

/// `_version.py`, `version.py` or `__version__.py`. Others with the word can
/// be a migration (`0002_add_version.py`) or generated from an interface
/// (`version_pb2.py`).
fn is_version_file(path: &Path) -> bool {
    let name = path.file_name().unwrap_or_default().to_string_lossy().to_lowercase();
    name.strip_suffix(".py").is_some_and(|name| name.trim_matches('_') == "version")
}

/// Whether the file at `path` is what a package in `checkout` lacks. With
/// its `__init__.py` there, all of the package comes from the checkout. What
/// else is in the checkout can come from the working tree, and a copy of one
/// file could hide the rest: a package that is generated as a whole, one
/// without `__init__.py`, or a submodule that is missing. Nothing is copied
/// through a link, which a commit can have lead anywhere, or into a submodule.
fn lacks(checkout: &Path, path: &Path) -> bool {
    let Some(dir) = path.parent().filter(|dir| is_directory_in(checkout, dir)) else { return false };
    let mut outer = dir.ancestors().filter(|outer| !outer.as_os_str().is_empty());
    let in_submodule = outer.any(|outer| checkout.join(outer).join(".git").symlink_metadata().is_ok());
    // `version.py` would come before a directory `version`.
    let is_free = |path: &Path| checkout.join(path).symlink_metadata().is_err();
    checkout.join(dir).join("__init__.py").is_file() && !in_submodule && is_free(path) && is_free(&path.with_extension(""))
}

#[cfg(all(test, unix))]
mod tests {
    use std::path::PathBuf;

    use super::*;

    fn repository(dir: PathBuf, files: &[(&str, &str)]) -> PathBuf {
        for (path, text) in files {
            std::fs::create_dir_all(dir.join(path).parent().unwrap()).unwrap();
            std::fs::write(dir.join(path), text).unwrap();
        }
        for args in [&["init", "-q"][..], &["add", "."], &["-c", "user.name=a", "-c", "user.email=a@b", "commit", "-qm", "x"]] {
            finish(elsewhere(Command::new("git")).args(args).current_dir(&dir)).unwrap();
        }
        dir
    }

    #[test]
    fn only_ignored_version_files_are_copied() {
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path();
        let ignore = (".gitignore", "*[vV]ersion*\nsecrets.py\ngen/\n");
        let files = [ignore, ("src/a/__init__.py", ""), ("generated/README", ""), ("namespace/x.py", ""), ("src/b/__init__.py", "")];
        let repo = repository(root.join("repo"), &files);
        let base = repository(root.join("base"), &files);
        let head = repository(root.join("head"), &[&files[..4], &[("new/__init__.py", ""), ("new/__version__/x.py", "")]].concat());
        // Links of a commit, to a directory and to a file.
        let outside = repository(root.join("outside"), &[("__init__.py", "")]);
        std::fs::remove_dir_all(outside.join(".git")).unwrap();
        std::os::unix::fs::symlink(&outside, head.join("src/b")).unwrap();
        std::os::unix::fs::symlink("nowhere", head.join("src/a/version.py")).unwrap();
        // One submodule that the checkout has, and one that it doesn't.
        repository(head.join("there"), &[ignore, ("__init__.py", ""), ("pkg/__init__.py", "")]);
        finish(elsewhere(Command::new("git")).args(["add", "there"]).current_dir(&head)).unwrap();
        std::fs::create_dir(head.join("missing")).unwrap();
        // Written by a test of the commit, which git ignores.
        std::fs::create_dir(head.join("gen")).unwrap();
        std::fs::write(head.join("gen/__init__.py"), "").unwrap();
        for path in [
            "src/a/_version.py",
            "src/a/version.py",
            "src/a/_version.json",
            "src/a/secrets.py",
            "src/a/0002_add_version.py",
            "src/a/version_pb2.py",
            "src/b/_version.py",
            "gen/_version.py",
            "new/__version__.py",
            "new/_version.py",
            "generated/_version.py",
            "namespace/_version.py",
            "there/_version.py",
            "there/pkg/_version.py",
            "missing/_version.py",
            "src/a/__Version__.PY",
        ] {
            std::fs::create_dir_all(repo.join(path).parent().unwrap()).unwrap();
            std::fs::write(repo.join(path), "made").unwrap();
        }
        std::os::unix::fs::symlink("_version.py", repo.join("src/b/version.py")).unwrap();
        copy_into(&[&base, &head], &repo).unwrap();
        let has = |checkout: &Path, path: &str| std::fs::read_to_string(checkout.join(path)).is_ok_and(|text| text == "made");
        for (path, in_base, in_head) in [
            ("src/a/_version.py", true, true),
            ("src/a/__Version__.PY", true, true),
            ("src/a/version.py", true, false),
            ("src/b/_version.py", true, false),
            ("new/_version.py", false, true),
            ("new/__version__.py", false, false),
            ("src/a/_version.json", false, false),
            ("src/a/secrets.py", false, false),
            ("src/a/0002_add_version.py", false, false),
            ("src/a/version_pb2.py", false, false),
            ("gen/_version.py", false, false),
            ("generated/_version.py", false, false),
            ("namespace/_version.py", false, false),
            ("there/_version.py", false, false),
            ("there/pkg/_version.py", false, false),
            ("missing/_version.py", false, false),
            ("src/b/version.py", false, false),
        ] {
            assert_eq!((has(&base, path), has(&head, path)), (in_base, in_head), "{path}");
        }
        assert!(!outside.join("_version.py").exists() && !head.join("src/a/nowhere").exists());
    }

    /// The file would then show up as a change in one of the checkouts.
    #[test]
    fn a_file_that_one_checkout_does_not_ignore_is_in_none() {
        let scratch = tempfile::tempdir().unwrap();
        let repo = repository(scratch.path().join("repo"), &[(".gitignore", "_version.py"), ("__init__.py", "")]);
        let head = repository(scratch.path().join("head"), &[(".gitignore", ""), ("__init__.py", "")]);
        let base = repository(scratch.path().join("base"), &[(".gitignore", "_version.py"), ("__init__.py", "")]);
        std::fs::write(repo.join("_version.py"), "").unwrap();
        copy_into(&[&base, &head], &repo).unwrap();
        assert!(!base.join("_version.py").exists() && !head.join("_version.py").exists());
        copy_into(&[&base], &repo).unwrap();
        assert!(base.join("_version.py").exists());
    }
}
