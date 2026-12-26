//! Gives the scratch checkouts the version files that a Python project's
//! build writes, such as the `_version.py` of setuptools-scm and hatch-vcs.
//! Git ignores them, and without them the whole package can't be imported.

use std::path::{Path, PathBuf};
use std::process::Command;

use super::workspace::{elsewhere, finish, ignored_in, is_directory_in, path_from};

/// Copies the ignored version files of the user's `repo` into `checkouts` of
/// its commits.
///
/// Only these, known by their name: what else git ignores can hold secrets,
/// or can be generated from what the change is about, and then the base and
/// the head would each need their own.
pub fn copy_into(checkouts: &[&Path], repo: &Path) -> anyhow::Result<()> {
    let mut git = elsewhere(Command::new("git"));
    // An ignored directory is listed as such, and not looked into.
    let list = ["ls-files", "-z", "--others", "--ignored", "--exclude-standard", "--directory"];
    let listed = finish(git.args(list).current_dir(repo))?;
    for path in listed.split(|byte| *byte == 0).filter(|path| is_version_file(&path_from(path))) {
        let file = repo.join(path_from(path));
        let lacking: Vec<_> = checkouts.iter().filter_map(|checkout| lacks(checkout, &path_from(path))).collect();
        // All checkouts get it or none does, as a test must not tell them
        // apart by it. Git has to ignore it there too, or it would become a
        // part of a fix.
        let mut ignored = lacking.iter().map(|(checkout, _)| ignored_in(checkout, &[path]));
        if file.symlink_metadata()?.is_file() && ignored.all(|found| found.is_ok_and(|found| found.iter().any(|found| found == path))) {
            for (_, place) in &lacking {
                std::fs::copy(&file, place)?;
            }
        }
    }
    Ok(())
}

fn is_version_file(path: &Path) -> bool {
    let name = path.file_name().unwrap_or_default().to_string_lossy().to_lowercase();
    name.strip_suffix(".py").is_some_and(|name| name.split('_').any(|word| word == "version"))
}

/// `checkout` and the place for the file at `path` in it, if it has the
/// file's directory but not the file. Not through a link, which a commit can
/// have lead anywhere.
fn lacks<'a>(checkout: &'a Path, path: &Path) -> Option<(&'a Path, PathBuf)> {
    let place = checkout.join(path);
    let there = is_directory_in(checkout, path.parent()?) && place.symlink_metadata().is_err();
    there.then_some((checkout, place))
}

#[cfg(all(test, unix))]
mod tests {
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
        let ignore = (".gitignore", "*[vV]ersion*\nsecrets.py\ngen/\n!*.txt\n");
        let files = [ignore, ("src/a/__init__.py", ""), ("src/b/x.txt", "")];
        let repo = repository(root.join("repo"), &files);
        let base = repository(root.join("base"), &files);
        let head = repository(root.join("head"), &[&files[..2], &[("new/x", "")]].concat());
        // Links of a commit, to a directory and to a file.
        std::os::unix::fs::symlink(root.join("repo"), head.join("src/b")).unwrap();
        std::os::unix::fs::symlink("nowhere", head.join("src/a/version.py")).unwrap();
        for path in ["src/a/_version.py", "src/a/version.py", "src/a/version.txt", "src/a/secrets.py", "src/a/conversion.py", "src/b/_version.py", "gen/_version.py", "new/__version__.py", "Version.PY"] {
            std::fs::create_dir_all(repo.join(path).parent().unwrap()).unwrap();
            std::fs::write(repo.join(path), "made").unwrap();
        }
        std::os::unix::fs::symlink("_version.py", repo.join("src/a/version_link.py")).unwrap();
        copy_into(&[&base, &head], &repo).unwrap();
        let has = |checkout: &Path, path: &str| std::fs::read_to_string(checkout.join(path)).is_ok_and(|text| text == "made");
        for (path, in_base, in_head) in [
            ("src/a/_version.py", true, true),
            ("Version.PY", true, true),
            ("src/a/version.py", true, false),
            ("src/b/_version.py", true, false),
            ("new/__version__.py", false, true),
            ("src/a/version.txt", false, false),
            ("src/a/secrets.py", false, false),
            ("src/a/conversion.py", false, false),
            ("gen/_version.py", false, false),
            ("src/a/version_link.py", false, false),
        ] {
            assert_eq!((has(&base, path), has(&head, path)), (in_base, in_head), "{path}");
        }
        assert!(!repo.join("_version.py").exists() && !head.join("src/a/nowhere").exists());
    }

    /// The file would then show up as a change in one of the checkouts.
    #[test]
    fn a_file_that_one_checkout_does_not_ignore_is_in_none() {
        let scratch = tempfile::tempdir().unwrap();
        let repo = repository(scratch.path().join("repo"), &[(".gitignore", "_version.py")]);
        let head = repository(scratch.path().join("head"), &[(".gitignore", "")]);
        let base = repository(scratch.path().join("base"), &[(".gitignore", "_version.py")]);
        std::fs::write(repo.join("_version.py"), "").unwrap();
        copy_into(&[&base, &head], &repo).unwrap();
        assert!(!base.join("_version.py").exists() && !head.join("_version.py").exists());
        copy_into(&[&base], &repo).unwrap();
        assert!(base.join("_version.py").exists());
    }
}
