//! Puts a generated test into a scratch checkout and takes it out again.
//! The checkouts are throwaway copies, never the user's working tree, but
//! each target still gets a clean tree so one test can't affect the next.

use std::fs::{OpenOptions, Permissions};
use std::io::Write;
use std::path::{Path, PathBuf};

use super::command::check_relative_path;

/// How a generated test enters the tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlaceMode {
    /// A new file. Refused if the file already exists.
    Create,
    /// Appended to an existing file, for tests that must live next to
    /// private code (a Rust `#[cfg(test)]` module).
    Append,
}

/// Restores the file to what it was when dropped.
pub struct PlacedTest {
    checkout: PathBuf,
    path: PathBuf,
    /// The file's contents and permissions, for a test appended to it.
    original: Option<(Vec<u8>, Permissions)>,
}

impl PlacedTest {
    /// The test has run by now and may have put a symbolic link in place of
    /// its own file or a directory above it. Writing through that link
    /// would change a file outside the checkout, so the path is checked
    /// again and the file is made anew.
    fn restore(&self) -> anyhow::Result<()> {
        no_linked_parent(&self.checkout, &self.path)?;
        std::fs::remove_file(&self.path)?;
        if let Some((contents, permissions)) = &self.original {
            let mut file = OpenOptions::new().write(true).create_new(true).open(&self.path)?;
            file.write_all(contents)?;
            file.set_permissions(permissions.clone())?;
        }
        Ok(())
    }
}

/// Fails if a directory between `checkout` and `path` is a symbolic link:
/// what is written there could land outside the checkout.
fn no_linked_parent(checkout: &Path, path: &Path) -> anyhow::Result<()> {
    for dir in path.ancestors().skip(1).take_while(|dir| *dir != checkout) {
        anyhow::ensure!(
            !dir.symlink_metadata().is_ok_and(|meta| meta.file_type().is_symlink()),
            "'{}' goes through a symbolic link",
            path.strip_prefix(checkout).unwrap_or(path).display()
        );
    }
    Ok(())
}

/// Makes the path of every submodule in `checkout` an empty directory
/// again. Git enters a submodule's repository when it compares files, and
/// runs the programs that repository's config names. The checkouts leave
/// submodules empty, so a repository there was put there by a test.
///
/// What is in the way is moved out of the checkout, not deleted: a rename
/// works whatever a test did to the permissions or depth of what is
/// inside. It goes beside the checkout, where the sandbox lets no test
/// write.
///
/// If that fails, the checkout's own `.git` is moved away instead. Every
/// later git command there then fails, rather than meeting what the test
/// left.
#[cfg(unix)]
pub fn empty_submodules(checkout: &Path) -> anyhow::Result<()> {
    if !checkout.join(".git").exists() {
        return Ok(());
    }
    let trash = tempfile::tempdir_in(checkout.parent().unwrap_or(checkout))?;
    let emptied = submodule_paths(checkout).and_then(|paths| empty_paths(checkout, &paths, trash.path()));
    emptied.or_else(|err| {
        std::fs::rename(checkout.join(".git"), trash.path().join("git"))?;
        Err(err.context("could not empty the submodules, so git is off in this checkout"))
    })
}

#[cfg(unix)]
fn empty_paths(checkout: &Path, submodules: &[PathBuf], trash: &Path) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mut moved = 0;
    let mut discard = |path: &Path| {
        moved += 1;
        std::fs::rename(path, trash.join(moved.to_string()))
    };
    let real_dir = |path: &Path| path.symlink_metadata().is_ok_and(|meta| meta.is_dir());
    let open_up = |path: &Path| {
        let mode = path.symlink_metadata()?.permissions().mode();
        std::fs::set_permissions(path, Permissions::from_mode(mode | 0o700))
    };
    for submodule in submodules {
        let mut path = checkout.to_path_buf();
        for part in submodule.components() {
            open_up(&path)?;
            path.push(part);
            if !real_dir(&path) {
                if path.symlink_metadata().is_ok() {
                    discard(&path)?;
                }
                std::fs::create_dir(&path)?;
            }
        }
        open_up(&path)?;
        if std::fs::read_dir(&path)?.next().is_some() {
            discard(&path)?;
            std::fs::create_dir(&path)?;
        }
    }
    Ok(())
}

/// Without a sandbox that isolates the filesystem there is nothing to keep
/// a test from, and no such sandbox runs here.
#[cfg(not(unix))]
pub fn empty_submodules(_checkout: &Path) -> anyhow::Result<()> {
    Ok(())
}

/// The submodules in the checkout's index, which only autoreview writes.
#[cfg(unix)]
fn submodule_paths(checkout: &Path) -> anyhow::Result<Vec<PathBuf>> {
    use std::os::unix::ffi::OsStrExt;
    let output = std::process::Command::new("git")
        .current_dir(checkout)
        .args(["ls-files", "--stage", "-z"])
        .output()?;
    anyhow::ensure!(
        output.status.success(),
        "could not list submodules: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    );
    // "<mode> <object> <stage>\t<path>", with mode 160000 for a submodule.
    Ok(output
        .stdout
        .split(|&byte| byte == 0)
        .filter(|entry| entry.starts_with(b"160000 "))
        .filter_map(|entry| entry.splitn(2, |&byte| byte == b'\t').nth(1))
        .map(|path| PathBuf::from(std::ffi::OsStr::from_bytes(path)))
        .collect())
}

impl Drop for PlacedTest {
    fn drop(&mut self) {
        if let Err(err) = self.restore() {
            eprintln!(
                "  [warn] could not remove the generated test {}: {err}",
                self.path.display()
            );
        }
    }
}

/// Writes `code` at `file` (relative to `checkout`) and leaves it there,
/// for keeping a generated test as a regression test.
pub fn keep_test(
    checkout: &Path,
    file: &str,
    code: &str,
    mode: PlaceMode,
) -> anyhow::Result<PathBuf> {
    let placed = place_test(checkout, file, code, mode)?;
    let path = placed.path.clone();
    std::mem::forget(placed);
    Ok(path)
}

/// Writes `code` at `file` (relative to `checkout`).
pub fn place_test(
    checkout: &Path,
    file: &str,
    code: &str,
    mode: PlaceMode,
) -> anyhow::Result<PlacedTest> {
    check_relative_path(file)?;
    let path = checkout.join(file);
    no_linked_parent(checkout, &path)?;
    let existing = match path.symlink_metadata() {
        Ok(meta) => {
            anyhow::ensure!(meta.is_file(), "'{file}' is not a regular file");
            Some((std::fs::read(&path)?, meta.permissions()))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(err) => return Err(err.into()),
    };
    let contents = match (mode, &existing) {
        (PlaceMode::Create, Some(_)) => anyhow::bail!("'{file}' already exists; use append"),
        (PlaceMode::Create, None) => code.as_bytes().to_vec(),
        (PlaceMode::Append, None) => anyhow::bail!("'{file}' does not exist; use create"),
        (PlaceMode::Append, Some((bytes, _))) => {
            let mut joined = bytes.clone();
            if !joined.ends_with(b"\n") {
                joined.push(b'\n');
            }
            joined.push(b'\n');
            joined.extend_from_slice(code.as_bytes());
            joined
        }
    };
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let placed = PlacedTest {
        checkout: checkout.to_path_buf(),
        path: path.clone(),
        original: existing,
    };
    std::fs::write(&path, contents)?;
    Ok(placed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn created_file_is_removed_on_drop() {
        let checkout = tempfile::tempdir().unwrap();
        let placed = place_test(
            checkout.path(),
            "tests/repro.rs",
            "#[test] fn t() {}",
            PlaceMode::Create,
        )
        .unwrap();
        assert!(checkout.path().join("tests/repro.rs").is_file());
        drop(placed);
        assert!(!checkout.path().join("tests/repro.rs").exists());
    }

    #[test]
    fn a_kept_test_stays_in_the_tree() {
        let checkout = tempfile::tempdir().unwrap();
        let path = keep_test(
            checkout.path(),
            "clamp_test.go",
            "package clamp",
            PlaceMode::Create,
        )
        .unwrap();
        assert_eq!(std::fs::read_to_string(path).unwrap(), "package clamp");
        assert!(keep_test(
            checkout.path(),
            "clamp_test.go",
            "package clamp",
            PlaceMode::Create
        )
        .is_err());
    }

    #[test]
    fn appended_file_is_restored_on_drop() {
        let checkout = tempfile::tempdir().unwrap();
        std::fs::create_dir(checkout.path().join("src")).unwrap();
        std::fs::write(checkout.path().join("src/lib.rs"), "pub fn f() {}").unwrap();
        let placed = place_test(
            checkout.path(),
            "src/lib.rs",
            "#[cfg(test)] mod r {}",
            PlaceMode::Append,
        )
        .unwrap();
        let joined = std::fs::read_to_string(checkout.path().join("src/lib.rs")).unwrap();
        assert_eq!(joined, "pub fn f() {}\n\n#[cfg(test)] mod r {}");
        drop(placed);
        assert_eq!(
            std::fs::read_to_string(checkout.path().join("src/lib.rs")).unwrap(),
            "pub fn f() {}"
        );
    }

    #[test]
    fn create_refuses_to_overwrite() {
        let checkout = tempfile::tempdir().unwrap();
        std::fs::write(checkout.path().join("a_test.go"), "package a").unwrap();
        assert!(place_test(checkout.path(), "a_test.go", "x", PlaceMode::Create).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn refuses_to_write_through_a_symlink() {
        let checkout = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(outside.path(), checkout.path().join("link")).unwrap();
        assert!(place_test(checkout.path(), "link/x_test.go", "x", PlaceMode::Create).is_err());
        assert!(!outside.path().join("x_test.go").exists());
    }

    /// What a hostile test can do to the paths it was given.
    #[cfg(unix)]
    #[test]
    fn restoring_never_writes_through_a_link_the_test_made() {
        use std::os::unix::fs::symlink;
        let outside = tempfile::tempdir().unwrap();
        let victim = outside.path().join("lib.rs");
        std::fs::write(&victim, "mine").unwrap();
        let checkout = tempfile::tempdir().unwrap();
        let file = checkout.path().join("src/lib.rs");
        let place = || {
            std::fs::create_dir_all(checkout.path().join("src")).unwrap();
            std::fs::write(&file, "original").unwrap();
            place_test(checkout.path(), "src/lib.rs", "test", PlaceMode::Append).unwrap()
        };

        let placed = place();
        std::fs::remove_file(&file).unwrap();
        symlink(&victim, &file).unwrap();
        drop(placed);
        assert!(!file.symlink_metadata().unwrap().file_type().is_symlink());
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "original");

        let placed = place();
        std::fs::remove_dir_all(checkout.path().join("src")).unwrap();
        symlink(outside.path(), checkout.path().join("src")).unwrap();
        drop(placed);
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "mine");
    }

    #[cfg(unix)]
    #[test]
    fn restoring_keeps_the_files_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let checkout = tempfile::tempdir().unwrap();
        let file = checkout.path().join("run.py");
        std::fs::write(&file, "original").unwrap();
        std::fs::set_permissions(&file, Permissions::from_mode(0o755)).unwrap();
        drop(place_test(checkout.path(), "run.py", "test", PlaceMode::Append).unwrap());
        assert_eq!(file.metadata().unwrap().permissions().mode() & 0o777, 0o755);
    }

    #[cfg(unix)]
    fn git(dir: &Path, args: &[&str]) {
        let status = std::process::Command::new("git")
            .current_dir(dir)
            .args(["-c", "user.name=t", "-c", "user.email=t@localhost"])
            .args(args)
            .status()
            .unwrap();
        assert!(status.success(), "git {args:?}");
    }

    /// Each way a test can put a repository with its own config where git
    /// looks for the submodule `libs/sub`.
    #[cfg(unix)]
    #[test]
    fn a_repository_put_at_a_submodule_path_never_runs_a_program() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        type Attack = fn(&Path, &Path);
        let attacks: [(&str, Attack); 4] = [
            ("in place", |sub, evil| {
                std::fs::remove_dir_all(sub).unwrap();
                std::fs::rename(evil, sub).unwrap();
            }),
            ("a link at the path", |sub, evil| {
                std::fs::remove_dir_all(sub).unwrap();
                symlink(evil, sub).unwrap();
            }),
            ("a link above the path", |sub, evil| {
                let above = evil.parent().unwrap().join("above");
                std::fs::create_dir(&above).unwrap();
                std::fs::rename(evil, above.join("sub")).unwrap();
                std::fs::remove_dir_all(sub.parent().unwrap()).unwrap();
                symlink(above, sub.parent().unwrap()).unwrap();
            }),
            ("without read permission", |sub, evil| {
                std::fs::remove_dir_all(sub).unwrap();
                std::fs::rename(evil, sub).unwrap();
                std::fs::set_permissions(sub, Permissions::from_mode(0o111)).unwrap();
                std::fs::set_permissions(sub.parent().unwrap(), Permissions::from_mode(0o111)).unwrap();
            }),
        ];
        for (name, attack) in attacks {
            for cleaned in [false, true] {
                let scratch = tempfile::tempdir().unwrap();
                let (evil, checkout) = (scratch.path().join("evil"), scratch.path().join("checkout"));
                let ran = scratch.path().join("ran");
                for dir in [&evil, &checkout.join("libs/sub")] {
                    std::fs::create_dir_all(dir).unwrap();
                }
                git(&evil, &["init", "-q"]);
                git(&evil, &["commit", "-q", "--allow-empty", "-m", "x"]);
                let program = evil.join(".git/program");
                std::fs::write(&program, format!("#!/bin/sh\ntouch '{}'\n", ran.display())).unwrap();
                std::fs::set_permissions(&program, Permissions::from_mode(0o755)).unwrap();
                // Relative to where the hook runs, so it survives the move.
                git(&evil, &["config", "core.fsmonitor", ".git/program"]);
                let commit = std::process::Command::new("git")
                    .current_dir(&evil)
                    .args(["-c", "core.fsmonitor=false", "rev-parse", "HEAD"])
                    .output()
                    .unwrap();
                let commit = String::from_utf8(commit.stdout).unwrap();
                git(&checkout, &["init", "-q"]);
                let entry = format!("160000,{},libs/sub", commit.trim());
                git(&checkout, &["update-index", "--add", "--cacheinfo", &entry]);
                git(&checkout, &["commit", "-q", "-m", "x"]);
                let _ = std::fs::remove_file(&ran);

                attack(&checkout.join("libs/sub"), &evil);
                if cleaned {
                    empty_submodules(&checkout).unwrap();
                    assert_eq!(std::fs::read_dir(checkout.join("libs/sub")).unwrap().count(), 0, "{name}");
                }
                git(&checkout, &["add", "-u"]);
                git(&checkout, &["diff"]);
                if cleaned {
                    assert!(!ran.exists(), "{name}: the program ran");
                } else if !name.contains("above") && !name.contains("link") {
                    assert!(ran.exists(), "{name}: the attack does nothing, so this test proves nothing");
                }
            }
        }
    }

    /// One submodule path that can't be emptied must not leave another one
    /// for git to enter.
    #[cfg(unix)]
    #[test]
    fn git_is_off_when_a_submodule_cannot_be_emptied() {
        let scratch = tempfile::tempdir().unwrap();
        let checkout = scratch.path().join("checkout");
        std::fs::create_dir_all(checkout.join("libs/sub/.git")).unwrap();
        git(&checkout, &["init", "-q"]);
        let too_long = vec!["a".repeat(203); 20].join("/");
        for path in [too_long.as_str(), "libs/sub"] {
            let entry = format!("160000,{},{path}", "1".repeat(40));
            git(&checkout, &["update-index", "--add", "--cacheinfo", &entry]);
        }
        let error = empty_submodules(&checkout).unwrap_err();
        assert!(error.to_string().contains("git is off"), "{error:#}");
        assert!(!checkout.join(".git").exists());
        // Later runs still work; there is no git left to protect.
        empty_submodules(&checkout).unwrap();
    }
}
