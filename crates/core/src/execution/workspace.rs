//! Puts a generated test into a scratch checkout and takes it out again.
//! The checkouts are throwaway copies, never the user's working tree, but
//! each target still gets a clean tree so one test can't affect the next.

use std::collections::{HashMap, HashSet};
use std::io::{Seek as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, PoisonError};

use super::command::check_relative_path;
use super::sandbox;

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

/// The copies that tests ran in so far, by checkout. Deleted when dropped.
#[derive(Default)]
pub struct Copies(Mutex<HashMap<PathBuf, CheckoutCopy>>);

impl Copies {
    /// The copy of `checkout` for the next test run, brought up to date.
    ///
    /// Runs share a copy because a build may count on what an earlier one
    /// left there: Cargo doesn't run a build script again just because the
    /// source file it wrote is gone.
    pub fn refresh(&self, checkout: &Path) -> anyhow::Result<PathBuf> {
        let mut copies = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(mut copy) = copies.remove(checkout) {
            // A test can leave the copy in a state that nothing can be
            // copied over, such as a directory in place of a file.
            if copy.update(checkout).is_ok() {
                let path = copy.path.clone();
                copies.insert(checkout.to_path_buf(), copy);
                return Ok(path);
            }
        }
        let copy = CheckoutCopy::new(checkout)?;
        let path = copy.path.clone();
        copies.insert(checkout.to_path_buf(), copy);
        Ok(path)
    }
}

/// A copy of a checkout. Once a test has run there, only sandboxed
/// commands may write to it: the test may have put links in it.
struct CheckoutCopy {
    path: PathBuf,
    /// The checkout's files when it was last copied, as `find -print0`
    /// lists them.
    files: Vec<u8>,
}

impl CheckoutCopy {
    fn new(checkout: &Path) -> anyhow::Result<Self> {
        // Not `TempDir`, which can't delete all that a test can leave.
        let path = tempfile::tempdir()?.keep();
        let copy = Self { path, files: files(checkout)? };
        // File times are kept: build tools compare them with what they
        // built in an earlier run.
        finish(Command::new("cp").args(["-a", "-T", "--"]).arg(checkout).arg(&copy.path))?;
        Ok(copy)
    }

    /// Copies `checkout` over the copy and deletes what is gone from it.
    fn update(&mut self, checkout: &Path) -> anyhow::Result<()> {
        let files = files(checkout)?;
        let current: HashSet<_> = files.split(|byte| *byte == 0).collect();
        let gone: Vec<_> = self.files.split(|byte| *byte == 0).filter(|file| !current.contains(file)).collect();
        let mut list = tempfile::tempfile()?;
        list.write_all(&gone.join(&0))?;
        list.rewind()?;
        let script = "cd \"$2\" && xargs -0 -r rm -f -- && exec cp -a --remove-destination -T -- \"$1\" \"$2\"";
        let mut command = sandbox::writing_only(&self.path);
        finish(command.args(["sh", "-c", script, "sh"]).arg(checkout).arg(&self.path).stdin(list))?;
        self.files = files;
        Ok(())
    }
}

impl Drop for CheckoutCopy {
    fn drop(&mut self) {
        // Neither command follows the links it finds. `rm` alone fails on
        // a directory without permissions.
        let _ = Command::new("chmod").args(["-R", "u+rwX", "--"]).arg(&self.path).output();
        if let Err(err) = finish(Command::new("rm").args(["-rf", "--"]).arg(&self.path)) {
            eprintln!("  [warn] could not delete the tests' copy {}: {err}", self.path.display());
        }
    }
}

/// Everything below `checkout` but its directories.
fn files(checkout: &Path) -> anyhow::Result<Vec<u8>> {
    finish(Command::new("find").args([".", "!", "-type", "d", "-print0"]).current_dir(checkout))
}

/// Runs `command` and returns its output, or its error output as an error.
fn finish(command: &mut Command) -> anyhow::Result<Vec<u8>> {
    let output = command.output()?;
    let program = command.get_program().to_string_lossy();
    let error = String::from_utf8_lossy(&output.stderr);
    anyhow::ensure!(output.status.success(), "{program} failed on a scratch checkout: {}", error.trim());
    Ok(output.stdout)
}

/// Restores the file to what it was when dropped.
pub struct PlacedTest {
    path: PathBuf,
    existed: bool,
    original: Vec<u8>,
}

impl PlacedTest {
    fn restore(&self) -> std::io::Result<()> {
        if self.existed {
            std::fs::write(&self.path, &self.original)
        } else {
            std::fs::remove_file(&self.path)
        }
    }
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
    // A symlink in the reviewed tree could point the write outside it.
    let mut ancestor = path.parent();
    while let Some(dir) = ancestor {
        if dir == checkout {
            break;
        }
        anyhow::ensure!(
            !dir.symlink_metadata()
                .is_ok_and(|meta| meta.file_type().is_symlink()),
            "'{file}' goes through a symbolic link"
        );
        ancestor = dir.parent();
    }
    let existing = match path.symlink_metadata() {
        Ok(meta) => {
            anyhow::ensure!(meta.is_file(), "'{file}' is not a regular file");
            Some(std::fs::read(&path)?)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(err) => return Err(err.into()),
    };
    let contents = match (mode, &existing) {
        (PlaceMode::Create, Some(_)) => anyhow::bail!("'{file}' already exists; use append"),
        (PlaceMode::Create, None) => code.as_bytes().to_vec(),
        (PlaceMode::Append, None) => anyhow::bail!("'{file}' does not exist; use create"),
        (PlaceMode::Append, Some(bytes)) => {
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
        path: path.clone(),
        existed: existing.is_some(),
        original: existing.unwrap_or_default(),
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
}
