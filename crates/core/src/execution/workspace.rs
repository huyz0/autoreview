//! Puts a generated test into a scratch checkout and takes it out again.
//! The checkouts are throwaway copies, never the user's working tree, but
//! each target still gets a clean tree so one test can't affect the next.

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

/// A copy of a checkout for one test run, deleted when dropped.
pub struct CheckoutCopy {
    // Not `TempDir`: a test can leave directories it can't enter.
    path: PathBuf,
}

impl CheckoutCopy {
    /// Copies `checkout` beside itself. File times are kept: build tools
    /// compare them with what they built for the last run.
    pub fn new(checkout: &Path) -> anyhow::Result<Self> {
        let path = tempfile::tempdir_in(checkout.parent().unwrap_or(checkout))?.keep();
        let copy = Self { path };
        let output = std::process::Command::new("cp").args(["-a", "-T", "--"]).arg(checkout).arg(&copy.path).output()?;
        anyhow::ensure!(
            output.status.success(),
            "could not copy the checkout: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
        Ok(copy)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for CheckoutCopy {
    fn drop(&mut self) {
        if std::fs::remove_dir_all(&self.path).is_ok() {
            return;
        }
        // Neither command follows the links it finds.
        let _ = std::process::Command::new("chmod").args(["-R", "u+rwX", "--"]).arg(&self.path).output();
        if let Err(err) = std::fs::remove_dir_all(&self.path) {
            eprintln!("  [warn] could not delete the test's copy {}: {err}", self.path.display());
        }
    }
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
