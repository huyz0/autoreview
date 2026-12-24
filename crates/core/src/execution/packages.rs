//! The npm packages that tests in a scratch checkout use. `node_modules` is
//! not in git, so a checkout has none, and installing would need the network
//! and run install scripts. Tests use what is installed in the user's own
//! repository instead.

use std::path::{Path, PathBuf};

const DIR: &str = "node_modules";

/// Gives each package of `checkout` a `node_modules` like the one the same
/// package has in `repo`, and returns those of `repo`, which tests need to
/// read.
///
/// The directory itself is a real one, because Vite and others write caches
/// in it. Its entries are links to what is installed, except that a package
/// of the workspace itself links to its sources in the checkout: the ones in
/// `repo` can be of any version.
pub fn link_packages(repo: &Path, checkout: &Path) -> anyhow::Result<Vec<PathBuf>> {
    let repo = &repo.canonicalize()?;
    let mut used = Vec::new();
    let mut dirs = vec![PathBuf::new()];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(checkout.join(&dir))? {
            let entry = entry?;
            // Not for a link, so all of this stays in the checkout.
            if entry.file_type()?.is_dir() && entry.file_name() != ".git" && entry.file_name() != DIR {
                dirs.push(dir.join(entry.file_name()));
            }
        }
        let (installed, own) = (repo.join(&dir).join(DIR), checkout.join(&dir).join(DIR));
        let wanted = checkout.join(&dir).join("package.json").is_file() && own.symlink_metadata().is_err();
        if wanted && is_plain_dir(&installed) {
            link_entries(repo, checkout, &installed, &own)?;
            used.push(installed);
        }
    }
    if !used.is_empty() {
        exclude(checkout)?;
    }
    Ok(used)
}

/// Whether `path` is a directory and no part of it a link. A link that the
/// reviewed change put on the way could show a test any directory of the
/// user's.
fn is_plain_dir(path: &Path) -> bool {
    path.is_dir() && path.canonicalize().is_ok_and(|real| real == path)
}

/// Makes the directory `to` with a link for each entry of `from`.
fn link_entries(repo: &Path, checkout: &Path, from: &Path, to: &Path) -> anyhow::Result<()> {
    std::fs::create_dir(to)?;
    for entry in std::fs::read_dir(from)? {
        let entry = entry?;
        let (name, path) = (entry.file_name(), entry.path());
        let text = name.to_string_lossy();
        // `@scope` directories hold packages, and `.bin` the programs.
        if (text.starts_with('@') || text == ".bin") && !path.is_symlink() {
            link_entries(repo, checkout, &path, &to.join(&name))?;
            continue;
        }
        let Ok(target) = path.canonicalize() else { continue };
        // The rest that starts with a dot is caches and records of the
        // package manager. pnpm's programs look for `.pnpm` by path.
        if !text.starts_with('.') || text == ".pnpm" {
            link(&in_checkout(repo, checkout, &target).unwrap_or(target), &to.join(&name))?;
        }
    }
    Ok(())
}

/// Where `target` is in the checkout, if it is one of the repository's own
/// files and not an installed one.
fn in_checkout(repo: &Path, checkout: &Path, target: &Path) -> Option<PathBuf> {
    let path = target.strip_prefix(repo).ok()?;
    let installed = path.components().any(|part| part.as_os_str() == DIR);
    (!installed).then(|| checkout.join(path))
}

#[cfg(unix)]
fn link(target: &Path, at: &Path) -> std::io::Result<()> {
    std::os::unix::fs::symlink(target, at)
}

#[cfg(windows)]
fn link(target: &Path, at: &Path) -> std::io::Result<()> {
    if target.is_dir() {
        std::os::windows::fs::symlink_dir(target, at)
    } else {
        std::os::windows::fs::symlink_file(target, at)
    }
}

/// `link_packages` for several checkouts.
pub fn link_all(repo: &Path, checkouts: &[&Path]) -> anyhow::Result<Vec<PathBuf>> {
    let mut used = Vec::new();
    for checkout in checkouts {
        used.extend(link_packages(repo, checkout)?);
    }
    used.sort();
    used.dedup();
    Ok(used)
}

/// Has git ignore the links even where the repository doesn't, or autoreview
/// would commit them when it checks a fix.
fn exclude(checkout: &Path) -> anyhow::Result<()> {
    let info = checkout.join(".git/info");
    if !checkout.join(".git").is_dir() {
        return Ok(());
    }
    std::fs::create_dir_all(&info)?;
    let path = info.join("exclude");
    let mut rules = std::fs::read_to_string(&path).unwrap_or_default();
    rules.push_str("\nnode_modules/\n");
    Ok(std::fs::write(path, rules)?)
}

#[cfg(all(test, unix))]
mod tests {
    use std::collections::HashSet;

    use super::*;

    fn write(path: PathBuf, text: &str) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    /// A workspace with the packages `a` and `b`, as npm (all in one place)
    /// and pnpm (`.pnpm`, and a directory for each package) install it.
    fn workspace(root: &Path) -> (PathBuf, PathBuf) {
        // On macOS the temporary directory is behind a link.
        let root = root.canonicalize().unwrap();
        let (repo, checkout) = (root.join("repo"), root.join("checkout"));
        for (dir, version) in [(&repo, "edited"), (&checkout, "reviewed")] {
            write(dir.join("package.json"), "{}");
            write(dir.join("packages/a/package.json"), "{}");
            write(dir.join("packages/a/index.js"), version);
            write(dir.join("packages/b/package.json"), "{}");
        }
        let modules = repo.join("node_modules");
        write(modules.join(".pnpm/left-pad@1/node_modules/left-pad/index.js"), "left-pad");
        write(modules.join("vitest/vitest.mjs"), "vitest");
        write(modules.join("@types/node/index.d.ts"), "types");
        write(modules.join(".cache/x"), "");
        for (target, at) in [
            ("../../packages/a", "node_modules/@w/a"),
            ("../vitest/vitest.mjs", "node_modules/.bin/vitest"),
            ("../../../node_modules/.pnpm/left-pad@1/node_modules/left-pad", "packages/b/node_modules/left-pad"),
            ("../../a", "packages/b/node_modules/a"),
            ("../nowhere", "node_modules/gone"),
        ] {
            let at = repo.join(at);
            std::fs::create_dir_all(at.parent().unwrap()).unwrap();
            link(Path::new(target), &at).unwrap();
        }
        (repo, checkout)
    }

    #[test]
    fn installed_packages_are_linked_and_the_workspaces_own_come_from_the_checkout() {
        let root = tempfile::tempdir().unwrap();
        let (repo, checkout) = workspace(root.path());
        std::fs::create_dir(checkout.join(".git")).unwrap();
        let used = link_packages(&repo, &checkout).unwrap();
        assert_eq!(HashSet::from_iter(used), HashSet::from([repo.join("node_modules"), repo.join("packages/b/node_modules")]));
        for (path, text) in [
            ("node_modules/@w/a/index.js", "reviewed"),
            ("packages/b/node_modules/a/index.js", "reviewed"),
            ("node_modules/vitest/vitest.mjs", "vitest"),
            ("node_modules/.bin/vitest", "vitest"),
            ("node_modules/@types/node/index.d.ts", "types"),
            ("packages/b/node_modules/left-pad/index.js", "left-pad"),
            ("node_modules/.pnpm/left-pad@1/node_modules/left-pad/index.js", "left-pad"),
        ] {
            assert_eq!(std::fs::read_to_string(checkout.join(path)).ok().as_deref(), Some(text), "{path}");
        }
        assert!(!checkout.join("node_modules").is_symlink() && !checkout.join("node_modules/@w").is_symlink());
        assert!(!checkout.join("node_modules/.cache").exists());
        assert!(!checkout.join("packages/a/node_modules").exists());
        assert!(std::fs::read_to_string(checkout.join(".git/info/exclude")).unwrap().contains("node_modules/"));
    }

    /// The reviewed change can hold links, also in place of `node_modules`,
    /// and the user may have it checked out.
    #[test]
    fn links_in_the_way_are_not_followed() {
        let root = tempfile::tempdir().unwrap();
        let secret = root.path().join("secret");
        write(secret.join("node_modules/token"), "");
        write(secret.join("package.json"), "{}");
        let (repo, checkout) = (root.path().join("repo"), root.path().join("checkout"));
        for dir in [&repo, &checkout] {
            write(dir.join("package.json"), "{}");
            link(&secret, &dir.join("linked")).unwrap();
        }
        link(&secret.join("node_modules"), &repo.join("node_modules")).unwrap();
        write(checkout.join("real/package.json"), "{}");
        link(&secret, &repo.join("real")).unwrap();
        assert!(link_packages(&repo, &checkout).unwrap().is_empty());
        assert!(!checkout.join("node_modules").exists() && !checkout.join("real/node_modules").exists());
    }

    #[test]
    fn a_checkout_with_its_own_node_modules_keeps_it() {
        let root = tempfile::tempdir().unwrap();
        let (repo, checkout) = workspace(root.path());
        write(checkout.join("node_modules/vitest/vitest.mjs"), "committed");
        link_packages(&repo, &checkout).unwrap();
        assert_eq!(std::fs::read_to_string(checkout.join("node_modules/vitest/vitest.mjs")).unwrap(), "committed");
        assert!(!checkout.join("node_modules/.bin").exists());
    }
}
