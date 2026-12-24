//! The npm packages that tests in a scratch checkout use. `node_modules` is
//! not in git, so a checkout has none, and installing would need the network
//! and run install scripts. Tests use what is installed in the user's own
//! repository instead.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

use super::workspace::elsewhere;

const DIR: &str = "node_modules";

/// What `link_packages` linked to.
#[derive(Debug, Default)]
pub struct Packages {
    /// The `node_modules` directories that hold the installed packages, each
    /// with the directory of the checkout that it is for.
    pub installed: BTreeMap<PathBuf, PathBuf>,
    /// The roots of the working trees that they are in, mostly one. An
    /// installed package that imports one of the workspace looks for it there.
    pub workspaces: BTreeSet<PathBuf>,
    /// Copies of the workspace's own packages that pnpm made when it
    /// installed, so they are not of the reviewed commit.
    pub copied: BTreeSet<PathBuf>,
}

impl Packages {
    /// Gives each directory of `checkout` a `node_modules` like the one that
    /// it has in `repo`.
    ///
    /// The directory itself is a real one, because Vite and others write
    /// caches in it. Its entries are links to what is installed, except that
    /// a package of the workspace itself links to its sources in the
    /// checkout: the ones in `repo` can be of any version.
    pub fn link(&mut self, repo: &Path, checkout: &Path) -> anyhow::Result<()> {
        let repo = repo.canonicalize()?;
        if self.link_from(&repo, checkout)? {
            return Ok(());
        }
        // Node also looks in the directories above, where a git worktree
        // that is inside the main one finds the packages of that one.
        let mut above = repo.ancestors().skip(1);
        if let Some(main) = above.find(|dir| dir.join("package.json").is_file() && dir.join(DIR).is_dir()) {
            self.link_from(main, checkout)?;
        }
        Ok(())
    }

    /// Returns whether `repo` has any packages for `checkout`.
    fn link_from(&mut self, repo: &Path, checkout: &Path) -> anyhow::Result<bool> {
        let mut dirs = vec![PathBuf::new()];
        let mut linked = false;
        while let Some(dir) = dirs.pop() {
            dirs.extend(directories(checkout, &dir)?);
            let own = checkout.join(&dir).join(DIR);
            if own.symlink_metadata().is_ok() {
                continue;
            }
            let Some(installed) = installed_in(repo, &dir) else { continue };
            if !linked {
                exclude(checkout)?;
                linked = true;
            }
            // Not always `repo`: a git worktree can link to the packages of
            // another one.
            let workspace = installed.ancestors().nth(dir.components().count() + 1).unwrap_or(repo).to_path_buf();
            self.link_entries(&workspace, checkout, &installed, &own)?;
            self.installed.insert(installed, dir);
            self.workspaces.insert(workspace);
        }
        Ok(linked)
    }

    /// Makes the directory `to` with a link for each entry of `from`.
    fn link_entries(&mut self, workspace: &Path, checkout: &Path, from: &Path, to: &Path) -> anyhow::Result<()> {
        std::fs::create_dir(to)?;
        for entry in std::fs::read_dir(from)? {
            let entry = entry?;
            let (name, path) = (entry.file_name(), entry.path());
            let text = name.to_string_lossy();
            // `@scope` directories hold packages, and `.bin` the programs.
            if (text.starts_with('@') || text == ".bin") && !path.is_symlink() {
                self.link_entries(workspace, checkout, &path, &to.join(&name))?;
                continue;
            }
            // The rest that starts with a dot is caches and records of the
            // package manager. pnpm's programs look for `.pnpm` by path.
            if text.starts_with('.') && text != ".pnpm" {
                continue;
            }
            let Ok(target) = path.canonicalize() else { continue };
            link(&self.target(workspace, checkout, target), &to.join(&name))?;
        }
        Ok(())
    }

    /// What to link to for an entry that is `real` in the workspace.
    fn target(&mut self, workspace: &Path, checkout: &Path, real: PathBuf) -> PathBuf {
        let Ok(path) = real.strip_prefix(workspace) else { return real };
        let path = path.to_path_buf();
        if !path.components().any(|part| part.as_os_str() == DIR) {
            return checkout.join(path);
        }
        // pnpm names a copy after the path, as in `.pnpm/a@file+packages+a`.
        if path.to_string_lossy().contains("@file+") {
            self.copied.insert(path);
        }
        real
    }
}

/// The directories in `dir` of `checkout` that can hold packages. No links,
/// so all that is found this way is in the checkout.
fn directories(checkout: &Path, dir: &Path) -> anyhow::Result<Vec<PathBuf>> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(checkout.join(dir))? {
        let entry = entry?;
        if entry.file_type()?.is_dir() && entry.file_name() != ".git" && entry.file_name() != DIR {
            found.push(dir.join(entry.file_name()));
        }
    }
    Ok(found)
}

/// The `node_modules` in `dir` of `repo`. It may be a link that the user
/// made, but not one that is in git: the user may have the reviewed change
/// checked out, and its links could show a test any directory.
fn installed_in(repo: &Path, dir: &Path) -> Option<PathBuf> {
    let parent = plain(repo.join(dir))?;
    let path = parent.join(DIR);
    if !path.is_symlink() {
        return plain(path);
    }
    let listed = elsewhere(Command::new("git")).args(["ls-files", "--", DIR]).current_dir(&parent).output().ok()?;
    let is_users = listed.status.success() && listed.stdout.is_empty();
    path.canonicalize().ok().filter(|real| is_users && real.is_dir() && real.ends_with(dir.join(DIR)))
}

/// `path` if it is a directory and no part of it a link.
fn plain(path: PathBuf) -> Option<PathBuf> {
    (path.is_dir() && path.canonicalize().is_ok_and(|real| real == path)).then_some(path)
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

/// Has git ignore the links even where the repository doesn't, or autoreview
/// would commit them when it checks a fix.
fn exclude(checkout: &Path) -> anyhow::Result<()> {
    if !checkout.join(".git").is_dir() {
        return Ok(());
    }
    let info = checkout.join(".git/info");
    std::fs::create_dir_all(&info)?;
    let path = info.join("exclude");
    let mut rules = std::fs::read_to_string(&path).unwrap_or_default();
    rules.push_str("\nnode_modules/\n");
    Ok(std::fs::write(path, rules)?)
}

#[cfg(all(test, unix))]
mod tests {
    use autoreview_schema::ExecutionConfig;

    use super::super::sandbox::{detect, SandboxKind};
    use super::super::{ExecutionEnv, Side};
    use super::*;

    fn write(path: PathBuf, text: &str) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    /// A workspace with the packages `a` and `b`, as npm (all in one place)
    /// and pnpm (`.pnpm`, and a directory for each package) install it.
    fn workspace(root: &Path) -> (PathBuf, PathBuf) {
        // On macOS the temporary directory is behind a link.
        std::fs::create_dir_all(root).unwrap();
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
        let mut packages = Packages::default();
        packages.link(&repo, &checkout).unwrap();
        let installed = [(repo.join("node_modules"), "".into()), (repo.join("packages/b/node_modules"), "packages/b".into())];
        assert_eq!(packages.installed, BTreeMap::from(installed));
        assert_eq!(packages.workspaces, BTreeSet::from([repo.clone()]));
        assert!(packages.copied.is_empty());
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
        let mut packages = Packages::default();
        packages.link(&repo, &checkout).unwrap();
        assert!(packages.installed.is_empty());
        assert!(!checkout.join("node_modules").exists() && !checkout.join("real/node_modules").exists());
    }

    #[test]
    fn a_checkout_with_its_own_node_modules_keeps_it() {
        let root = tempfile::tempdir().unwrap();
        let (repo, checkout) = workspace(root.path());
        write(checkout.join("node_modules/vitest/vitest.mjs"), "committed");
        Packages::default().link(&repo, &checkout).unwrap();
        assert_eq!(std::fs::read_to_string(checkout.join("node_modules/vitest/vitest.mjs")).unwrap(), "committed");
        assert!(!checkout.join("node_modules/.bin").exists());
    }
    fn git(dir: &Path, args: &[&str]) {
        assert!(Command::new("git").args(args).current_dir(dir).status().unwrap().success());
    }

    /// People link a git worktree's `node_modules` to that of another one.
    #[test]
    fn a_link_to_the_packages_is_followed_unless_it_is_in_git() {
        let root = tempfile::tempdir().unwrap();
        let (main, checkout) = workspace(root.path());
        let worktree = main.parent().unwrap().join("worktree");
        write(worktree.join("package.json"), "{}");
        link(Path::new("../repo/node_modules"), &worktree.join("node_modules")).unwrap();
        git(&worktree, &["init", "-q"]);
        let mut packages = Packages::default();
        packages.link(&worktree, &checkout).unwrap();
        assert_eq!(packages.installed, BTreeMap::from([(main.join("node_modules"), "".into())]));
        assert_eq!(packages.workspaces, BTreeSet::from([main.clone()]));
        assert_eq!(std::fs::read_to_string(checkout.join("node_modules/@w/a/index.js")).unwrap(), "reviewed");
        git(&worktree, &["add", "node_modules"]);
        assert_eq!(installed_in(&worktree, Path::new("")), None);
    }

    #[test]
    fn a_worktree_in_the_main_one_uses_its_packages() {
        let root = tempfile::tempdir().unwrap();
        let (main, checkout) = workspace(root.path());
        let worktree = main.join(".worktrees/x");
        write(worktree.join("package.json"), "{}");
        let mut packages = Packages::default();
        let (_, other) = workspace(&root.path().join("other"));
        for checkout in [checkout, other] {
            packages.link(&worktree, &checkout).unwrap();
            assert_eq!(packages.workspaces, BTreeSet::from([main.clone()]));
            assert!(checkout.join("packages/b/node_modules/left-pad/index.js").exists());
        }
    }

    #[test]
    fn a_root_that_is_no_package_is_linked_and_copies_are_noted() {
        let root = tempfile::tempdir().unwrap();
        let (repo, checkout) = workspace(root.path());
        std::fs::rename(checkout.join("package.json"), checkout.join("other.json")).unwrap();
        write(repo.join("node_modules/.pnpm/@w+c@file+packages+c/node_modules/@w/c/index.js"), "installed");
        let copy = "node_modules/.pnpm/@w+c@file+packages+c/node_modules/@w/c";
        link(&repo.join(copy), &repo.join("packages/b/node_modules/c")).unwrap();
        let mut packages = Packages::default();
        packages.link(&repo, &checkout).unwrap();
        assert!(checkout.join("node_modules/.pnpm/left-pad@1").exists());
        assert_eq!(packages.copied, BTreeSet::from([copy.into()]));
    }

    /// Under bubblewrap an installed package that imports one of the
    /// workspace gets the reviewed one, also when the working tree is in a
    /// directory that tests may read.
    #[test]
    fn installed_packages_see_the_checkouts_packages() {
        if detect() != SandboxKind::Bubblewrap {
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let (repo, checkout) = workspace(root.path());
        let mut packages = Packages::default();
        packages.link(&repo, &checkout).unwrap();
        let mut config = ExecutionConfig::default();
        config.readable_paths.push(root.path().display().to_string());
        let read = format!("cd {} && cat packages/a/index.js node_modules/vitest/vitest.mjs", repo.display());
        config.commands.insert("javascript".into(), format!("{read}; touch node_modules/vitest/x packages/a/x"));
        let cache = root.path().join("cache");
        std::fs::create_dir(&cache).unwrap();
        let env = ExecutionEnv {
            base: checkout.clone(),
            head: checkout,
            cache,
            sandbox: SandboxKind::Bubblewrap,
            config,
            copies: Default::default(),
            packages,
        };
        for _ in 0..2 {
            let output = env.run(Side::Head, "x.test.js", "x", false).unwrap().1.output;
            assert!(output.starts_with("reviewedvitest") && output.contains("Read-only file system"), "{output}");
        }
        assert!(!repo.join("packages/a/x").exists());
    }
}
