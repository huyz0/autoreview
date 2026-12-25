//! The npm packages that tests in a scratch checkout use. `node_modules` is
//! not in git, so a checkout has none, and installing would need the network
//! and run install scripts. Tests use what is installed in the user's own
//! repository instead.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use super::sandbox::{Mount, SandboxKind};

const DIR: &str = "node_modules";

/// Beside a `node_modules` of a checkout. bubblewrap shows the installed
/// packages in the `node_modules` of this directory: they have to be inside
/// the project, because Vite refuses to load other files.
const STORE: &str = ".autoreview-packages";

/// In each directory that is added to a checkout. Go refuses to build a
/// package with `//go:embed web/*` if a directory in `web` has no file.
const NOTE: &str = "autoreview.txt";

/// The npm packages that the checkouts link to.
#[derive(Debug, Default)]
pub struct Packages {
    /// For each checkout, what bubblewrap has to mount there.
    mounts: BTreeMap<PathBuf, BTreeSet<Mount>>,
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
    pub fn link(&mut self, repo: &Path, checkout: &Path, sandbox: SandboxKind) -> anyhow::Result<()> {
        let mut links = Links {
            repo: &repo.canonicalize()?,
            checkout,
            mounted: sandbox == SandboxKind::Bubblewrap,
            stores: BTreeSet::new(),
            made: BTreeSet::new(),
            copied: &mut self.copied,
        };
        let mut dirs = vec![PathBuf::new()];
        let mut excluded = false;
        while let Some(dir) = dirs.pop() {
            dirs.extend(directories(checkout, &dir)?);
            let (installed, own) = (links.repo.join(&dir).join(DIR), checkout.join(&dir).join(DIR));
            if own.symlink_metadata().is_ok() || !is_plain_dir(&installed) {
                continue;
            }
            if !excluded {
                exclude(checkout)?;
                excluded = true;
            }
            links.entries(&installed, &own, OsStr::new(""))?;
            links.made.insert(dir);
        }
        links.own_packages_of_stores()?;
        if links.mounted {
            let mount = |dir: &PathBuf| Mount { from: links.repo.join(dir).join(DIR), at: store(checkout, dir) };
            self.mounts.insert(checkout.to_path_buf(), links.stores.iter().map(mount).collect());
        }
        Ok(())
    }

    /// The directories to show read-only to a test in `checkout`. bwrap
    /// follows a link to any directory of the host, so none may be one, also
    /// not by now.
    pub fn mounts(&self, checkout: &Path) -> Vec<Mount> {
        self.mounts.get(checkout).into_iter().flatten().filter(|mount| is_plain_dir(&mount.from)).cloned().collect()
    }
}

/// Where the packages installed in `dir` are mounted.
fn store(checkout: &Path, dir: &Path) -> PathBuf {
    checkout.join(dir).join(STORE).join(DIR)
}

/// The links made in one checkout.
struct Links<'a> {
    repo: &'a Path,
    checkout: &'a Path,
    /// Whether the packages will be mounted in the checkout. If not, the
    /// links lead to the repository.
    mounted: bool,
    /// The directories whose installed packages are linked to.
    stores: BTreeSet<PathBuf>,
    /// The directories that got a `node_modules`. The reviewed commit can
    /// have its own in another, which can be a link to anywhere.
    made: BTreeSet<PathBuf>,
    copied: &'a mut BTreeSet<PathBuf>,
}

impl Links<'_> {
    /// Makes the directory `to` with a link for each entry of `from`, which
    /// is a `node_modules` or its directory `inner`.
    fn entries(&mut self, from: &Path, to: &Path, inner: &OsStr) -> anyhow::Result<()> {
        std::fs::create_dir(to)?;
        if inner.is_empty() {
            std::fs::write(to.join(NOTE), "Links to installed packages, made by autoreview.\n")?;
        }
        for entry in std::fs::read_dir(from)? {
            let entry = entry?;
            let (name, path) = (entry.file_name(), entry.path());
            let text = name.to_string_lossy();
            if text == NOTE {
                continue;
            }
            // `@scope` directories hold packages, and `.bin` programs.
            if (text.starts_with('@') || text == ".bin") && !path.is_symlink() {
                self.entries(&path, &to.join(&name), &name)?;
                continue;
            }
            if inner == ".bin" && !path.is_symlink() && path.is_file() {
                self.script(&path, &to.join(&name))?;
                continue;
            }
            // pnpm's programs look for `.pnpm` by path, and `.prisma` holds
            // generated code. The rest that starts with a dot is caches and
            // records of the package manager.
            if text.starts_with('.') && text != ".pnpm" && text != ".prisma" {
                continue;
            }
            let Ok(real) = path.canonicalize() else { continue };
            // pnpm names a copy after the path, as in `.pnpm/a@file+packages+a`.
            if let Some(path) = real.strip_prefix(self.repo).ok().filter(|path| path.to_string_lossy().contains("@file+")) {
                self.copied.insert(path.to_path_buf());
            }
            if let Some(target) = self.target(real)? {
                link(&target, &to.join(&name))?;
            }
        }
        Ok(())
    }

    /// Copies a script of `.bin`. pnpm's start a program by its path relative
    /// to the script, and name directories of the repository in `NODE_PATH`:
    /// these become the ones that a link would lead to.
    fn script(&mut self, from: &Path, to: &Path) -> anyhow::Result<()> {
        let (Ok(text), true) = (std::fs::read_to_string(from), self.mounted) else {
            std::fs::copy(from, to)?;
            return Ok(());
        };
        let start = format!("{}/", self.repo.display());
        let (mut changed, mut rest) = (String::new(), text.as_str());
        while let Some(at) = rest.find(&start) {
            let (before, path) = rest.split_at(at);
            changed.push_str(before);
            // Not in the middle of another path, such as `../x/src/` for a
            // repository that is `/src`.
            let len = if before.ends_with([':', ';', '"', '\'', '=', ' ', '\n']) {
                let len = path.find([':', ';', '"', '\'', '\n']).unwrap_or(path.len());
                let named = Path::new(&path[..len]);
                let in_checkout = self.checkout.join(named.strip_prefix(self.repo)?);
                changed.push_str(&self.target(named.to_path_buf())?.unwrap_or(in_checkout).to_string_lossy());
                len
            } else {
                changed.push_str(&start);
                start.len()
            };
            rest = &path[len..];
        }
        changed.push_str(rest);
        std::fs::write(to, changed)?;
        Ok(std::fs::set_permissions(to, from.metadata()?.permissions())?)
    }

    /// What to link to for an entry that is `real` in the repository. `None`
    /// if there is no place for it in the checkout.
    fn target(&mut self, real: PathBuf) -> anyhow::Result<Option<PathBuf>> {
        let Ok(path) = real.strip_prefix(self.repo) else { return Ok(Some(real)) };
        let Some(depth) = path.iter().position(|part| part == OsStr::new(DIR)) else {
            return Ok(Some(self.checkout.join(path)));
        };
        let dir: PathBuf = path.iter().take(depth).collect();
        let place = store(self.checkout, &dir);
        // `real` can be any path in a script. A `node_modules` that is a link
        // in the repository would show tests what it leads to.
        if !self.stores.contains(&dir)
            && is_plain_dir(&self.repo.join(&dir).join(DIR))
            && is_plain_dir(&self.checkout.canonicalize()?.join(&dir))
        {
            if self.mounted {
                // Fails if the reviewed commit has something of this name.
                let around = self.checkout.join(&dir).join(STORE);
                std::fs::create_dir(&around)?;
                std::fs::write(around.join(NOTE), "For installed packages, made by autoreview.\n")?;
                std::fs::create_dir(&place)?;
            }
            self.stores.insert(dir.clone());
        }
        if !self.mounted {
            return Ok(Some(real));
        }
        if !self.stores.contains(&dir) {
            return Ok(None);
        }
        Ok(Some(place.join(path.iter().skip(depth + 1).collect::<PathBuf>())))
    }

    /// An installed package can import one of the workspace. pnpm and Bun put
    /// a relative link for that beside it, which leads nowhere from a mounted
    /// store. Node then looks in the `node_modules` around the store. It also
    /// comes there before `NODE_PATH`, with which pnpm's scripts let a test
    /// import what its package doesn't name.
    fn own_packages_of_stores(&self) -> anyhow::Result<()> {
        for dir in self.stores.intersection(&self.made) {
            let modules = self.repo.join(dir).join(DIR);
            let installed = [".pnpm", ".bun", ".store"].iter().flat_map(|store| paths_in(&modules.join(store)));
            let shared = [".pnpm", ".bun"].map(|store| modules.join(store).join(DIR));
            for around in installed.map(|package| package.join(DIR)).chain(shared) {
                let named = paths_in(&around);
                let is_scope = |path: &&PathBuf| path.file_name().is_some_and(|name| name.to_string_lossy().starts_with('@'));
                let scopes = named.iter().filter(is_scope);
                for path in scopes.flat_map(|scope| paths_in(scope)).chain(named.iter().cloned()) {
                    self.own_package(dir, path.strip_prefix(&around)?, &path)?;
                }
            }
        }
        Ok(())
    }

    /// Links to the package `name` for what is installed in `dir`, if `path`
    /// is a link to a package of the workspace.
    fn own_package(&self, dir: &Path, name: &Path, path: &Path) -> anyhow::Result<()> {
        // Most links are to another package of the store.
        let is_own = |to: PathBuf| !to.iter().any(|part| part == OsStr::new(DIR));
        if !path.read_link().is_ok_and(is_own) {
            return Ok(());
        }
        let Ok(real) = path.canonicalize() else { return Ok(()) };
        let Some(package) = real.strip_prefix(self.repo).ok().filter(|package| is_own(package.to_path_buf())) else {
            return Ok(());
        };
        let modules = self.checkout.join(dir).join(DIR);
        let at = modules.join(name);
        let scope = at.parent().filter(|scope| *scope != modules);
        match scope.map(|scope| (scope, scope.symlink_metadata())) {
            Some((scope, Err(_))) => std::fs::create_dir(scope)?,
            // A link to a directory of the repository, or to any other.
            Some((_, Ok(scope))) if !scope.is_dir() => return Ok(()),
            _ => {}
        }
        if at.symlink_metadata().is_err() {
            link(&self.checkout.join(package), &at)?;
        }
        Ok(())
    }
}

/// What is in the directory `dir`, if it is one.
fn paths_in(dir: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(dir).into_iter().flatten().flatten().map(|entry| entry.path()).collect()
}

/// The directories in `dir` of `checkout` that can hold packages. No links,
/// so all that is found this way is in the checkout.
fn directories(checkout: &Path, dir: &Path) -> anyhow::Result<Vec<PathBuf>> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(checkout.join(dir))? {
        let entry = entry?;
        if entry.file_type()?.is_dir() && [".git", DIR, STORE].iter().all(|name| entry.file_name() != *name) {
            found.push(dir.join(entry.file_name()));
        }
    }
    Ok(found)
}

/// Whether `path` is a directory and no part of it a link. The user may have
/// the reviewed change checked out, and its links could show a test any
/// directory.
pub(super) fn is_plain_dir(path: &Path) -> bool {
    path.is_dir() && path.canonicalize().is_ok_and(|real| real == path)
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
    rules.push_str(&format!("\n{DIR}/\n{STORE}/\n"));
    Ok(std::fs::write(path, rules)?)
}

#[cfg(all(test, unix))]
mod tests {
    use autoreview_schema::ExecutionConfig;

    use super::super::sandbox::detect;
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
        packages.link(&repo, &checkout, SandboxKind::None).unwrap();
        assert!(packages.copied.is_empty() && packages.mounts(&checkout).is_empty());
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
        packages.link(&repo, &checkout, SandboxKind::None).unwrap();
        assert!(!checkout.join("node_modules").exists() && !checkout.join("real/node_modules").exists());
    }

    /// The same where autoreview adds links for pnpm's store: the commit has
    /// `node_modules` as a link, or the repository has a scope as one.
    #[test]
    fn nothing_is_made_behind_links() {
        for (sandbox, place) in [(SandboxKind::Bubblewrap, DIR), (SandboxKind::None, DIR), (SandboxKind::None, "node_modules/@x")] {
            let root = tempfile::tempdir().unwrap();
            let (repo, checkout) = workspace(root.path());
            let outside = root.path().join("outside");
            std::fs::create_dir(&outside).unwrap();
            let shared = repo.join("node_modules/.pnpm/node_modules/@x");
            std::fs::create_dir_all(&shared).unwrap();
            link(Path::new("../../../../packages/a"), &shared.join("a")).unwrap();
            let tree = if place == DIR { &checkout } else { &repo };
            link(&outside, &tree.join(place)).unwrap();
            Packages::default().link(&repo, &checkout, sandbox).unwrap();
            assert!(checkout.join("packages/b/node_modules/left-pad").is_symlink());
            assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 0, "{place}");
        }
    }

    /// pnpm's scripts also name directories that need not exist, or that are
    /// a link in the reviewed commit.
    #[test]
    fn a_script_adds_only_real_packages() {
        let root = tempfile::tempdir().unwrap();
        let (repo, checkout) = workspace(root.path());
        let secret = root.path().canonicalize().unwrap().join("secret");
        write(secret.join("key"), "");
        std::fs::create_dir_all(repo.join("packages/a/bin")).unwrap();
        std::fs::create_dir_all(checkout.join("packages/a/bin")).unwrap();
        link(&secret, &repo.join("packages/a/bin/node_modules")).unwrap();
        let named = ["packages/a/bin", "packages/a", "packages", "packages/../../secret", "gone"];
        let named = named.map(|dir| repo.join(dir).join(DIR).display().to_string());
        write(repo.join("node_modules/.bin/a"), &format!("export NODE_PATH=\"{}\"", named.join(":")));
        let mut packages = Packages::default();
        packages.link(&repo, &checkout, SandboxKind::Bubblewrap).unwrap();
        let from: Vec<_> = packages.mounts(&checkout).into_iter().map(|mount| mount.from).collect();
        assert_eq!(from, [repo.join(DIR)]);
        assert!(!checkout.join("packages/a/bin").join(STORE).exists() && !checkout.join("packages").join(STORE).exists());
        let text = std::fs::read_to_string(checkout.join("node_modules/.bin/a")).unwrap();
        assert!(!text.contains(repo.to_str().unwrap()), "{text}");
        // Replaced after the links were made.
        std::fs::rename(repo.join(DIR), repo.join("before")).unwrap();
        link(&secret, &repo.join(DIR)).unwrap();
        assert!(packages.mounts(&checkout).is_empty());
    }

    #[test]
    fn a_go_package_can_still_embed_a_directory_with_packages() {
        if !std::process::Command::new("go").arg("version").output().is_ok_and(|output| output.status.success()) {
            return;
        }
        for sandbox in [SandboxKind::None, detect()] {
            let root = tempfile::tempdir().unwrap();
            let (repo, checkout) = workspace(root.path());
            for (path, text) in [
                ("go.mod", "module demo\n\ngo 1.21\n"),
                ("web.go", "package demo\n\nimport \"embed\"\n\n//go:embed packages/*\nvar Web embed.FS\n"),
                ("web_test.go", "package demo\n\nimport \"testing\"\n\nfunc TestX(t *testing.T) {}\n"),
            ] {
                write(checkout.join(path), text);
            }
            std::fs::rename(repo.join("node_modules"), repo.join("packages/node_modules")).unwrap();
            let mut packages = Packages::default();
            packages.link(&repo, &checkout, sandbox).unwrap();
            assert!(checkout.join("packages/node_modules/vitest").is_symlink());
            let cache = root.path().join("cache");
            std::fs::create_dir(&cache).unwrap();
            let env = ExecutionEnv {
                base: checkout.clone(),
                head: checkout,
                cache,
                sandbox,
                config: ExecutionConfig::default(),
                copies: Default::default(),
                packages,
            };
            let run = env.run(Side::Head, "web_test.go", "TestX", false).unwrap().1;
            assert_eq!(run.exit_code, Some(0), "{sandbox:?}: {}", run.output);
        }
    }

    #[test]
    fn a_checkout_with_its_own_node_modules_keeps_it() {
        let root = tempfile::tempdir().unwrap();
        let (repo, checkout) = workspace(root.path());
        write(checkout.join("node_modules/vitest/vitest.mjs"), "committed");
        Packages::default().link(&repo, &checkout, SandboxKind::None).unwrap();
        assert_eq!(std::fs::read_to_string(checkout.join("node_modules/vitest/vitest.mjs")).unwrap(), "committed");
        assert!(!checkout.join("node_modules/.bin").exists());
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
        packages.link(&repo, &checkout, SandboxKind::None).unwrap();
        assert!(checkout.join("node_modules/.pnpm/left-pad@1").exists());
        assert_eq!(packages.copied, BTreeSet::from([copy.into()]));
    }

    /// Under bubblewrap the packages are inside the checkout, and one that
    /// imports a package of the workspace finds the reviewed one, as Node
    /// looks for it: in each `node_modules` above. The test then puts a link
    /// where the next run mounts packages, which bwrap would follow.
    #[test]
    fn packages_are_mounted_inside_the_checkout() {
        if detect() != SandboxKind::Bubblewrap {
            return;
        }
        let attacks = [
            "mv {store} moved; ln -s /oldroot{root} {store}",
            "mv packages moved; ln -s /oldroot{root} packages",
        ];
        for (dir, attack) in ["", "packages/b"].iter().zip(attacks) {
            let root = tempfile::tempdir().unwrap();
            let (repo, checkout) = workspace(root.path());
            let (top, scoped) = (repo.join(dir), Path::new("@w/a"));
            if !dir.is_empty() {
                // Everything is installed in `packages/b`, by itself.
                std::fs::rename(top.join(DIR), repo.join("unused")).unwrap();
                std::fs::rename(repo.join(DIR), top.join(DIR)).unwrap();
                std::fs::rename(top.join(DIR).join(scoped), repo.join("unused/a")).unwrap();
                link(Path::new("../../../a"), &top.join(DIR).join(scoped)).unwrap();
            }
            let mut packages = Packages::default();
            packages.link(&repo, &checkout, SandboxKind::Bubblewrap).unwrap();
            let store = Path::new(dir).join(STORE);
            let expected = Mount { from: top.join(DIR), at: checkout.join(&store).join(DIR) };
            assert_eq!(packages.mounts(&checkout), [expected]);
            let attack = attack.replace("{store}", &store.display().to_string()).replace("{root}", &root.path().display().to_string());
            let mut config = ExecutionConfig::default();
            let commands = [
                format!("cd ./{dir}"),
                "cat node_modules/@w/a/index.js node_modules/vitest/vitest.mjs node_modules/.bin/vitest".into(),
                "cat node_modules/.pnpm/left-pad@1/node_modules/left-pad/index.js".into(),
                "readlink -f node_modules/vitest; touch node_modules/vitest/x; touch node_modules/.x".into(),
                format!("cd {} && {attack}", checkout.display()),
                "echo end".into(),
            ];
            config.commands.insert("javascript".into(), commands.join("; "));
            config.commands.insert("python".into(), format!("ls -A {}", checkout.join(&store).join(DIR).display()));
            let cache = root.path().join("cache");
            std::fs::create_dir(&cache).unwrap();
            let env = ExecutionEnv {
                base: checkout.clone(),
                head: checkout.clone(),
                cache,
                sandbox: SandboxKind::Bubblewrap,
                config,
                copies: Default::default(),
                packages,
            };
            let python = env.run(Side::Head, "test_x.py", "x", false).unwrap().1;
            assert_eq!((python.output.as_str(), python.exit_code), ("", Some(0)), "only JavaScript tests get the packages");
            for _ in 0..3 {
                let output = env.run(Side::Head, "x.test.js", "x", false).unwrap().1.output;
                let real = checkout.join(&store).join("node_modules/vitest");
                let start = format!("reviewedvitestvitestleft-pad{}\n", real.display());
                assert!(output.starts_with(&start) && output.contains("end"), "{output}");
                assert_eq!(output.matches("Read-only file system").count(), 1, "{output}");
            }
            let left: BTreeSet<_> = std::fs::read_dir(root.path()).unwrap().map(|entry| entry.unwrap().file_name()).collect();
            assert_eq!(left, ["cache", "checkout", "repo"].map(Into::into).into());
        }
    }

    /// pnpm's script for a program, which names the repository, and the
    /// place where it links to all packages of the workspace.
    #[test]
    fn pnpms_scripts_lead_to_the_checkout() {
        use std::os::unix::fs::PermissionsExt as _;
        let root = tempfile::tempdir().unwrap();
        let (repo, checkout) = workspace(root.path());
        write(repo.join("packages/b/node_modules/.bin/jest"), &format!(
            "export NODE_PATH=\"{0}/node_modules/.pnpm/jest@1/node_modules:{0}/packages/b/node_modules:{0}/packages:/usr/lib\"\nexec node \"$basedir/..{0}/node_modules/x\"\n# {0}/node_modules/x",
            repo.display()
        ));
        std::fs::set_permissions(repo.join("packages/b/node_modules/.bin/jest"), std::fs::Permissions::from_mode(0o555)).unwrap();
        std::fs::create_dir_all(repo.join("node_modules/.pnpm/node_modules/@x")).unwrap();
        link(Path::new("../../../../packages/a"), &repo.join("node_modules/.pnpm/node_modules/@x/hoisted")).unwrap();
        for sandbox in [SandboxKind::Bubblewrap, SandboxKind::None] {
            let checkout = if sandbox == SandboxKind::None { workspace(&root.path().join("none")).1 } else { checkout.clone() };
            Packages::default().link(&repo, &checkout, sandbox).unwrap();
            assert_eq!(checkout.join("node_modules/@x/hoisted").read_link().unwrap(), checkout.join("packages/a"));
            let script = checkout.join("packages/b/node_modules/.bin/jest");
            assert_eq!(script.metadata().unwrap().permissions().mode() & 0o777, 0o555);
            let text = std::fs::read_to_string(script).unwrap();
            if sandbox == SandboxKind::Bubblewrap {
                let (shared, own) = (checkout.join(STORE).join(DIR), checkout.join("packages/b").join(STORE).join(DIR));
                assert_eq!(text, format!(
                    "export NODE_PATH=\"{0}/.pnpm/jest@1/node_modules:{1}/:{2}:/usr/lib\"\nexec node \"$basedir/..{3}/node_modules/x\"\n# {0}/x",
                    shared.display(), own.display(), checkout.join("packages").display(), repo.display()
                ));
            }
        }
    }

    /// Only packages in pnpm's store depend on these.
    #[test]
    fn an_installed_package_finds_the_workspaces_own_around_the_store() {
        let root = tempfile::tempdir().unwrap();
        let (repo, checkout) = workspace(root.path());
        let around = repo.join("node_modules/.pnpm/left-pad@1/node_modules");
        std::fs::create_dir(around.join("@x")).unwrap();
        for (target, name) in [("../../../../packages/a", "other"), ("../../../../../packages/a", "@x/a"), ("../../vitest@1/node_modules/vitest", "v")] {
            link(Path::new(target), &around.join(name)).unwrap();
        }
        Packages::default().link(&repo, &checkout, SandboxKind::Bubblewrap).unwrap();
        for name in ["other", "@x/a", "@w/a"] {
            assert_eq!(std::fs::read_link(checkout.join(DIR).join(name)).unwrap(), checkout.join("packages/a"), "{name}");
        }
        assert!(checkout.join(DIR).join("v").symlink_metadata().is_err());
    }

    #[test]
    fn a_commit_that_has_the_stores_name_is_refused() {
        let root = tempfile::tempdir().unwrap();
        let (repo, checkout) = workspace(root.path());
        link(root.path(), &checkout.join(STORE)).unwrap();
        assert!(Packages::default().link(&repo, &checkout, SandboxKind::Bubblewrap).is_err());
        assert!(!root.path().join(DIR).exists());
    }
}
