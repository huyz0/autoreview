//! The npm packages that tests in a scratch checkout use. `node_modules` is
//! not in git, so a checkout has none, and installing would need the network
//! and run install scripts. Tests use what is installed in the user's own
//! repository instead.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use autoreview_schema::ExecutionConfig;

use super::sandbox::{Mount, SandboxKind};

const DIR: &str = "node_modules";

/// Where pnpm, Bun, npm and Deno keep the packages that the entries of a
/// `node_modules` link to, and Prisma its generated code. The rest that
/// starts with a dot is caches and records.
const STORES: &[&str] = &[".pnpm", ".bun", ".store", ".deno", ".prisma"];

/// bwrap takes no more than 9000 arguments, three for each mount.
const MOST_MOUNTS: usize = 2500;

/// The npm packages for the tests in each checkout.
#[derive(Debug, Default)]
pub struct Packages {
    /// By checkout, for bubblewrap.
    linked: BTreeMap<PathBuf, Linked>,
    /// Copies of the workspace's own packages that pnpm made when it
    /// installed, so they are not of the reviewed commit.
    pub copied: BTreeSet<PathBuf>,
}

/// What a JavaScript test under bubblewrap gets besides the checkout. The
/// checkout itself stays as it is, for git and for tests in other languages.
#[derive(Debug)]
pub struct Linked {
    /// The `node_modules` directories, to copy over a copy of the checkout.
    pub tree: tempfile::TempDir,
    /// The installed packages, each to be mounted in one of those.
    mounts: Vec<Mount>,
}

impl Linked {
    /// bwrap follows a link to any directory of the host, so no source may
    /// be one, also not by now.
    pub fn mounts(&self) -> Vec<Mount> {
        self.mounts.iter().filter(|mount| is_plain_dir(&mount.from)).cloned().collect()
    }
}

impl Packages {
    /// Gives each directory of `checkout` a `node_modules` like the one that
    /// it has in `repo`: under bubblewrap for `linked`, else in the checkout.
    ///
    /// The directory itself is a real one, because Vite and others write
    /// caches in it. The installed packages in it are mounted, or links if
    /// that is not possible. A link to a package of the workspace itself
    /// leads to its sources in the checkout: the ones in `repo` can be of
    /// any version.
    pub fn link(&mut self, repo: &Path, checkout: &Path, sandbox: SandboxKind, config: &ExecutionConfig) -> anyhow::Result<()> {
        if installs_packages(config) {
            return Ok(());
        }
        let tree = (sandbox == SandboxKind::Bubblewrap).then(tempfile::tempdir).transpose()?;
        let mut links = Links { repo: &repo.canonicalize()?, checkout, mounts: tree.is_some().then(Vec::new), copied: &mut self.copied };
        let mut dirs = vec![PathBuf::new()];
        let mut found = false;
        while let Some(dir) = dirs.pop() {
            dirs.extend(directories(checkout, &dir)?);
            let (installed, own) = (links.repo.join(&dir).join(DIR), checkout.join(&dir).join(DIR));
            if own.symlink_metadata().is_ok() || !is_plain_dir(&installed) {
                continue;
            }
            let to = match &tree {
                Some(tree) => tree.path().join(&dir),
                None => checkout.join(&dir),
            };
            if tree.is_some() {
                std::fs::create_dir_all(&to)?;
            } else if !found {
                exclude(checkout)?;
            }
            found = true;
            let to = to.join(DIR);
            links.entries(&installed, &to, &own)?;
            let note = to.join("autoreview.txt");
            if tree.is_none() && note.symlink_metadata().is_err() {
                // Go refuses `//go:embed web/*` if a directory in `web` has
                // no file.
                write_new(&note, b"Links to installed packages, made by autoreview.\n")?;
            }
        }
        if let (Some(tree), Some(mounts), true) = (tree, links.mounts, found) {
            anyhow::ensure!(mounts.len() <= MOST_MOUNTS, "{} packages are too many to show them to a test", mounts.len());
            self.linked.insert(checkout.to_path_buf(), Linked { tree, mounts });
        }
        Ok(())
    }

    /// What a JavaScript test in `checkout` gets under bubblewrap.
    pub fn linked(&self, checkout: &Path) -> Option<&Linked> {
        self.linked.get(checkout)
    }
}

/// How the entries of a `node_modules` are made.
struct Links<'a> {
    /// Without links.
    repo: &'a Path,
    checkout: &'a Path,
    /// `None` if nothing can be mounted.
    mounts: Option<Vec<Mount>>,
    copied: &'a mut BTreeSet<PathBuf>,
}

impl Links<'_> {
    /// Makes the directory `to` like `from`, a `node_modules` or a directory
    /// in one. A test sees it at `at`.
    fn entries(&mut self, from: &Path, to: &Path, at: &Path) -> anyhow::Result<()> {
        std::fs::create_dir(to)?;
        for entry in std::fs::read_dir(from)? {
            let entry = entry?;
            let (name, kind, path) = (entry.file_name(), entry.file_type()?, entry.path());
            let text = name.to_string_lossy();
            let to = to.join(&name);
            if kind.is_symlink() {
                // Many a link leads nowhere, such as one to a removed package.
                if let Ok(real) = path.canonicalize() {
                    self.note_copy(&real);
                    link(&self.target(real), &to)?;
                }
            } else if kind.is_file() && from.ends_with(".bin") {
                self.script(&path, &to)?;
            } else if kind.is_dir() && (text == ".bin" || text.starts_with('@') && !self.is_mounted_whole(&path)?) {
                self.entries(&path, &to, &at.join(&name))?;
            } else if kind.is_dir() && (!text.starts_with('.') || STORES.contains(&&*text)) {
                match &mut self.mounts {
                    Some(mounts) => {
                        std::fs::create_dir(&to)?;
                        mounts.push(Mount { from: path, at: at.join(&name) });
                    }
                    None => link(&path, &to)?,
                }
            }
        }
        Ok(())
    }

    /// Whether an `@scope` is one mount, to have fewer: if it holds installed
    /// packages and not only links to them.
    fn is_mounted_whole(&self, scope: &Path) -> anyhow::Result<bool> {
        if self.mounts.is_none() {
            return Ok(false);
        }
        for entry in std::fs::read_dir(scope)? {
            if entry?.file_type()?.is_dir() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Where a link to `real` leads. What is mounted is at the same place in
    /// the checkout as in the repository.
    fn target(&self, real: PathBuf) -> PathBuf {
        match real.strip_prefix(self.repo) {
            Ok(path) if self.mounts.is_some() || !path.iter().any(|part| part == OsStr::new(DIR)) => self.checkout.join(path),
            _ => real,
        }
    }

    /// pnpm names a copy of a directory after its path, as in
    /// `.pnpm/a@file+packages+a`. A packed package looks the same but for
    /// its ending.
    fn note_copy(&mut self, real: &Path) {
        let Ok(path) = real.strip_prefix(self.repo) else { return };
        let is_copy = |part: &OsStr| {
            let part = part.to_string_lossy();
            part.contains("@file+") && ![".tgz", ".tar"].iter().any(|ending| part.contains(ending))
        };
        if path.iter().any(is_copy) {
            self.copied.insert(path.to_path_buf());
        }
    }

    /// Copies a script of `.bin`. pnpm's start a program by its path relative
    /// to the script, and name directories of the repository in `NODE_PATH`,
    /// which tests must not get.
    fn script(&self, from: &Path, to: &Path) -> anyhow::Result<()> {
        let bytes = std::fs::read(from)?;
        let (Ok(text), true) = (std::str::from_utf8(&bytes), self.mounts.is_some()) else {
            write_new(to, &bytes)?;
            return Ok(std::fs::set_permissions(to, from.metadata()?.permissions())?);
        };
        let (repo, checkout) = (format!("{}/", self.repo.display()), format!("{}/", self.checkout.display()));
        let mut changed = String::new();
        for part in text.split_inclusive(&repo) {
            // Not in the middle of another path, such as `../x/src/` for a
            // repository that is `/src`.
            match part.strip_suffix(&repo) {
                Some(before) if before.ends_with([':', ';', '"', '\'', '=', ' ', '\n']) => changed.extend([before, &checkout]),
                _ => changed.push_str(part),
            }
        }
        write_new(to, changed.as_bytes())?;
        Ok(std::fs::set_permissions(to, from.metadata()?.permissions())?)
    }
}

/// Writes a file that must not be there yet. Of a link that is, it does not
/// write what the link leads to.
fn write_new(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    std::fs::File::create_new(path)?.write_all(bytes)
}

/// Whether the user's own command for JavaScript tests installs packages. It
/// then works as it does without ours, which it could not replace, or would
/// change in the repository.
fn installs_packages(config: &ExecutionConfig) -> bool {
    let commands = [&config.commands, &config.fix.build_commands, &config.fix.test_commands];
    let ours = |language: &&str| commands.iter().filter_map(|commands| commands.get(*language)).any(|command| is_install(command));
    ["javascript", "typescript"].iter().any(ours)
}

/// Finds `npm ci`, `pnpm --frozen-lockfile install`, `yarn` and the like.
fn is_install(command: &str) -> bool {
    command.split(['&', '|', ';', '\n', '(', ')']).any(|command| {
        let words = command.split_whitespace().map(|word| word.trim_matches(['"', '\'']));
        // `pnpm@9` names a version.
        let mut words = words.map(|word| word.split_once('@').map_or(word, |(name, _)| name));
        let Some(program) = words.find(|word| ["npm", "pnpm", "yarn", "bun"].contains(word)) else { return false };
        while let Some(word) = words.next() {
            if ["-C", "--dir", "--prefix", "--cwd", "-F", "--filter", "-w", "--workspace"].contains(&word) {
                words.next();
            } else if !word.starts_with('-') {
                return ["ci", "clean-install", "i", "install", "add"].contains(&word);
            }
        }
        program == "yarn"
    })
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
    rules.push_str(&format!("\n{DIR}/\n"));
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

    fn env(root: &Path, checkout: PathBuf, sandbox: SandboxKind, commands: &[(&str, String)], packages: Packages) -> ExecutionEnv {
        let cache = root.join("cache");
        std::fs::create_dir_all(&cache).unwrap();
        let mut config = ExecutionConfig::default();
        config.commands.extend(commands.iter().map(|(language, command)| (language.to_string(), command.clone())));
        ExecutionEnv { base: checkout.clone(), head: checkout, cache, sandbox, config, copies: Default::default(), packages }
    }

    /// In every kind of sandbox a test finds the installed packages, and the
    /// workspace's own as they are in the checkout.
    #[test]
    fn a_test_gets_the_installed_packages_and_the_checkouts_own() {
        for sandbox in [SandboxKind::None, detect()] {
            let root = tempfile::tempdir().unwrap();
            let (repo, checkout) = workspace(root.path());
            std::fs::create_dir(checkout.join(".git")).unwrap();
            let mut packages = Packages::default();
            packages.link(&repo, &checkout, sandbox, &ExecutionConfig::default()).unwrap();
            assert!(packages.copied.is_empty());
            let files = [
                ("node_modules/@w/a/index.js", "reviewed"),
                ("packages/b/node_modules/a/index.js", "reviewed"),
                ("node_modules/vitest/vitest.mjs", "vitest"),
                ("node_modules/.bin/vitest", "vitest"),
                ("node_modules/@types/node/index.d.ts", "types"),
                ("packages/b/node_modules/left-pad/index.js", "left-pad"),
                ("node_modules/.pnpm/left-pad@1/node_modules/left-pad/index.js", "left-pad"),
            ];
            let cat = files.map(|(file, _)| format!("cat {file}; echo")).join("; ");
            let look = "touch node_modules/.vite; ls -d node_modules/.cache node_modules/gone packages/a/node_modules 2>/dev/null; echo end";
            let env = env(root.path(), checkout.clone(), sandbox, &[("javascript", format!("{cat}; {look}"))], packages);
            let output = env.run(Side::Head, "x.test.js", "x", false).unwrap().1.output;
            let expected: Vec<_> = files.iter().map(|(_, text)| *text).chain(["end"]).collect();
            assert_eq!(output.lines().collect::<Vec<_>>(), expected, "{sandbox:?}");
            if sandbox == SandboxKind::Bubblewrap {
                assert!(!checkout.join("node_modules").exists(), "git and other languages don't see them");
            } else {
                assert!(std::fs::read_to_string(checkout.join(".git/info/exclude")).unwrap().contains("node_modules/"));
            }
        }
    }

    /// An installed package finds one of the workspace, or the project that
    /// it is installed in, where it is in the repository. It can't be
    /// changed. Tests in other languages see nothing of all this. The test
    /// then puts a link where the next run mounts packages, which bwrap
    /// would follow.
    #[test]
    fn packages_are_mounted_at_their_place() {
        if detect() != SandboxKind::Bubblewrap {
            return;
        }
        let attacks = [
            "mv node_modules moved; ln -s /oldroot{root} node_modules",
            "mv packages moved; ln -s /oldroot{root} packages",
            "rm -r node_modules/@w; mkdir -p a; cd packages/b; mv node_modules m; ln -s /oldroot{root} node_modules",
        ];
        for attack in attacks {
            let root = tempfile::tempdir().unwrap();
            let (repo, checkout) = workspace(root.path());
            let around = repo.join("node_modules/.pnpm/left-pad@1/node_modules");
            link(Path::new("../../../../packages/a"), &around.join("a")).unwrap();
            write(repo.join("packages/b/node_modules/real/index.js"), "real");
            link(Path::new("../.."), &repo.join("packages/b/node_modules/real/up")).unwrap();
            let mut packages = Packages::default();
            packages.link(&repo, &checkout, SandboxKind::Bubblewrap, &ExecutionConfig::default()).unwrap();
            let commands = [
                "cat node_modules/.pnpm/left-pad@1/node_modules/a/index.js packages/b/node_modules/real/index.js".into(),
                "ls packages/b/node_modules/real/up; readlink -f node_modules/vitest".into(),
                "touch node_modules/vitest/x packages/b/node_modules/real/x node_modules/@types/x".into(),
                attack.replace("{root}", &root.path().display().to_string()),
                "echo end".into(),
            ];
            let commands = [("javascript", commands.join("; ")), ("python", "find . -name node_modules; ls packages".into())];
            let env = env(root.path(), checkout.clone(), SandboxKind::Bubblewrap, &commands, packages);
            for _ in 0..3 {
                let output = env.run(Side::Head, "x.test.js", "x", false).unwrap().1.output;
                let start = format!("reviewedrealnode_modules\npackage.json\n{}\nend\n", checkout.join("node_modules/vitest").display());
                assert!(output.starts_with(&start), "{output}");
                assert_eq!(output.matches("Read-only file system").count(), 3, "{output}");
                let python = env.run(Side::Head, "test_x.py", "x", false).unwrap().1.output;
                assert_eq!(python, "a\nb\n");
            }
            let left: BTreeSet<_> = std::fs::read_dir(root.path()).unwrap().map(|entry| entry.unwrap().file_name()).collect();
            assert_eq!(left, ["cache", "checkout", "repo"].map(Into::into).into());
        }
    }

    /// The reviewed change can hold links, also in place of `node_modules`,
    /// and the user may have it checked out.
    #[test]
    fn links_in_the_way_are_not_followed() {
        for sandbox in [SandboxKind::None, SandboxKind::Bubblewrap] {
            let root = tempfile::tempdir().unwrap();
            let secret = root.path().canonicalize().unwrap().join("secret");
            write(secret.join("node_modules/token"), "");
            write(secret.join("package.json"), "{}");
            let (repo, checkout) = (root.path().join("repo"), root.path().join("checkout"));
            for dir in [&repo, &checkout] {
                write(dir.join("package.json"), "{}");
                link(&secret, &dir.join("linked")).unwrap();
            }
            link(&secret.join("node_modules"), &repo.join("node_modules")).unwrap();
            for dir in ["real", "committed"] {
                write(checkout.join(dir).join("package.json"), "{}");
            }
            link(&secret, &repo.join("real")).unwrap();
            link(&secret, &checkout.join("committed/node_modules")).unwrap();
            write(repo.join("committed/node_modules/x/index.js"), "");
            write(checkout.join("note/package.json"), "{}");
            std::fs::create_dir_all(repo.join("note/node_modules")).unwrap();
            link(&secret.join("package.json"), &repo.join("note/node_modules/autoreview.txt")).unwrap();
            let mut packages = Packages::default();
            packages.link(&repo, &checkout, sandbox, &ExecutionConfig::default()).unwrap();
            assert!(packages.linked(&checkout).is_none_or(|linked| linked.mounts().is_empty()));
            assert_eq!(std::fs::read_to_string(secret.join("package.json")).unwrap(), "{}");
            assert!(!checkout.join("node_modules").exists() && !checkout.join("real/node_modules").exists());
            assert_eq!(std::fs::read_dir(&secret).unwrap().count(), 2);
        }
    }

    #[test]
    fn a_package_that_became_a_link_is_not_mounted() {
        let root = tempfile::tempdir().unwrap();
        let (repo, checkout) = workspace(root.path());
        let mut packages = Packages::default();
        packages.link(&repo, &checkout, SandboxKind::Bubblewrap, &ExecutionConfig::default()).unwrap();
        let sources = || -> BTreeSet<_> { packages.linked(&checkout).unwrap().mounts().into_iter().map(|mount| mount.from).collect() };
        let modules = repo.join(DIR);
        assert_eq!(sources(), [".pnpm", "@types", "vitest"].map(|name| modules.join(name)).into());
        std::fs::rename(modules.join("vitest"), repo.join("moved")).unwrap();
        link(root.path(), &modules.join("vitest")).unwrap();
        assert_eq!(sources(), [".pnpm", "@types"].map(|name| modules.join(name)).into());
        std::fs::rename(&modules, repo.join("all")).unwrap();
        link(&repo.join("all"), &modules).unwrap();
        assert!(sources().is_empty());
    }

    #[test]
    fn a_checkout_with_its_own_node_modules_keeps_it() {
        let root = tempfile::tempdir().unwrap();
        let (repo, checkout) = workspace(root.path());
        write(checkout.join("node_modules/vitest/vitest.mjs"), "committed");
        let mut packages = Packages::default();
        packages.link(&repo, &checkout, SandboxKind::Bubblewrap, &ExecutionConfig::default()).unwrap();
        packages.link(&repo, &checkout, SandboxKind::None, &ExecutionConfig::default()).unwrap();
        assert!(!packages.linked(&checkout).unwrap().tree.path().join("node_modules").exists());
        assert_eq!(std::fs::read_to_string(checkout.join("node_modules/vitest/vitest.mjs")).unwrap(), "committed");
        assert!(!checkout.join("node_modules/.bin").exists());
    }

    #[test]
    fn a_root_that_is_no_package_is_linked_and_copies_are_noted() {
        let root = tempfile::tempdir().unwrap();
        let (repo, checkout) = workspace(root.path());
        std::fs::rename(checkout.join("package.json"), checkout.join("other.json")).unwrap();
        let copy = "node_modules/.pnpm/@w+c@file+packages+c/node_modules/@w/c";
        let packed = "node_modules/.pnpm/d@file+d-1.0.0.tgz/node_modules/d";
        for (name, real) in [("c", copy), ("d", packed)] {
            write(repo.join(real).join("index.js"), "installed");
            link(&repo.join(real), &repo.join("packages/b/node_modules").join(name)).unwrap();
        }
        let mut packages = Packages::default();
        packages.link(&repo, &checkout, SandboxKind::None, &ExecutionConfig::default()).unwrap();
        assert!(checkout.join("node_modules/.pnpm/left-pad@1").exists());
        assert_eq!(packages.copied, BTreeSet::from([copy.into()]));
    }

    #[test]
    fn a_command_that_installs_packages_gets_none() {
        for (command, installs) in [
            ("npm ci && npx vitest run {file}", true),
            ("cd web; pnpm --frozen-lockfile install && pnpm test", true),
            ("corepack yarn --immutable && yarn jest {file}", true),
            ("(bun i) && bun test {file}", true),
            ("npm --prefix web ci && npx vitest run {file}", true),
            ("npx -y pnpm@9 -C web i; npx jest {file}", true),
            ("bash -c 'npm ci && npx jest {file}'", true),
            ("npm run ci -- {file}", false),
            ("npm install-test", false),
            ("npx --no-install mocha {file}", false),
            ("pnpm exec jest {file}", false),
            ("yarn jest install.test.js", false),
        ] {
            assert_eq!(is_install(command), installs, "{command}");
            let mut config = ExecutionConfig::default();
            config.fix.test_commands.insert("typescript".into(), command.into());
            assert_eq!(installs_packages(&config), installs);
            config.fix.test_commands.clear();
            config.commands.insert("python".into(), command.into());
            assert!(!installs_packages(&config));
        }
    }

    #[test]
    fn a_script_of_pnpm_names_the_checkout() {
        use std::os::unix::fs::PermissionsExt as _;
        let root = tempfile::tempdir().unwrap();
        let (repo, checkout) = workspace(root.path());
        let text = |dir: &Path| {
            format!("export NODE_PATH=\"{0}/node_modules/.pnpm/jest@1:{0}/x\"\nexec node \"$basedir/..{1}/x\"\n# {0}/y", dir.display(), repo.display())
        };
        let script = Path::new("packages/b/node_modules/.bin/jest");
        write(repo.join(script), &text(&repo));
        std::fs::set_permissions(repo.join(script), std::fs::Permissions::from_mode(0o555)).unwrap();
        let mut packages = Packages::default();
        packages.link(&repo, &checkout, SandboxKind::Bubblewrap, &ExecutionConfig::default()).unwrap();
        let linked = packages.linked(&checkout).unwrap().tree.path().join(script);
        assert_eq!(std::fs::read_to_string(&linked).unwrap(), text(&checkout));
        assert_eq!(linked.metadata().unwrap().permissions().mode() & 0o777, 0o555);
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
            packages.link(&repo, &checkout, sandbox, &ExecutionConfig::default()).unwrap();
            let env = env(root.path(), checkout, sandbox, &[], packages);
            let run = env.run(Side::Head, "web_test.go", "TestX", false).unwrap().1;
            assert_eq!(run.exit_code, Some(0), "{sandbox:?}: {}", run.output);
        }
    }
}
