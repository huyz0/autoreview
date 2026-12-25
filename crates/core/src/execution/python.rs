//! Has Python tests in a scratch checkout import from the checkout, although
//! an editable install points at the user's own working tree.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;

use super::environment::Variables;
use super::workspace::elsewhere;

/// Python runs a module of this name at its start.
const CUSTOMIZE: &str = include_str!("sitecustomize.py");

/// A directory with `sitecustomize.py`, for PYTHONPATH, and the paths it
/// needs.
pub struct Python(tempfile::TempDir);

impl Python {
    pub fn new(repo: &Path) -> std::io::Result<Self> {
        let dir = tempfile::tempdir()?;
        std::fs::write(dir.path().join("sitecustomize.py"), CUSTOMIZE)?;
        let named = std::path::absolute(repo)?;
        let repo = repo.canonicalize()?;
        let (mut found, common) = (tracked(&repo)?, git_directory(&repo)?);
        // An install can have recorded any of them. A linked worktree is
        // often used with the environment of another.
        let mut roots = vec![repo, named];
        for other in worktrees(&roots[0]) {
            // Git also lists a deleted worktree. Something else can be there.
            let same = git_directory(&other).is_ok_and(|directory| directory == common);
            if let (false, true, Ok(files)) = (roots.contains(&other), same, tracked(&other)) {
                found.extend(files);
                roots.push(other);
            }
        }
        std::fs::write(dir.path().join("roots"), joined(roots.iter()))?;
        std::fs::write(dir.path().join("tracked"), joined(found.iter()))?;
        Ok(Self(dir))
    }

    /// What a test needs to read.
    pub fn directory(&self) -> std::io::Result<PathBuf> {
        self.0.path().canonicalize()
    }

    /// The variables for a test in `checkout`. `before` is the PYTHONPATH
    /// that autoreview was started with.
    pub fn variables(&self, checkout: &Path, before: Option<OsString>) -> anyhow::Result<Variables> {
        let before = before.filter(|before| !before.is_empty());
        let before = before.iter().flat_map(std::env::split_paths);
        let path = std::env::join_paths(std::iter::once(self.directory()?).chain(before))?;
        Ok(vec![("PYTHONPATH".into(), path), ("AUTOREVIEW_CHECKOUT".into(), checkout.into())])
    }
}

/// The worktrees of the repository, `repo` among them.
fn worktrees(repo: &Path) -> Vec<PathBuf> {
    let list = git(repo, &["worktree", "list", "--porcelain"]).unwrap_or_default();
    let paths = list.split(|byte| *byte == b'\n').filter_map(|line| line.strip_prefix(b"worktree "));
    paths.map(path_from).filter(|path| path.is_dir()).collect()
}

/// The common git directory of the worktrees of the repository that `dir`
/// is in.
fn git_directory(dir: &Path) -> std::io::Result<PathBuf> {
    let found = git(dir, &["rev-parse", "--git-common-dir"])?;
    dir.join(path_from(found.strip_suffix(b"\n").unwrap_or(&found))).canonicalize()
}

/// The files of the commit that is checked out in `worktree`, and their
/// directories. A submodule is neither.
fn tracked(worktree: &Path) -> std::io::Result<BTreeSet<PathBuf>> {
    let entries = git(worktree, &["ls-tree", "-r", "-z", "HEAD"])?;
    let entries = entries.split(|byte| *byte == 0).filter(|entry| !entry.starts_with(b"160000 "));
    let files = entries.filter_map(|entry| entry.splitn(2, |byte| *byte == b'\t').nth(1)).map(path_from);
    let mut found = BTreeSet::new();
    for file in files {
        let new = file.ancestors().take_while(|path| !path.as_os_str().is_empty() && !found.contains(*path));
        let new: Vec<_> = new.map(Path::to_path_buf).collect();
        found.extend(new);
    }
    Ok(found)
}

fn git(repo: &Path, args: &[&str]) -> std::io::Result<Vec<u8>> {
    let output = elsewhere(Command::new("git")).arg("-C").arg(repo).args(args).output()?;
    if output.status.success() {
        return Ok(output.stdout);
    }
    Err(std::io::Error::other(format!("git {}: {}", args[0], String::from_utf8_lossy(&output.stderr).trim())))
}

#[cfg(unix)]
fn path_from(bytes: &[u8]) -> PathBuf {
    use std::os::unix::ffi::OsStrExt;
    std::ffi::OsStr::from_bytes(bytes).into()
}

#[cfg(not(unix))]
fn path_from(bytes: &[u8]) -> PathBuf {
    String::from_utf8_lossy(bytes).into_owned().into()
}

/// The paths with a zero byte after each, which no path has in it.
fn joined<'a>(paths: impl Iterator<Item = &'a PathBuf>) -> Vec<u8> {
    paths.flat_map(|path| [path.as_os_str().as_encoded_bytes(), b"\0"].concat()).collect()
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::symlink;
    use autoreview_schema::ExecutionConfig;

    use super::*;
    use crate::execution::{detect_sandbox, ExecutionEnv, SandboxKind, Side, TestOutcome};

    fn write(path: PathBuf, text: &str) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    fn run_git(dir: &Path, args: &[&str]) {
        std::fs::create_dir_all(dir).unwrap();
        git(dir, &[&["-c", "user.name=a", "-c", "user.email=a@b"], args].concat()).unwrap();
    }

    /// An editable install puts the path of the user's working tree in the
    /// environment. The tests must import from the checkouts all the same.
    #[test]
    fn a_test_imports_from_its_own_checkout() {
        let scratch = tempfile::tempdir().unwrap();
        let repo = scratch.path().join("repo");
        let made = Command::new("python3").args(["-m", "venv", "--without-pip"]).arg(repo.join("project/.venv")).status();
        if !made.is_ok_and(|status| status.success()) {
            return;
        }
        let find = "import site; print(site.getsitepackages()[0])";
        let found = Command::new(repo.join("project/.venv/bin/python")).args(["-c", find]).output().unwrap();
        let packages = PathBuf::from(String::from_utf8(found.stdout).unwrap().trim());
        write(packages.join("demo.pth"), &format!("{}\n", repo.join("project/src").display()));
        write(packages.join("installed.py"), "");
        run_git(&repo, &["init", "-q"]);
        run_git(&repo, &["commit", "-q", "--allow-empty", "-m", "x"]);
        std::fs::create_dir(scratch.path().join("cache")).unwrap();
        for sandbox in [SandboxKind::None, detect_sandbox()] {
            let mut config = ExecutionConfig::default();
            let environment = repo.join("project/.venv").display().to_string();
            config.commands.insert("python".into(), format!("{environment}/bin/python {{file}}"));
            config.readable_paths.push(environment);
            let env = ExecutionEnv {
                base: scratch.path().join("base"),
                head: scratch.path().join("head"),
                cache: scratch.path().join("cache"),
                sandbox,
                config,
                copies: Default::default(),
                packages: Default::default(),
                python: Some(Python::new(&repo).unwrap()),
            };
            for (tree, value) in [(&repo, "working tree"), (&env.base, "base"), (&env.head, "head")] {
                write(tree.join("project/pyproject.toml"), "");
                write(tree.join("project/src/demo.py"), &format!("value = '{value}'\n"));
                write(tree.join("project/tests/test_x.py"), "import demo, installed\nprint(demo.value, '1 passed')\n");
            }
            for (side, value) in [(Side::Base, "base"), (Side::Head, "head")] {
                let (_, run) = env.run(side, "project/tests/test_x.py", "test_x", false).unwrap();
                assert_eq!(run.output.trim(), format!("{value} 1 passed"), "{sandbox:?}");
                assert_eq!(run.outcome, TestOutcome::Passed);
            }
        }
    }

    /// Runs `code` as a program of `repo`, with the environment in `made`,
    /// as a test in `checkout` runs.
    fn output(repo: &Path, checkout: &Path, made: &Path, code: &str) -> String {
        let python = Python::new(repo).unwrap();
        let variables = python.variables(checkout, Some("/a:/b".into())).unwrap();
        let output = Command::new(made.join("bin/python")).args(["-c", code]).envs(variables).output().unwrap();
        String::from_utf8_lossy(&[output.stdout, output.stderr].concat()).trim().to_string()
    }

    /// An environment with `lines` in a `.pth` file, or `None` without Python.
    fn environment(at: &Path, lines: &[&Path]) -> Option<PathBuf> {
        let made = Command::new("python3").args(["-m", "venv", "--without-pip"]).arg(at).status();
        made.ok().filter(|status| status.success())?;
        let versions = std::fs::read_dir(at.join("lib")).unwrap();
        let packages = versions.map(|entry| entry.unwrap().path().join("site-packages")).find(|path| path.is_dir()).unwrap();
        let lines: Vec<_> = lines.iter().map(|line| line.to_str().unwrap()).collect();
        write(packages.join("made.pth"), &lines.join("\n"));
        symlink("nowhere", packages.join("aaa.pth")).unwrap();
        Some(at.to_path_buf())
    }

    /// What no commit has is still found: a clone, a submodule, a new file,
    /// and what a legacy install wrote about a package.
    #[test]
    fn what_is_not_in_the_commits_comes_from_the_repository() {
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path().canonicalize().unwrap();
        let (repo, checkout) = (root.join("repo"), root.join("checkout"));
        for (dir, value) in [(&repo, "tree"), (&checkout, "checkout")] {
            write(dir.join("src/demo.py"), &format!("value = '{value}'"));
        }
        write(repo.join(".gitignore"), "*.egg-info\nclones\nlinks\n");
        write(repo.join("gone/gone.py"), "");
        write(repo.join("src/demo.egg-info/PKG-INFO"), "Metadata-Version: 2.1\nName: demo\nVersion: 1.5\n");
        write(repo.join("clones/dep/dep.py"), "value = 'clone'");
        write(repo.join("vendor/sub/sub.py"), "value = 'submodule'");
        write(repo.join("untracked/new.py"), "value = 'new'");
        write(repo.join("other/lib/other.py"), "value = 'repository'");
        run_git(&repo.join("other"), &["init", "-q"]);
        write(root.join("outside/linked.py"), "value = 'link'");
        symlink("../outside", repo.join("links")).unwrap();
        run_git(&repo, &["init", "-q"]);
        run_git(&repo.join("vendor/sub"), &["init", "-q"]);
        run_git(&repo.join("vendor/sub"), &["add", "sub.py"]);
        run_git(&repo.join("vendor/sub"), &["commit", "-qm", "x"]);
        run_git(&repo, &["-c", "advice.addEmbeddedRepo=false", "add", "vendor", "src", "gone"]);
        run_git(&repo, &["commit", "-qm", "x"]);
        std::fs::create_dir_all(checkout.join("vendor/sub")).unwrap();
        let link = root.join("link");
        symlink(&repo, &link).unwrap();
        for (number, named) in [&repo, &link].into_iter().enumerate() {
            let lines = ["src", "clones/dep", "vendor/sub", "untracked", "other/lib", "links", "gone"].map(|dir| named.join(dir));
            let lines = lines.each_ref().map(PathBuf::as_path);
            let Some(made) = environment(&root.join(format!("env{number}")), &lines) else { return };
            let code = "import demo, dep, sub, other, linked, new, importlib.metadata as m; \
                print(demo.value, dep.value, sub.value, other.value, linked.value, new.value, m.version('demo'), \
                list(m.distributions(path=['/nowhere'])))";
            assert_eq!(output(named, &checkout, &made, code), "checkout clone submodule repository link new 1.5 []");
            assert!(output(named, &checkout, &made, "import gone").contains("No module named 'gone'"));
        }
    }

    /// setuptools writes lines that load a namespace package at the start.
    #[test]
    fn a_module_that_a_pth_file_loaded_is_of_the_checkout() {
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path().canonicalize().unwrap();
        let (repo, checkout) = (root.join("repo"), root.join("checkout"));
        for (dir, value) in [(&repo, "tree"), (&checkout, "checkout")] {
            write(dir.join("src/acme/demo.py"), &format!("value = '{value}'"));
            write(dir.join("src/early.py"), &format!("value = '{value}'"));
            write(dir.join("src/acme/hook.py"), &format!("value = '{value}'"));
        }
        run_git(&repo, &["init", "-q"]);
        run_git(&repo, &["add", "src"]);
        run_git(&repo, &["commit", "-qm", "x"]);
        let source = repo.join("src");
        let line = format!("import sys, types; m = sys.modules.setdefault('acme', types.ModuleType('acme')); m.__path__ = ['{}/acme']", source.display());
        let lines = [source.as_path(), Path::new("import early"), Path::new(&line), Path::new("import acme.hook")];
        let Some(made) = environment(&root.join("env"), &lines) else { return };
        let code = "import acme.demo, early, sys; from acme import hook; print(acme.demo.value, early.value, hook.value, '/a' in sys.path)";
        assert_eq!(output(&repo, &checkout, &made, code), "checkout checkout checkout True");
    }

    /// A worktree in an ignored directory of the main one, with a package
    /// that the checkout doesn't have. Then a bare repository, whose directory
    /// git lists like a worktree, and a clone in place of a deleted one.
    #[test]
    fn a_new_package_is_missing_in_the_checkout_of_the_base() {
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path().canonicalize().unwrap();
        let (repo, worktree, checkout) = (root.join("app"), root.join("app/trees/one"), root.join("checkout"));
        write(repo.join(".gitignore"), "trees\n");
        run_git(&repo, &["init", "-q"]);
        run_git(&repo, &["add", ".gitignore"]);
        run_git(&repo, &["commit", "-qm", "x"]);
        run_git(&repo, &["worktree", "add", "-q", worktree.to_str().unwrap()]);
        write(worktree.join("src/fresh.py"), "");
        run_git(&worktree, &["add", "src"]);
        run_git(&worktree, &["commit", "-qm", "x"]);
        write(checkout.join("README"), "");
        let Some(made) = environment(&root.join("env"), &[&worktree.join("src")]) else { return };
        assert!(output(&worktree, &checkout, &made, "import fresh").contains("No module named 'fresh'"));

        let around = root.join("around");
        run_git(&around, &["clone", "-q", "--bare", repo.to_str().unwrap(), ".git"]);
        run_git(&around, &["worktree", "add", "-q", "main"]);
        write(around.join("dep/dep.py"), "value = 'beside'");
        let clone = root.join("clone");
        run_git(&around, &["worktree", "add", "-q", clone.to_str().unwrap()]);
        std::fs::remove_dir_all(&clone).unwrap();
        write(clone.join("lib/new.py"), "value = 'clone'");
        run_git(&clone, &["init", "-q"]);
        run_git(&clone, &["add", "lib"]);
        run_git(&clone, &["commit", "-qm", "x"]);
        let Some(made) = environment(&root.join("env2"), &[&around.join("dep"), &clone.join("lib")]) else { return };
        assert_eq!(output(&around.join("main"), &checkout, &made, "import dep, new; print(dep.value, new.value)"), "beside clone");
    }

    /// The sandbox can hide the repository. Python then leaves out its path,
    /// which has to come back before the packages of the system.
    #[test]
    fn a_hidden_repository_keeps_its_place_in_the_path() {
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path().canonicalize().unwrap();
        let (repo, checkout) = (root.join("repo"), root.join("checkout"));
        run_git(&repo, &["init", "-q"]);
        run_git(&repo, &["commit", "-q", "--allow-empty", "-m", "x"]);
        write(checkout.join("src/demo.py"), "value = 'checkout'");
        write(root.join("system/dist-packages/demo.py"), "value = 'system'");
        // `repo/src` doesn't exist, as in the sandbox.
        let line = format!("import site; site.addsitedir('{}')", root.join("system/dist-packages").display());
        let Some(made) = environment(&root.join("env"), &[&repo.join("src"), Path::new(&line)]) else { return };
        // Python 3.15 also prints a warning about the line.
        let shown = output(&repo, &checkout, &made, "import demo; print(demo.value)");
        assert_eq!(shown.lines().next(), Some("checkout"), "{shown}");
    }

    /// The environment around the repository, in its root, and of the main
    /// worktree while a linked one is reviewed.
    #[test]
    fn an_environment_can_be_anywhere() {
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path().canonicalize().unwrap();
        for (name, at, repo, reviewed) in [
            ("around", "", "app", "app"),
            ("in its root", "app", "app", "app"),
            ("inside", "app/env", "app", "app"),
            ("main worktree", "app/.venv", "app", "app/trees/one"),
            ("another worktree", "env", "app/trees/one", "app"),
        ] {
            let root = root.join(name);
            // `repo` is the worktree that was installed.
            let (installed, reviewed, checkout) = (root.join(repo), root.join(reviewed), root.join("checkout"));
            let repo = root.join("app");
            write(repo.join("lib/demo.py"), "value = 'tree'");
            run_git(&repo, &["init", "-q"]);
            run_git(&repo, &["add", "lib/demo.py"]);
            run_git(&repo, &["commit", "-qm", "x"]);
            for worktree in [&installed, &reviewed] {
                if *worktree != repo {
                    run_git(&repo, &["worktree", "add", "-q", worktree.to_str().unwrap()]);
                }
            }
            write(checkout.join("lib/demo.py"), "value = 'checkout'");
            let Some(made) = environment(&root.join(at), &[&installed.join("lib")]) else { return };
            assert_eq!(output(&reviewed, &checkout, &made, "import demo, json; print(demo.value)"), "checkout", "{name}");
        }
    }
}
