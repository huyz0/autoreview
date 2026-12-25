//! What a Python test in a scratch checkout needs: to import from the
//! checkout, although an editable install points at the user's own working
//! tree, and to see the active environment in the sandbox.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;

use autoreview_schema::ExecutionConfig;

use super::environment::Variables;
use super::workspace::elsewhere;

/// Python runs a module of this name at its start.
const CUSTOMIZE: &str = include_str!("sitecustomize.py");

/// What a test needs of an environment. The rest can hold a password for a
/// package index, in `pip.conf` or `.condarc`.
const PARTS: &[&str] = &["bin", "lib", "lib64", "include", "share", "ssl", "pyvenv.cfg", "Scripts", "Lib", "DLLs"];

pub struct Python {
    /// A directory with `sitecustomize.py`, for PYTHONPATH, and the paths it
    /// needs. Tests can't write to it.
    customize: tempfile::TempDir,
    /// Whether the sandbox shows the active environment.
    shows_environment: bool,
}

/// What a run of a Python test gets besides what every test gets.
pub struct Setup {
    pub variables: Variables,
    pub readable: Vec<PathBuf>,
}

impl Python {
    /// With the network, the user's own command for Python can install
    /// packages, as in `pip install -e . && …`. It could not do that in an
    /// environment that the sandbox shows read-only.
    pub fn new(repo: &Path, config: &ExecutionConfig) -> std::io::Result<Self> {
        let commands = [&config.commands, &config.fix.build_commands, &config.fix.test_commands];
        let own = commands.iter().any(|commands| commands.contains_key("python"));
        let shows_environment = !(own && config.network);
        let customize = tempfile::tempdir()?;
        std::fs::write(customize.path().join("sitecustomize.py"), CUSTOMIZE)?;
        let named = std::path::absolute(repo)?;
        let repo = repo.canonicalize()?;
        let mut kept = not_in_commits(&repo)?;
        // An install can have recorded any of them. A linked worktree is
        // often used with the environment of another.
        let mut roots = vec![repo, named];
        for other in worktrees(&roots[0]) {
            if !roots.contains(&other) {
                kept.extend(not_in_commits(&other).unwrap_or_default());
                roots.push(other);
            }
        }
        std::fs::write(customize.path().join("roots"), joined(&roots))?;
        std::fs::write(customize.path().join("kept"), joined(&kept))?;
        Ok(Self { customize, shows_environment })
    }

    /// For a test in `checkout`. `parent` looks up a variable that
    /// autoreview was started with.
    pub fn setup(&self, checkout: &Path, parent: impl Fn(&str) -> Option<OsString>) -> anyhow::Result<Setup> {
        let customize = self.customize.path().canonicalize()?;
        let rest = parent("PYTHONPATH").filter(|rest| !rest.is_empty());
        let rest = rest.iter().flat_map(std::env::split_paths);
        let path = std::env::join_paths(std::iter::once(customize.clone()).chain(rest))?;
        let variables = vec![("PYTHONPATH".into(), path), ("AUTOREVIEW_CHECKOUT".into(), checkout.into())];
        let environments = ["VIRTUAL_ENV", "CONDA_PREFIX"].into_iter().filter(|_| self.shows_environment);
        let environments = environments.filter_map(|name| Path::new(&parent(name)?).canonicalize().ok());
        let mut readable: Vec<_> = environments.flat_map(|environment| parts(&environment)).collect();
        readable.push(customize);
        Ok(Setup { variables, readable })
    }
}

/// The worktrees of the repository, `repo` among them.
fn worktrees(repo: &Path) -> Vec<PathBuf> {
    let list = git(repo, &["worktree", "list", "--porcelain"]).unwrap_or_default();
    let paths = list.split(|byte| *byte == b'\n').filter_map(|line| line.strip_prefix(b"worktree "));
    paths.map(path_from).filter(|path| path.is_dir()).collect()
}

/// The directories in `repo` that no checkout has: ignored ones, such as an
/// environment or a clone, and submodules.
fn not_in_commits(repo: &Path) -> std::io::Result<Vec<PathBuf>> {
    let ignored = git(repo, &["ls-files", "-z", "--others", "--ignored", "--exclude-standard", "--directory"])?;
    let ignored = ignored.split(|byte| *byte == 0).filter_map(|path| path.strip_suffix(b"/"));
    let staged = git(repo, &["ls-files", "-z", "--stage"])?;
    let submodules = staged.split(|byte| *byte == 0).filter(|entry| entry.starts_with(b"160000 "));
    let submodules = submodules.filter_map(|entry| entry.splitn(2, |byte| *byte == b'\t').nth(1));
    Ok(ignored.chain(submodules).map(|path| repo.join(path_from(path))).collect())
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
fn joined(paths: &[PathBuf]) -> Vec<u8> {
    paths.iter().flat_map(|path| [path.as_os_str().as_encoded_bytes(), b"\0"].concat()).collect()
}

/// The `PARTS` that `environment` has, except links to somewhere else.
fn parts(environment: &Path) -> Vec<PathBuf> {
    let parts = PARTS.iter().map(|part| environment.join(part));
    parts.filter(|part| part.canonicalize().is_ok_and(|real| real.starts_with(environment))).collect()
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::symlink;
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

    #[test]
    fn the_active_environment_is_shown_without_its_settings() {
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path().canonicalize().unwrap();
        let (repo, active) = (root.join("repo"), root.join("active"));
        run_git(&repo, &["init", "-q"]);
        write(active.join("bin/python"), "");
        write(active.join("pip.conf"), "secret");
        write(root.join("other/x"), "");
        symlink(root.join("other"), active.join("lib")).unwrap();
        for variable in ["VIRTUAL_ENV", "CONDA_PREFIX"] {
            for (language, network, shown) in [("", true, true), ("go", true, true), ("python", false, true), ("python", true, false)] {
                let mut config = ExecutionConfig { network, ..Default::default() };
                config.commands.insert(language.into(), "pip install -e . && pytest {file}".into());
                let python = Python::new(&repo, &config).unwrap();
                let parent = |name: &str| match name {
                    "PYTHONPATH" => Some("/a:/b".into()),
                    _ => (name == variable).then(|| active.clone().into_os_string()),
                };
                let setup = python.setup(Path::new("/checkout"), parent).unwrap();
                let (customize, bin) = (python.customize.path().canonicalize().unwrap(), active.join("bin"));
                let expected = if shown { vec![bin, customize.clone()] } else { vec![customize.clone()] };
                assert_eq!(setup.readable, expected, "{variable} {language} {network}");
                let path = format!("{}:/a:/b", customize.display());
                assert_eq!(setup.variables[0], ("PYTHONPATH".into(), path.into()));
            }
        }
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
                python: Some(Python::new(&repo, &ExecutionConfig::default()).unwrap()),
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
        let python = Python::new(repo, &ExecutionConfig::default()).unwrap();
        let setup = python.setup(checkout, |_| None).unwrap();
        let output = Command::new(made.join("bin/python")).args(["-c", code]).envs(setup.variables).output().unwrap();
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

    /// What no commit has is still found: an ignored clone, a submodule, and
    /// what a legacy install wrote about a package.
    #[test]
    fn what_is_not_in_the_commits_comes_from_the_repository() {
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path().canonicalize().unwrap();
        let (repo, checkout) = (root.join("repo"), root.join("checkout"));
        for (dir, value) in [(&repo, "tree"), (&checkout, "checkout")] {
            write(dir.join("src/demo.py"), &format!("value = '{value}'"));
        }
        write(repo.join(".gitignore"), "*.egg-info\nclones\n");
        write(repo.join("src/demo.egg-info/PKG-INFO"), "Metadata-Version: 2.1\nName: demo\nVersion: 1.5\n");
        write(repo.join("clones/dep/dep.py"), "value = 'clone'");
        write(repo.join("vendor/sub/sub.py"), "value = 'submodule'");
        write(repo.join("untracked/new.py"), "");
        run_git(&repo, &["init", "-q"]);
        run_git(&repo.join("vendor/sub"), &["init", "-q"]);
        run_git(&repo.join("vendor/sub"), &["add", "sub.py"]);
        run_git(&repo.join("vendor/sub"), &["commit", "-qm", "x"]);
        run_git(&repo, &["-c", "advice.addEmbeddedRepo=false", "add", "vendor", "src"]);
        std::fs::create_dir_all(checkout.join("vendor/sub")).unwrap();
        let link = root.join("link");
        symlink(&repo, &link).unwrap();
        for (number, named) in [&repo, &link].into_iter().enumerate() {
            let lines = ["src", "clones/dep", "vendor/sub", "untracked"].map(|dir| named.join(dir));
            let lines = lines.each_ref().map(PathBuf::as_path);
            let Some(made) = environment(&root.join(format!("env{number}")), &lines) else { return };
            let code = "import demo, dep, sub, importlib.metadata as m; print(demo.value, dep.value, sub.value, m.version('demo'), \
                list(m.distributions(path=['/nowhere'])))";
            assert_eq!(output(named, &checkout, &made, code), "checkout clone submodule 1.5 []");
            assert!(output(named, &checkout, &made, "import new").contains("No module named 'new'"));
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
        }
        run_git(&repo, &["init", "-q"]);
        run_git(&repo, &["add", "src"]);
        let source = repo.join("src");
        let line = format!("import sys, types; m = sys.modules.setdefault('acme', types.ModuleType('acme')); m.__path__ = ['{}/acme']", source.display());
        let lines = [source.as_path(), Path::new("import early"), Path::new(&line)];
        let Some(made) = environment(&root.join("env"), &lines) else { return };
        let code = "import acme.demo, early; print(acme.demo.value, early.value)";
        assert_eq!(output(&repo, &checkout, &made, code), "checkout checkout");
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
