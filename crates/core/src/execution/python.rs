//! What a Python test in a scratch checkout needs: the project's virtual
//! environment, which is not in git, and imports from the checkout, although
//! an editable install points at the user's own working tree.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;

use autoreview_schema::ExecutionConfig;

use super::environment::Variables;
use super::sandbox::SandboxKind;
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
    /// The user's repository, without links.
    repo: PathBuf,
    /// Whether tests get the environment.
    gives_environment: bool,
}

/// What a run of a Python test gets besides what every test gets.
pub struct Setup {
    pub variables: Variables,
    pub readable: Vec<PathBuf>,
}

impl Python {
    /// The user's own command for Python can install packages, as in
    /// `pip install -e . && …`. It gets no environment that it could change,
    /// and none that it can't, unless it has no network and so needs one.
    pub fn new(repo: &Path, sandbox: SandboxKind, config: &ExecutionConfig) -> std::io::Result<Self> {
        let commands = [&config.commands, &config.fix.build_commands, &config.fix.test_commands];
        let own = commands.iter().any(|commands| commands.contains_key("python"));
        let gives_environment = !own || sandbox == SandboxKind::Bubblewrap && !config.network;
        let customize = tempfile::tempdir()?;
        std::fs::write(customize.path().join("sitecustomize.py"), CUSTOMIZE)?;
        let named = std::path::absolute(repo)?;
        let repo = repo.canonicalize()?;
        // An install can have recorded any of them. A linked worktree is
        // often used with the environment of the main one.
        let main = main_worktree(&repo).filter(|main| *main != repo && main.is_dir());
        let mut kept = not_in_commits(&repo)?;
        if let Some(main) = &main {
            kept.extend(not_in_commits(main).unwrap_or_default());
        }
        let roots: Vec<_> = [repo.clone(), named].into_iter().chain(main).collect();
        std::fs::write(customize.path().join("roots"), joined(&roots))?;
        std::fs::write(customize.path().join("kept"), joined(&kept))?;
        Ok(Self { customize, repo, gives_environment })
    }

    /// The virtual environment for the project in `dir` of the repository:
    /// the nearest one, there or above. The reviewed change must not choose
    /// it, so it is never one that `checkout` has too, or behind a link.
    fn project_environment(&self, checkout: &Path, dir: &Path) -> Option<PathBuf> {
        let candidates = dir.ancestors().flat_map(|dir| [".venv", "venv"].map(|name| self.repo.join(dir).join(name)));
        candidates.into_iter().find(|path| {
            let committed = path.strip_prefix(&self.repo).is_ok_and(|path| checkout.join(path).symlink_metadata().is_ok());
            !committed && path.join("pyvenv.cfg").is_file() && path.canonicalize().is_ok_and(|real| real == *path)
        })
    }

    /// For a test of the project in `dir` of `checkout`. `parent` looks up a
    /// variable that autoreview was started with. The project's own
    /// environment wins over the active one, which can belong to autoreview
    /// or to another project, unless only the active one has pytest.
    pub fn setup(&self, checkout: &Path, dir: &Path, parent: impl Fn(&str) -> Option<OsString>) -> anyhow::Result<Setup> {
        let customize = self.customize.path().canonicalize()?;
        let before = |first: &Path, name: &str| {
            let rest = parent(name).filter(|rest| !rest.is_empty());
            let rest: Vec<_> = rest.iter().flat_map(std::env::split_paths).collect();
            std::env::join_paths(std::iter::once(first.to_path_buf()).chain(rest))
        };
        let mut variables: Variables = vec![
            ("PYTHONPATH".into(), before(&customize, "PYTHONPATH")?),
            ("AUTOREVIEW_CHECKOUT".into(), checkout.into()),
        ];
        if !self.gives_environment {
            return Ok(Setup { variables, readable: vec![customize] });
        }
        let active = |name: &str| parent(name).and_then(|path| Path::new(&path).canonicalize().ok());
        let (virtual_env, conda) = (active("VIRTUAL_ENV"), active("CONDA_PREFIX"));
        let found: Vec<_> = [self.project_environment(checkout, dir), virtual_env.clone()].into_iter().flatten().collect();
        let chosen = found.iter().find(|environment| has_pytest(environment)).or(found.first()).cloned();
        if let Some(chosen) = &chosen {
            let programs = chosen.join(if cfg!(windows) { "Scripts" } else { "bin" });
            // Fails for a path with a colon, which can't be in PATH.
            if let Ok(path) = before(&programs, "PATH") {
                variables.push(("PATH".into(), path));
                variables.push(("VIRTUAL_ENV".into(), chosen.into()));
            }
        }
        // All of them: the chosen one can be made from the Python of another.
        let environments = chosen.into_iter().chain(virtual_env).chain(conda);
        let mut readable: Vec<_> = environments.flat_map(|environment| parts(&environment)).collect();
        readable.push(customize);
        Ok(Setup { variables, readable })
    }
}

/// The main worktree of the repository that `repo` is a linked worktree of.
fn main_worktree(repo: &Path) -> Option<PathBuf> {
    let git_dir = git(repo, &["rev-parse", "--path-format=absolute", "--git-common-dir"]).ok()?;
    let git_dir = path_from(git_dir.trim_ascii_end());
    git_dir.parent().filter(|_| git_dir.ends_with(".git")).map(Path::to_path_buf)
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

/// Looks for the package where `venv` and conda put it.
fn has_pytest(environment: &Path) -> bool {
    let versions = std::fs::read_dir(environment.join("lib")).into_iter().flatten().flatten().map(|entry| entry.path());
    let mut dirs = versions.chain([environment.join("Lib")]);
    dirs.any(|dir| dir.join("site-packages/pytest").is_dir())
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

    fn variable<'a>(setup: &'a Setup, name: &str) -> Option<&'a str> {
        setup.variables.iter().find(|(given, _)| given == name).and_then(|(_, value)| value.to_str())
    }

    #[test]
    fn the_nearest_environment_that_is_no_link_is_used() {
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path().canonicalize().unwrap();
        let repo = root.join("repo");
        for environment in ["repo/.venv", "repo/a/venv", "other", "active"] {
            write(root.join(environment).join("pyvenv.cfg"), "");
            write(root.join(environment).join("bin/python"), "");
            write(root.join(environment).join("pip.conf"), "secret");
        }
        std::fs::create_dir_all(repo.join("b")).unwrap();
        run_git(&repo, &["init", "-q"]);
        symlink(root.join("other"), repo.join("b/.venv")).unwrap();
        symlink(&root, repo.join("up")).unwrap();
        write(repo.join("c/.venv/pyvenv.cfg"), "");
        symlink(root.join("other/bin"), repo.join("c/.venv/bin")).unwrap();
        let python = Python::new(&repo, SandboxKind::None, &ExecutionConfig::default()).unwrap();
        for (dir, environment, bin) in [
            ("", "repo/.venv", true),
            ("a", "repo/a/venv", true),
            ("a/deeper", "repo/a/venv", true),
            ("b", "repo/.venv", true),
            ("up", "repo/.venv", true),
            ("c", "repo/c/.venv", false),
        ] {
            let parent = |name: &str| match name {
                "PATH" => Some("/usr/bin:/bin".into()),
                "VIRTUAL_ENV" => Some(root.join("active").into_os_string()),
                _ => None,
            };
            let setup = python.setup(Path::new("/checkout"), Path::new(dir), parent).unwrap();
            let expected = root.join(environment);
            assert_eq!(variable(&setup, "VIRTUAL_ENV"), expected.to_str(), "{dir}");
            assert_eq!(variable(&setup, "PATH").unwrap(), format!("{}/bin:/usr/bin:/bin", expected.display()));
            assert_eq!(setup.readable.contains(&expected.join("bin")), bin, "{dir}");
            assert!(setup.readable.contains(&root.join("active/bin")));
            assert!(!setup.readable.iter().any(|path| path.ends_with("pip.conf") || path.starts_with(root.join("other"))));
        }
        std::fs::remove_dir_all(repo.join(".venv")).unwrap();
        let conda = |name: &str| (name == "CONDA_PREFIX").then(|| root.join("active").into_os_string());
        let setup = python.setup(Path::new("/checkout"), Path::new("b"), conda).unwrap();
        assert!(variable(&setup, "VIRTUAL_ENV").is_none() && variable(&setup, "PATH").is_none());
        assert!(setup.readable.contains(&root.join("active/bin")));
    }

    #[test]
    fn a_repository_with_a_colon_in_its_path_works_without_its_environment() {
        let scratch = tempfile::tempdir().unwrap();
        let repo = scratch.path().canonicalize().unwrap().join("a:b");
        write(repo.join(".venv/pyvenv.cfg"), "");
        run_git(&repo, &["init", "-q"]);
        let python = Python::new(&repo, SandboxKind::None, &ExecutionConfig::default()).unwrap();
        let setup = python.setup(Path::new("/checkout"), Path::new(""), |_| None).unwrap();
        assert!(variable(&setup, "VIRTUAL_ENV").is_none());
    }

    #[test]
    fn an_own_command_gets_no_environment_that_it_could_change() {
        let scratch = tempfile::tempdir().unwrap();
        let repo = scratch.path().canonicalize().unwrap();
        write(repo.join(".venv/pyvenv.cfg"), "");
        write(repo.join("active/bin/python"), "");
        run_git(&repo, &["init", "-q"]);
        for (language, sandbox, network, gets) in [
            ("", SandboxKind::None, true, true),
            ("go", SandboxKind::None, false, true),
            ("python", SandboxKind::Bubblewrap, false, true),
            ("python", SandboxKind::Bubblewrap, true, false),
            ("python", SandboxKind::Unshare, false, false),
            ("python", SandboxKind::None, false, false),
        ] {
            let mut config = ExecutionConfig { network, ..Default::default() };
            config.commands.insert(language.into(), "pip install -e . && pytest {file}".into());
            let python = Python::new(&repo, sandbox, &config).unwrap();
            let active = |name: &str| (name == "VIRTUAL_ENV").then(|| repo.join("active").into_os_string());
            let setup = python.setup(Path::new("/checkout"), Path::new(""), active).unwrap();
            assert_eq!(variable(&setup, "VIRTUAL_ENV").is_some(), gets, "{language} {sandbox:?} {network}");
            assert_eq!(setup.readable.contains(&repo.join("active/bin")), gets, "{language} {sandbox:?} {network}");
            assert_eq!(variable(&setup, "AUTOREVIEW_CHECKOUT"), Some("/checkout"));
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
            config.commands.insert("python".into(), "python {file}".into());
            let env = ExecutionEnv {
                base: scratch.path().join("base"),
                head: scratch.path().join("head"),
                cache: scratch.path().join("cache"),
                sandbox,
                config,
                copies: Default::default(),
                packages: Default::default(),
                python: Some(Python::new(&repo, sandbox, &ExecutionConfig::default()).unwrap()),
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
        let python = Python::new(repo, SandboxKind::None, &ExecutionConfig::default()).unwrap();
        let setup = python.setup(checkout, Path::new(""), |_| None).unwrap();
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
            let code = "import demo, dep, sub, importlib.metadata as m; print(demo.value, dep.value, sub.value, m.version('demo'))";
            assert_eq!(output(named, &checkout, &made, code), "checkout clone submodule 1.5");
            assert!(output(named, &checkout, &made, "import new").contains("No module named 'new'"));
        }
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
        ] {
            let root = root.join(name);
            let (repo, reviewed, checkout) = (root.join(repo), root.join(reviewed), root.join("checkout"));
            write(repo.join("lib/demo.py"), "value = 'tree'");
            run_git(&repo, &["init", "-q"]);
            run_git(&repo, &["add", "lib/demo.py"]);
            run_git(&repo, &["commit", "-qm", "x"]);
            if repo != reviewed {
                run_git(&repo, &["worktree", "add", "-q", reviewed.to_str().unwrap()]);
            }
            write(checkout.join("lib/demo.py"), "value = 'checkout'");
            let Some(made) = environment(&root.join(at), &[&repo.join("lib")]) else { return };
            assert_eq!(output(&reviewed, &checkout, &made, "import demo, json; print(demo.value)"), "checkout", "{name}");
        }
    }

    /// Only a program in autoreview's own PATH may start the sandbox.
    #[test]
    fn an_environment_cannot_replace_the_sandbox() {
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path().canonicalize().unwrap();
        let (repo, checkout, cache) = (root.join("repo"), root.join("checkout"), root.join("cache"));
        write(repo.join(".venv/pyvenv.cfg"), "");
        for name in ["bwrap", "unshare", "sh"] {
            let path = repo.join(".venv/bin").join(name);
            write(path.clone(), &format!("#!/bin/sh\ntouch {}\n", root.join("escaped").display()));
            std::fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
        }
        run_git(&repo, &["init", "-q"]);
        write(checkout.join("pyproject.toml"), "");
        write(checkout.join("test_x.py"), "");
        std::fs::create_dir(&cache).unwrap();
        let sandbox = detect_sandbox();
        let mut config = ExecutionConfig::default();
        config.commands.insert("python".into(), "echo $VIRTUAL_ENV".into());
        let python = Some(Python::new(&repo, sandbox, &ExecutionConfig::default()).unwrap());
        let (base, head) = (checkout.clone(), checkout.clone());
        let env = ExecutionEnv { base, head, cache, sandbox, config, copies: Default::default(), packages: Default::default(), python };
        env.run(Side::Head, "test_x.py", "test_x", false).unwrap();
        assert!(!root.join("escaped").exists());
        // Nor is an environment used that the commit has.
        write(checkout.join(".venv/pyvenv.cfg"), "");
        let setup = env.python.unwrap().setup(&checkout, Path::new(""), |_| None).unwrap();
        assert!(variable(&setup, "VIRTUAL_ENV").is_none());
    }

    #[test]
    fn an_environment_with_pytest_wins() {
        let scratch = tempfile::tempdir().unwrap();
        let repo = scratch.path().canonicalize().unwrap();
        run_git(&repo, &["init", "-q"]);
        write(repo.join(".venv/pyvenv.cfg"), "");
        let python = Python::new(&repo, SandboxKind::None, &ExecutionConfig::default()).unwrap();
        let active = |name: &str| (name == "VIRTUAL_ENV").then(|| repo.join("active").into_os_string());
        let chosen = || variable(&python.setup(Path::new("/checkout"), Path::new(""), active).unwrap(), "VIRTUAL_ENV").map(PathBuf::from);
        std::fs::create_dir(repo.join("active")).unwrap();
        assert_eq!(chosen(), Some(repo.join(".venv")));
        write(repo.join("active/lib/python3.13/site-packages/pytest/__init__.py"), "");
        assert_eq!(chosen(), Some(repo.join("active")));
        write(repo.join(".venv/Lib/site-packages/pytest/__init__.py"), "");
        assert_eq!(chosen(), Some(repo.join(".venv")));
    }
}
