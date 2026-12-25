//! What a Python test in a scratch checkout needs: the project's virtual
//! environment, which is not in git, and imports from the checkout, although
//! an editable install points at the user's own working tree.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use autoreview_schema::ExecutionConfig;

use super::environment::Variables;
use super::sandbox::SandboxKind;

/// Python runs a module of this name at its start.
const CUSTOMIZE: &str = include_str!("sitecustomize.py");

/// What a test needs of an environment. The rest can hold a password for a
/// package index, in `pip.conf` or `.condarc`.
const PARTS: &[&str] = &["bin", "lib", "lib64", "include", "share", "ssl", "pyvenv.cfg", "Scripts", "Lib", "DLLs"];

pub struct Python {
    /// A directory with `sitecustomize.py`, for PYTHONPATH. Tests can't
    /// write to it.
    customize: tempfile::TempDir,
    /// The user's repository, without links.
    repo: PathBuf,
    /// The same as the user named it, which an install can have recorded.
    named: PathBuf,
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
        Ok(Self { customize, repo: repo.canonicalize()?, named: std::path::absolute(repo)?, gives_environment })
    }

    /// The virtual environment for the project in `dir` of the repository:
    /// the nearest one, there or above. Never through a link, because the
    /// reviewed change could have put that there.
    fn project_environment(&self, dir: &Path) -> Option<PathBuf> {
        let candidates = dir.ancestors().flat_map(|dir| [".venv", "venv"].map(|name| self.repo.join(dir).join(name)));
        candidates.into_iter().find(|path| {
            path.join("pyvenv.cfg").is_file() && path.canonicalize().is_ok_and(|real| real == *path)
        })
    }

    /// For a test of the project in `dir` of `checkout`. `parent` looks up a
    /// variable that autoreview was started with. The project's own
    /// environment wins over the active one, which can belong to autoreview
    /// or to another project.
    pub fn setup(&self, checkout: &Path, dir: &Path, parent: impl Fn(&str) -> Option<OsString>) -> anyhow::Result<Setup> {
        let customize = self.customize.path().canonicalize()?;
        let before = |first: &Path, name: &str| {
            let rest = parent(name).filter(|rest| !rest.is_empty());
            let rest: Vec<_> = rest.iter().flat_map(std::env::split_paths).collect();
            std::env::join_paths(std::iter::once(first.to_path_buf()).chain(rest))
        };
        let mut variables: Variables = vec![
            ("PYTHONPATH".into(), before(&customize, "PYTHONPATH")?),
            ("AUTOREVIEW_REPO".into(), self.repo.clone().into()),
            ("AUTOREVIEW_REPO_AS_NAMED".into(), self.named.clone().into()),
            ("AUTOREVIEW_CHECKOUT".into(), checkout.into()),
        ];
        if !self.gives_environment {
            return Ok(Setup { variables, readable: vec![customize] });
        }
        let active = |name: &str| parent(name).and_then(|path| Path::new(&path).canonicalize().ok());
        let (virtual_env, conda) = (active("VIRTUAL_ENV"), active("CONDA_PREFIX"));
        let chosen = self.project_environment(dir).or_else(|| virtual_env.clone());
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

/// The `PARTS` that `environment` has, except links to somewhere else.
fn parts(environment: &Path) -> Vec<PathBuf> {
    let parts = PARTS.iter().map(|part| environment.join(part));
    parts.filter(|part| part.canonicalize().is_ok_and(|real| real.starts_with(environment))).collect()
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::symlink;
    use std::process::Command;

    use super::*;
    use crate::execution::{detect_sandbox, ExecutionEnv, SandboxKind, Side, TestOutcome};

    fn write(path: PathBuf, text: &str) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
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
        let python = Python::new(&repo, SandboxKind::None, &ExecutionConfig::default()).unwrap();
        let setup = python.setup(Path::new("/checkout"), Path::new(""), |_| None).unwrap();
        assert_eq!(variable(&setup, "AUTOREVIEW_REPO"), repo.to_str());
        assert!(variable(&setup, "VIRTUAL_ENV").is_none());
    }

    #[test]
    fn an_own_command_gets_no_environment_that_it_could_change() {
        let scratch = tempfile::tempdir().unwrap();
        let repo = scratch.path().canonicalize().unwrap();
        write(repo.join(".venv/pyvenv.cfg"), "");
        write(repo.join("active/bin/python"), "");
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
}
