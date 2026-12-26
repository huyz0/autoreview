//! Has Python tests in a scratch checkout import from the checkout, although
//! an editable install points at the user's own working tree.

use std::collections::{BTreeSet, HashMap};
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, PoisonError};

use super::environment::Variables;
use super::venv::{environment_at, environment_on_path, is_active, Environment};
use super::version_file;
use super::workspace::{all_submodules, elsewhere, path_from};

/// Python runs a module of this name at its start.
const CUSTOMIZE: &str = include_str!("sitecustomize.py");

/// Where people make the virtual environment of a project.
const ENVIRONMENTS: &[&str] = &[".venv", "venv"];

pub struct Python {
    /// A directory with `sitecustomize.py`, for PYTHONPATH, and the paths it
    /// needs.
    customize: tempfile::TempDir,
    /// The worktrees of the user's repository, without links. First the one
    /// under review.
    worktrees: Vec<PathBuf>,
    /// All files and directories of the commits, in lower case: some file
    /// systems don't tell `.venv` from `.VENV`.
    in_commits: BTreeSet<PathBuf>,
    /// What tests use, by the directories to look from.
    chosen: Mutex<HashMap<Vec<PathBuf>, Environment>>,
}

impl Python {
    /// For tests in `checkouts` of commits of `repo`, which get the version
    /// files of its build.
    pub fn new(repo: &Path, checkouts: &[&Path]) -> std::io::Result<Self> {
        let dir = tempfile::tempdir()?;
        std::fs::write(dir.path().join("sitecustomize.py"), CUSTOMIZE)?;
        let named = std::path::absolute(repo)?;
        let repo = repo.canonicalize()?;
        let common = directory(&repo, "--git-common-dir")?;
        // A test that needs one that is missing is reported as not built.
        let _ = version_file::copy_into(checkouts, &repo);
        let mut tracked = BTreeSet::new();
        // What a checkout lacks comes from the working tree.
        let mut missing = BTreeSet::new();
        for checkout in checkouts {
            let submodules = all_submodules(checkout).map_err(std::io::Error::other)?;
            missing.extend(submodules.into_iter().filter(|submodule| !submodule.present).map(|submodule| submodule.path));
        }
        for checkout in checkouts {
            tracked.extend(tracked_in(checkout, &missing)?);
        }
        let own = tracked_in(&repo, &missing)?;
        // An install can have recorded any of them. A linked worktree is
        // often used with the environment of another.
        let mut heads = vec![own.clone(), own];
        let mut roots = vec![repo, named];
        for other in worktrees(&roots[0]) {
            if roots.contains(&other) || !is_worktree(&other, &common) {
                continue;
            }
            if let Ok(head) = tracked_in(&other, &missing) {
                heads.push(head);
                roots.push(other);
            }
        }
        for (number, head) in heads.into_iter().enumerate() {
            std::fs::write(dir.path().join(format!("head{number}")), joined(head.iter()))?;
            tracked.extend(head);
        }
        std::fs::write(dir.path().join("roots"), joined(roots.iter()))?;
        std::fs::write(dir.path().join("tracked"), joined(tracked.iter()))?;
        let in_commits = tracked.iter().map(|path| lower_case(path)).collect();
        Ok(Self { customize: dir, worktrees: roots.iter().filter_map(|root| root.canonicalize().ok()).collect(), in_commits, chosen: Mutex::default() })
    }

    /// The environment for tests: the first that `works`. The one that is
    /// active on `path` comes first, unless it can be from a commit. Then those
    /// of the repository, from the first of `dirs` upwards. Then the first
    /// Python of `path`, as it can have pytest without the project's
    /// dependencies, and the first that the sandbox doesn't hide. Last are
    /// those of the other `dirs`, which can be for another project.
    /// The base and the head get the same.
    pub fn environment(&self, dirs: &[PathBuf], path: Option<&OsStr>, works: impl Fn(&Environment) -> bool) -> Environment {
        let mut chosen = self.chosen.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(environment) = chosen.get(dirs) {
            return environment.clone();
        }
        let own = |path: &Path| self.is_own(path);
        // Shown if the sandbox hides it: else the next one on `path` would run.
        let first = path.and_then(|path| environment_on_path(path, own));
        let (active, other) = if path.is_some_and(|path| is_active(path, own)) { (first, None) } else { (None, first.filter(|first| !first.shown.is_empty())) };
        let above = |dirs: &[PathBuf]| -> Vec<PathBuf> {
            let above = dirs.iter().flat_map(|dir| dir.ancestors());
            above.flat_map(|dir| ENVIRONMENTS.iter().map(move |name| dir.join(name))).collect()
        };
        let there = |place: PathBuf| environment_at(&self.worktrees[0].join(place), own);
        let (project, others) = dirs.split_at(dirs.len().min(1));
        let on_path = other.into_iter().chain([Environment::default()]);
        let (project, others) = (above(project).into_iter().filter_map(there), above(others).into_iter().filter_map(there));
        let mut environments = active.into_iter().chain(project).chain(on_path).chain(others);
        let environment = environments.find(works).unwrap_or_default();
        chosen.insert(dirs.to_vec(), environment.clone());
        environment
    }

    /// Whether nothing at or below `path` is from a commit under review. Such
    /// a commit must not choose the programs that run, or what the sandbox
    /// shows: with the user's environment in `.venv`, it can add `.venv/share`
    /// as a link to anywhere. `path` has no links above it.
    ///
    /// All repositories around `path` count: a commit can have files in the
    /// directory of a worktree or a clone that is inside the repository.
    fn is_own(&self, path: &Path) -> bool {
        let mut tops = path.ancestors().filter(|dir| dir.join(".git").symlink_metadata().is_ok());
        tops.all(|top| {
            let place = path.strip_prefix(top).unwrap_or(path);
            // What is staged isn't in a commit yet.
            let Some(spec) = place.to_str().filter(|place| !place.is_empty()) else { return false };
            let staged = git(top, &["ls-files", "-z", "--", &format!(":(top,icase,literal){spec}")]);
            let is_worktree = self.worktrees.iter().any(|worktree| worktree == top);
            // Else another repository of the user.
            let is_submodule = !is_worktree && self.worktrees.iter().any(|worktree| top.starts_with(worktree));
            let is_in_commits = is_worktree && self.in_commits.contains(&lower_case(place));
            staged.is_ok_and(|files| files.is_empty()) && !is_submodule && !is_in_commits
        })
    }

    /// What a test needs to read.
    pub fn directory(&self) -> std::io::Result<PathBuf> {
        self.customize.path().canonicalize()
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

fn lower_case(path: &Path) -> PathBuf {
    path.to_string_lossy().to_lowercase().into()
}

/// The worktrees of the repository, `repo` among them.
pub fn worktrees(repo: &Path) -> Vec<PathBuf> {
    let list = git(repo, &["worktree", "list", "--porcelain"]).unwrap_or_default();
    let paths = list.split(|byte| *byte == b'\n').filter_map(|line| line.strip_prefix(b"worktree "));
    paths.map(path_from).filter(|path| path.is_dir()).collect()
}

/// What `git rev-parse` prints for `question` in `dir`: a directory.
fn directory(dir: &Path, question: &str) -> std::io::Result<PathBuf> {
    let found = git(dir, &["rev-parse", question])?;
    dir.join(path_from(found.strip_suffix(b"\n").unwrap_or(&found))).canonicalize()
}

/// Whether `dir` is a worktree of the repository with the git directory
/// `common`. Git also lists a deleted one, and something else can be there.
fn is_worktree(dir: &Path, common: &Path) -> bool {
    let top = directory(dir, "--show-toplevel");
    top.is_ok_and(|top| dir.canonicalize().is_ok_and(|dir| dir == top))
        && directory(dir, "--git-common-dir").is_ok_and(|directory| directory == common)
}

/// The files of the commit that is checked out in `worktree`, and their
/// directories. Also those of its submodules, but not of the `missing` ones.
fn tracked_in(worktree: &Path, missing: &BTreeSet<PathBuf>) -> std::io::Result<BTreeSet<PathBuf>> {
    let mut tracked = BTreeSet::new();
    let submodules = all_submodules(worktree).map_err(std::io::Error::other)?;
    let there = submodules.into_iter().filter(|submodule| submodule.present).map(|submodule| submodule.path);
    let there = there.filter(|path| !path.ancestors().any(|outer| missing.contains(outer)));
    for repository in std::iter::once(PathBuf::new()).chain(there) {
        // Named, as git would else refuse a submodule of another owner.
        let files = git(&worktree.join(&repository), &["--git-dir=.git", "ls-tree", "-r", "-z", "--name-only", "HEAD"])?;
        for file in files.split(|byte| *byte == 0).filter(|file| !file.is_empty()) {
            for path in repository.join(path_from(file)).ancestors() {
                if path.as_os_str().is_empty() || !tracked.insert(path.to_path_buf()) {
                    break;
                }
            }
        }
    }
    Ok(tracked)
}

fn git(repo: &Path, args: &[&str]) -> std::io::Result<Vec<u8>> {
    let output = elsewhere(Command::new("git")).arg("-C").arg(repo).args(args).output()?;
    if output.status.success() {
        return Ok(output.stdout);
    }
    Err(std::io::Error::other(format!("git {}: {}", args[0], String::from_utf8_lossy(&output.stderr).trim())))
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

    fn execution(root: &Path, sandbox: SandboxKind, config: ExecutionConfig, python: Python) -> ExecutionEnv {
        ExecutionEnv {
            base: root.join("base"),
            head: root.join("head"),
            cache: root.join("cache"),
            sandbox,
            config,
            copies: Default::default(),
            without_submodules: None,
            packages: Default::default(),
            python: Some(python),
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
        run_git(&repo, &["commit", "-q", "--allow-empty", "-m", "x"]);
        std::fs::create_dir(scratch.path().join("cache")).unwrap();
        for sandbox in [SandboxKind::None, detect_sandbox()] {
            let mut config = ExecutionConfig::default();
            let environment = repo.join("project/.venv").display().to_string();
            config.commands.insert("python".into(), format!("{environment}/bin/python {{file}}"));
            config.readable_paths.push(environment);
            let env = execution(scratch.path(), sandbox, config, Python::new(&repo, &[]).unwrap());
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

    #[test]
    fn the_nearest_environment_of_the_users_own_is_used() {
        let scratch = tempfile::tempdir().unwrap();
        let repo = scratch.path().canonicalize().unwrap().join("repo");
        let environments = [".venv", "a/venv", "a/b/.venv", "staged/.venv", "committed/.VENV", "checkout/.venv", "submodule/.venv", "file/.venv"];
        for environment in environments {
            write(repo.join(environment).join("pyvenv.cfg"), "");
            write(repo.join(environment).join("bin/python"), "");
        }
        write(repo.join("submodule/x"), "");
        run_git(&repo.join("submodule"), &["init", "-q"]);
        run_git(&repo.join("submodule"), &["add", "x"]);
        run_git(&repo.join("submodule"), &["commit", "-qm", "x"]);
        run_git(&repo, &["init", "-q"]);
        run_git(&repo, &["add", "committed"]);
        run_git(&repo, &["commit", "-qm", "x"]);
        run_git(&repo, &["rm", "-rq", "--cached", "committed"]);
        run_git(&repo, &["add", "staged"]);
        let checkout = scratch.path().join("checkout");
        write(checkout.join("checkout/.venv/lib/x"), "");
        write(checkout.join("file/.venv"), "");
        run_git(&checkout, &["init", "-q"]);
        run_git(&checkout, &["add", "."]);
        run_git(&checkout, &["commit", "-qm", "x"]);
        let python = Python::new(&repo, &[&checkout]).unwrap();
        let used = |dir: &str, unfit: &str| {
            let environment = python.environment(&[dir.into()], None, |environment| {
                environment.activate.as_ref().is_some_and(|dir| !dir.ends_with(unfit))
            });
            environment.activate.map(|dir| dir.strip_prefix(&repo).unwrap().display().to_string())
        };
        for (dir, unfit, expected) in [
            ("", "none", Some(".venv")),
            ("missing/deeper", "none", Some(".venv")),
            ("a", "none", Some("a/venv")),
            ("a/b", "b/.venv", Some("a/venv")),
            ("a/b/c", ".venv", Some("a/venv")),
            ("staged", "none", Some(".venv")),
            ("committed", "none", Some(".venv")),
            ("checkout", "none", Some(".venv")),
            ("submodule", "none", Some(".venv")),
            ("file", "none", Some(".venv")),
            // Found out once.
            ("a/b", "", Some("a/venv")),
            ("new", "", None),
        ] {
            assert_eq!(used(dir, unfit).as_deref(), expected, "{dir} {unfit}");
        }
        for (unfit, expected) in [("none", "a/venv"), ("venv", "a/b/.venv")] {
            let python = Python::new(&repo, &[&checkout]).unwrap();
            let found = python.environment(&["a".into(), "a/b".into()], None, |environment| {
                environment.activate.as_ref().is_some_and(|dir| !dir.ends_with(unfit) && *dir != repo.join(".venv"))
            });
            assert_eq!(found.activate, Some(repo.join(expected)));
        }
    }

    /// The user's active environment, then the repository's, then any other
    /// Python on the `PATH`.
    #[test]
    fn a_projects_environment_comes_before_any_other_python() {
        let Some((_dir, root)) = crate::execution::venv::tests::hidden_directory() else { return };
        for file in [
            "repo/.venv/pyvenv.cfg",
            "repo/a/.venv/pyvenv.cfg",
            "repo/committed/pyvenv.cfg",
            "repo/conda/conda-meta/history",
            "active/pyvenv.cfg",
            "conda/conda-meta/history",
            "conda/condabin/conda",
            "conda/envs/named/conda-meta/history",
            "conda/envs/clone/conda-meta/history",
            "conda/envs/clone/condabin/conda",
            "installed/lib/python3/os.py",
        ] {
            write(root.join(file), "");
        }
        for place in ["repo/.venv", "repo/a/.venv", "repo/committed", "repo/conda", "active", "conda", "conda/envs/named", "conda/envs/clone", "installed", "shims"] {
            write(root.join(place).join("bin/python"), "");
        }
        run_git(&root.join("repo"), &["init", "-q"]);
        run_git(&root.join("repo"), &["add", "committed"]);
        run_git(&root.join("repo"), &["commit", "-qm", "x"]);
        // The order in which they are tried: "" is the `PATH` as it is.
        let tried = |path: Option<&str>, dirs: &[&str]| {
            let python = Python::new(&root.join("repo"), &[]).unwrap();
            let path = path.map(|dirs| std::env::join_paths(dirs.split(' ').map(|dir| root.join(dir).join("bin"))).unwrap());
            let tried = std::cell::RefCell::new(Vec::new());
            let found = python.environment(&dirs.iter().map(PathBuf::from).collect::<Vec<_>>(), path.as_deref(), |environment| {
                let shown = environment.shown.first().and_then(|shown| shown.parent()?.strip_prefix(&root).ok());
                let name = shown.map(|shown| shown.display().to_string()).unwrap_or_default();
                tried.borrow_mut().push(name);
                false
            });
            assert_eq!(found, Environment::default());
            tried.into_inner()
        };
        let own = "repo/.venv";
        for (path, expected) in [
            (None, &[own, ""][..]),
            (Some("missing"), &[own, ""]),
            (Some("active"), &["active", own, ""]),
            (Some("active installed"), &["active", own, ""]),
            (Some("installed active"), &[own, "installed", ""]),
            (Some("missing conda/envs/named conda"), &["conda/envs/named", own, ""]),
            (Some("conda/envs/clone"), &["conda/envs/clone", own, ""]),
            (Some("repo/conda"), &["repo/conda", own, ""]),
            (Some("conda conda/envs/named"), &[own, "conda", ""]),
            // A commit can make it look active.
            (Some("repo/committed"), &[own, ""]),
            (Some("shims active"), &[own, ""]),
            // Activated by the user: tried as such, and once more.
            (Some(own), &[own, own, ""]),
        ] {
            assert_eq!(tried(path, &[""]), expected, "{path:?}");
        }
        assert_eq!(tried(Some("installed"), &["a"]), ["repo/a/.venv", own, "installed", ""]);
        assert_eq!(tried(Some("installed"), &["", "a"]), [own, "installed", "", "repo/a/.venv", own]);
        assert_eq!(tried(Some("active"), &["", "a"]), ["active", own, "", "repo/a/.venv", own]);
    }

    /// The commit of a worktree that adds a link to the user's environment, or
    /// that has a whole one, must not have the sandbox show anything.
    #[test]
    fn a_commit_cannot_choose_what_the_sandbox_shows() {
        let Some((_dir, root)) = crate::execution::venv::tests::hidden_directory() else { return };
        let (repo, worktree) = (root.join("repo"), root.join("worktree"));
        write(root.join("secret/lib/python3/os.py"), "");
        write(root.join("secret/bin/python"), "");
        write(root.join("mine/.venv/pyvenv.cfg"), "");
        write(root.join("mine/.venv/bin/python"), "");
        run_git(&repo, &["init", "-q"]);
        run_git(&repo, &["commit", "-q", "--allow-empty", "-m", "x"]);
        run_git(&repo, &["worktree", "add", "-q", worktree.to_str().unwrap()]);
        for own in ["env", "added", "base", "staged"] {
            write(worktree.join(own).join("pyvenv.cfg"), "");
            write(worktree.join(own).join("bin/python"), "");
        }
        symlink("../../secret/bin", worktree.join("added/share")).unwrap();
        write(worktree.join("staged/x"), "");
        write(worktree.join("base/pyvenv.cfg"), &format!("home = {}/committed/bin", worktree.display()));
        write(worktree.join("committed/lib/python3/os.py"), "");
        write(worktree.join("committed/bin/python"), "");
        std::fs::create_dir_all(worktree.join("tools")).unwrap();
        symlink("../../secret/bin/python", worktree.join("tools/python")).unwrap();
        symlink("../mine", worktree.join("away")).unwrap();
        symlink("../mine", worktree.join("untracked")).unwrap();
        // Another worktree and a clone in it have files of its commit.
        for (inner, other) in [("inner", "x"), ("inner-clone", "x")] {
            write(worktree.join(inner).join(other), "");
            write(worktree.join(inner).join("env/pyvenv.cfg"), "");
            write(worktree.join(inner).join("env/bin/python"), "");
        }
        run_git(&worktree, &["add", "added/share", "committed", "tools", "away", "inner/env", "inner-clone/env"]);
        run_git(&worktree, &["commit", "-qm", "x"]);
        run_git(&worktree, &["add", "staged/x"]);
        symlink(".", root.join("alias")).unwrap();
        run_git(&repo, &["worktree", "add", "-q", root.join("moved").to_str().unwrap()]);
        std::fs::rename(root.join("moved/.git"), worktree.join("inner/.git")).unwrap();
        run_git(&repo, &["worktree", "repair", worktree.join("inner").to_str().unwrap()]);
        run_git(&worktree.join("inner-clone"), &["init", "-q"]);
        // A submodule and a clone, which can be one of the same repository.
        for other in [worktree.join("submodule"), root.join("clone")] {
            write(other.join("env/pyvenv.cfg"), "");
            write(other.join("env/bin/python"), "");
            run_git(&other, &["init", "-q"]);
        }
        let mine = ["mine/.venv/bin", "mine/.venv/pyvenv.cfg"];
        for (dir, shown) in [
            ("worktree/env/bin", &["worktree/env/bin", "worktree/env/pyvenv.cfg"][..]),
            ("worktree/untracked/.venv/bin", &[mine[0], mine[1], "worktree/untracked/.venv/bin", "worktree/untracked/.venv/pyvenv.cfg"]),
            ("clone/env/bin", &["clone/env/bin", "clone/env/pyvenv.cfg"]),
            ("worktree/added/bin", &[]),
            ("worktree/base/bin", &[]),
            ("worktree/staged/bin", &[]),
            ("worktree/committed/bin", &[]),
            ("worktree/tools", &[]),
            ("worktree/away/.venv/bin", &[]),
            ("alias/worktree/away/.venv/bin", &[]),
            ("alias/worktree/added/bin", &[]),
            ("worktree/inner/env/bin", &[]),
            ("worktree/inner-clone/env/bin", &[]),
            ("worktree/submodule/env/bin", &[]),
        ] {
            for reviewed in [&repo, &worktree] {
                let python = Python::new(reviewed, &[]).unwrap();
                let found = python.environment(&["".into()], Some(root.join(dir).as_os_str()), |environment| !environment.shown.is_empty());
                let shown: Vec<_> = shown.iter().map(|path| root.join(path)).collect();
                assert_eq!(found, Environment { shown, activate: None }, "{dir}");
            }
        }
        // Without git, a link is still no part of the environment.
        std::fs::remove_dir_all(root.join("clone/.git")).unwrap();
        symlink(root.join("secret"), root.join("clone/env/share")).unwrap();
        let python = Python::new(&repo, &[]).unwrap();
        let found = python.environment(&["".into()], Some(root.join("clone/env/bin").as_os_str()), |environment| !environment.shown.is_empty());
        assert!(!found.shown.contains(&root.join("clone/env/share")) && !found.shown.is_empty());
    }

    /// The head has a new `pyproject.toml` beside another environment, and
    /// the Python of both looks for a file from where it runs, as pyenv's
    /// does.
    #[test]
    fn the_base_and_the_head_get_the_same_environment() {
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path().canonicalize().unwrap();
        let repo = root.join("repo");
        for (place, needs) in [("", "version"), ("a", "base-only"), ("a/tests", "version")] {
            let made = repo.join(place).join(".venv");
            write(made.join("pyvenv.cfg"), "");
            write(made.join("bin/python"), &format!("#!/bin/sh\ntest -e {needs} || test -e ../{needs} && echo ran {place}\n"));
            std::fs::set_permissions(made.join("bin/python"), std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
        }
        run_git(&repo, &["init", "-q"]);
        run_git(&repo, &["commit", "-q", "--allow-empty", "-m", "x"]);
        std::fs::create_dir(root.join("cache")).unwrap();
        for sandbox in [SandboxKind::None, detect_sandbox()] {
            let env = execution(&root, sandbox, ExecutionConfig::default(), Python::new(&repo, &[]).unwrap());
            for checkout in [&env.base, &env.head] {
                write(checkout.join("version"), "");
                write(checkout.join("a/x.py"), "");
                write(checkout.join("a/tests/test_x.py"), "");
            }
            write(env.base.join("base-only"), "");
            write(env.head.join("a/tests/pyproject.toml"), "");
            for side in [Side::Head, Side::Base] {
                let command = env.command(side, "a/x.py", "x", false).unwrap();
                let python = env.python.as_ref().unwrap();
                let first = python.environment(&command.dirs, None, |environment| {
                    environment.activate.is_some() && [&env.head, &env.base].iter().all(|checkout| env.has_pytest(checkout, Path::new(""), environment))
                });
                assert_eq!(first.activate, Some(repo.join(".venv")), "{sandbox:?}");
                assert_eq!(env.command(side, "a/tests/test_x.py", "x", false).unwrap().dirs, [Path::new("a/tests")]);
            }
        }
    }

    /// Without pytest on the `PATH`, but with one in the repository.
    #[test]
    fn a_test_runs_in_the_environment_of_the_project() {
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path().canonicalize().unwrap();
        let repo = root.join("repo");
        let Some(made) = environment(&repo.join(".venv"), &[&repo.join("src")]) else { return };
        let versions = std::fs::read_dir(made.join("lib")).unwrap();
        let packages = versions.map(|entry| entry.unwrap().path().join("site-packages")).find(|path| path.is_dir()).unwrap();
        write(packages.join("pytest/__init__.py"), "");
        write(packages.join("pytest/__main__.py"), "import demo, os, shutil; print(demo.value, os.environ['VIRTUAL_ENV'], shutil.which('python'), '1 passed')");
        // Must not start instead of the sandbox.
        for name in ["bwrap", "unshare", "sh"] {
            let path = made.join("bin").join(name);
            write(path.clone(), "#!/bin/sh\necho wrong\n");
            std::fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
        }
        run_git(&repo, &["init", "-q"]);
        run_git(&repo, &["commit", "-q", "--allow-empty", "-m", "x"]);
        std::fs::create_dir(root.join("cache")).unwrap();
        for sandbox in [SandboxKind::None, detect_sandbox()] {
            let mut env = execution(&root, sandbox, ExecutionConfig::default(), Python::new(&repo, &[]).unwrap());
            for (tree, value) in [(&env.base, "base"), (&env.head, "head")] {
                write(tree.join("pyproject.toml"), "");
                write(tree.join("src/demo.py"), &format!("value = '{value}'\n"));
                write(tree.join("test_x.py"), "");
            }
            let python = env.python.as_ref().unwrap();
            let works = |environment: &Environment| environment.activate.is_some() && env.has_pytest(&env.head, Path::new(""), environment);
            assert_eq!(python.environment(&["".into()], None, works).activate.as_ref(), Some(&made), "{sandbox:?}");
            for (side, value) in [(Side::Base, "base"), (Side::Head, "head")] {
                let (_, run) = env.run(side, "test_x.py", "test_x", false).unwrap();
                let made = made.display();
                let expected = format!("{value} {made} {made}/bin/python 1 passed\n");
                // Python 3.15 warns of the `.pth` file after it.
                assert!(run.output.starts_with(&expected), "{sandbox:?}: {}", run.output);
            }
            // A command of the user's own doesn't get it.
            env.config.fix.build_commands.insert("python".into(), "x".into());
            let (_, run) = env.run(Side::Head, "test_x.py", "test_x", false).unwrap();
            assert!(!run.output.contains(made.to_str().unwrap()), "{}", run.output);
        }
    }

    /// Runs `code` as a program of `repo`, with the environment in `made`,
    /// as a test in `checkout` runs.
    fn output(repo: &Path, checkout: &Path, made: &Path, code: &str) -> String {
        let checkouts: &[&Path] = if checkout.join(".git").exists() { &[checkout] } else { &[] };
        let python = Python::new(repo, checkouts).unwrap();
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
        // Below a directory that is on the path, beside a module of its name.
        write(repo.join("lib/package/__init__.py"), "value = 'package'");
        write(repo.join("lib/same/other.py"), "");
        for dir in [&repo, &checkout] {
            write(dir.join("lib/same.py"), &format!("value = '{}'", dir.file_name().unwrap().to_str().unwrap()));
        }
        for submodule in ["lib/package", "lib/same"] {
            std::fs::create_dir_all(checkout.join(submodule)).unwrap();
            run_git(&repo.join(submodule), &["init", "-q"]);
            run_git(&repo.join(submodule), &["add", "."]);
            run_git(&repo.join(submodule), &["commit", "-qm", "x"]);
        }
        write(repo.join("untracked/new.py"), "value = 'new'");
        write(repo.join("other/lib/other.py"), "value = 'repository'");
        run_git(&repo.join("other"), &["init", "-q"]);
        write(root.join("outside/linked.py"), "value = 'link'");
        symlink("../outside", repo.join("links")).unwrap();
        run_git(&repo, &["init", "-q"]);
        run_git(&repo.join("vendor/sub"), &["init", "-q"]);
        run_git(&repo.join("vendor/sub"), &["add", "sub.py"]);
        run_git(&repo.join("vendor/sub"), &["commit", "-qm", "x"]);
        symlink("../outside/committed", repo.join("committed")).unwrap();
        write(root.join("outside/committed/far.py"), "value = 'far'");
        run_git(&repo, &["-c", "advice.addEmbeddedRepo=false", "add", "vendor", "src", "lib", "gone", "committed"]);
        run_git(&repo, &["commit", "-qm", "x"]);
        std::fs::create_dir_all(checkout.join("vendor/sub")).unwrap();
        symlink("../nowhere", checkout.join("committed")).unwrap();
        run_git(&checkout, &["init", "-q"]);
        run_git(&checkout, &["add", "."]);
        for submodule in ["vendor/sub", "lib/package", "lib/same"] {
            let entry = format!("160000,{},{submodule}", "1".repeat(40));
            run_git(&checkout, &["update-index", "--add", "--cacheinfo", &entry]);
        }
        run_git(&checkout, &["commit", "-qm", "x"]);
        let link = root.join("link");
        symlink(&repo, &link).unwrap();
        for (number, named) in [&repo, &link].into_iter().enumerate() {
            let lines = ["src", "clones/dep", "vendor/sub", "lib", "untracked", "other/lib", "links", "committed", "gone"].map(|dir| named.join(dir));
            let lines = lines.each_ref().map(PathBuf::as_path);
            let Some(made) = environment(&root.join(format!("env{number}")), &lines) else { return };
            let code = "import demo, dep, sub, package, same, other, linked, far, new, importlib.metadata as m; \
                print(demo.value, dep.value, sub.value, package.value, same.value, other.value, linked.value, far.value, new.value, m.version('demo'), \
                list(m.distributions(path=['/nowhere'])))";
            assert_eq!(output(named, &checkout, &made, code), "checkout clone submodule package checkout repository link far new 1.5 []");
            assert!(output(named, &checkout, &made, "import gone").contains("No module named 'gone'"));
        }
    }

    #[test]
    fn a_submodule_comes_from_the_checkout_that_has_it() {
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path().canonicalize().unwrap();
        let (repo, checkout) = (root.join("repo"), root.join("checkout"));
        for (dir, value) in [(&repo, "tree"), (&checkout, "checkout")] {
            for (submodule, file) in [("vendor/dep/inner", "deep.py"), ("vendor/dep", "dep.py"), ("vendor/other", "other.py")] {
                write(dir.join(submodule).join(file), &format!("value = '{value}'"));
                if dir == &repo {
                    write(dir.join(submodule).join(format!("new_{file}")), "");
                }
                run_git(&dir.join(submodule), &["init", "-q"]);
                run_git(&dir.join(submodule), &["-c", "advice.addEmbeddedRepo=false", "add", "."]);
                run_git(&dir.join(submodule), &["commit", "-qm", "x"]);
            }
            run_git(dir, &["init", "-q"]);
            run_git(dir, &["-c", "advice.addEmbeddedRepo=false", "add", "."]);
            run_git(dir, &["commit", "-qm", "x"]);
        }
        // This one couldn't be fetched.
        std::fs::remove_dir_all(checkout.join("vendor/other")).unwrap();
        std::fs::create_dir(checkout.join("vendor/other")).unwrap();
        std::fs::remove_dir_all(repo.join("vendor/other/.git")).unwrap();
        std::fs::write(repo.join("vendor/other/.git"), "gitdir: /nowhere").unwrap();
        let lines = ["vendor/dep", "vendor/dep/inner", "vendor/other"].map(|dir| repo.join(dir));
        let Some(made) = environment(&root.join("env"), &lines.each_ref().map(PathBuf::as_path)) else { return };
        let python = Python::new(&repo, &[&checkout]).unwrap();
        let run = |code: &str| {
            let variables = python.variables(&checkout, None).unwrap();
            let output = Command::new(made.join("bin/python")).args(["-c", code]).envs(variables).output().unwrap();
            String::from_utf8_lossy(&[output.stdout, output.stderr].concat()).trim().to_string()
        };
        assert_eq!(run("import dep, deep, other, new_other; print(dep.value, deep.value, other.value)"), "checkout checkout tree");
        for missing in ["new_dep", "new_deep"] {
            assert!(run(&format!("import {missing}")).contains(&format!("No module named '{missing}'")));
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

    /// setuptools and `editables` keep tables of modules instead of a path.
    /// `api` is generated beside a tracked file, `space` has a new module, and
    /// the checkout lacks `fresh` and `later`.
    #[test]
    fn the_tables_of_an_install_lead_to_the_checkout() {
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path().canonicalize().unwrap();
        let (repo, checkout) = (root.join("repo"), root.join("checkout"));
        for dir in [&repo, &checkout] {
            for file in ["demo/__init__.py", "single.py", "api/a.proto", "space/one.py"] {
                write(dir.join(file), "");
            }
        }
        write(repo.join("fresh.py"), "");
        write(repo.join("later/one.py"), "");
        run_git(&repo, &["init", "-q"]);
        run_git(&repo, &["add", "."]);
        run_git(&repo, &["commit", "-qm", "x"]);
        write(repo.join("api/__init__.py"), "");
        write(repo.join("space/made.py"), "");
        let tables = root.join("tables");
        let code = "import sys\nR = 'ROOT/repo/'\n\
            MAPPING = {n: R + n for n in ('demo', 'single', 'api', 'fresh', 'space')}\n\
            NAMESPACES = {'space': [R + 'space'], 'later': [R + 'later'], 'none': []}\n\
            class Finder:\n    _redirections = {n: R + n for n in ('demo/__init__.py', 'single.py', 'api/__init__.py', 'fresh.py')}\n    \
            find_spec = staticmethod(lambda *a: None)\nsys.meta_path.append(Finder)\n";
        write(tables.join("__editable__made.py"), &code.replace("ROOT", root.to_str().unwrap()));
        let lines = [tables.as_path(), Path::new("import __editable__made")];
        let Some(made) = environment(&root.join("env"), &lines) else { return };
        let code = "import __editable__made as m; print(m.MAPPING, m.NAMESPACES, list(m.Finder._redirections.values()))";
        let found = output(&repo, &checkout, &made, code).replace(&format!("{}/", root.display()), "");
        assert_eq!(
            found,
            "{'demo': 'checkout/demo', 'single': 'checkout/single', 'api': 'repo/api', 'fresh': 'checkout/fresh', 'space': 'checkout/space'} \
            {'space': ['checkout/space', 'repo/space'], 'none': []} \
            ['checkout/demo/__init__.py', 'checkout/single.py', 'repo/api/__init__.py']"
        );
    }

    /// A worktree in an ignored directory of the main one, with a package
    /// that the checkout doesn't have. Then a bare repository, whose directory
    /// git lists like a worktree, and a clone and a directory in place of
    /// deleted ones.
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
        std::fs::remove_dir_all(&worktree).unwrap();
        write(worktree.join("plain.py"), "value = 'directory'");
        let Some(made) = environment(&root.join("env3"), &[&worktree]) else { return };
        assert_eq!(output(&repo, &checkout, &made, "import plain; print(plain.value)"), "directory");
    }

    /// The environment is from before a move, after which the old directory
    /// is still there with files that git ignores.
    #[test]
    fn a_directory_that_only_the_base_has_is_missing_in_the_head() {
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path().canonicalize().unwrap();
        let (repo, base, head) = (root.join("repo"), root.join("base"), root.join("head"));
        for (dir, file) in [(&repo, "src/demo/__init__.py"), (&head, "src/demo/__init__.py"), (&base, "lib/demo/__init__.py")] {
            write(dir.join(file), "");
            run_git(dir, &["init", "-q"]);
            run_git(dir, &["add", "."]);
            run_git(dir, &["commit", "-qm", "x"]);
        }
        write(repo.join("lib/demo/__pycache__/old.pyc"), "");
        let Some(made) = environment(&root.join("env"), &[&repo.join("lib")]) else { return };
        let python = Python::new(&repo, &[&base, &head]).unwrap();
        for (checkout, imported) in [(&base, true), (&head, false)] {
            let variables = python.variables(checkout, None).unwrap();
            let output = Command::new(made.join("bin/python")).args(["-c", "import demo"]).envs(variables).output().unwrap();
            assert_eq!(output.status.success(), imported, "{checkout:?}: {output:?}");
        }
    }

    /// The base has neither the plugin nor the `__init__.py`, and the head
    /// doesn't have the generated module any more.
    #[test]
    fn the_working_tree_adds_only_what_no_commit_has() {
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path().canonicalize().unwrap();
        let (repo, base, head) = (root.join("repo"), root.join("base"), root.join("head"));
        for (dir, value) in [(&repo, "tree"), (&base, "base"), (&head, "head")] {
            write(dir.join("demo/core.py"), &format!("value = '{value}'"));
            write(dir.join("space/one.py"), "");
            write(dir.join("made/source.proto"), "");
            write(dir.join("made/inner/source.proto"), "");
            if dir == &base {
                write(dir.join("generated.py"), "value = 'base'");
            } else {
                write(dir.join("demo/__init__.py"), "");
                write(dir.join("space/two.py"), "");
                write(dir.join("plugin.py"), "");
                write(dir.join("config/script.py"), "");
                write(dir.join("other/__init__.py"), "");
                symlink("other", dir.join("committed")).unwrap();
            }
            run_git(dir, &["init", "-q"]);
            run_git(dir, &["add", "."]);
            run_git(dir, &["commit", "-qm", "x"]);
        }
        write(repo.join("generated.py"), "value = 'tree'");
        write(repo.join("space/made.py"), "");
        write(repo.join("config.py"), "value = 'tree'");
        write(repo.join("made/__init__.py"), "value = 'tree'");
        // Not in git either, though the file that it leads to is.
        symlink("space/one.py", repo.join("sample.py")).unwrap();
        symlink("demo", repo.join("alias")).unwrap();
        // The same directory once more, and first, through a link. Last, the
        // one that the repository is in, as for an Ansible collection.
        let link = repo.join("link");
        symlink(".", &link).unwrap();
        let Some(made) = environment(&root.join("env"), &[&link, &repo, &root]) else { return };
        // As `flit install --symlink` does.
        let versions = std::fs::read_dir(made.join("lib")).unwrap();
        let packages = versions.map(|entry| entry.unwrap().path().join("site-packages")).find(|path| path.is_dir()).unwrap();
        symlink(repo.join("demo"), packages.join("installed")).unwrap();
        let python = Python::new(&repo, &[&base, &head]).unwrap();
        let code = "import alias.core, installed.core, repo.demo.core, config, demo.core, generated, made, pkgutil, sample, space, importlib.util as u; \
            print(alias.core.value, installed.core.value, repo.demo.core.value, config.value, made.value, demo.core.value, generated.value, \
            [u.find_spec(name) is not None for name in ('plugin', 'other', 'committed')], \
            sorted(m.name for m in pkgutil.iter_modules() if m.name in ('plugin', 'generated')), \
            sorted({m.name for m in pkgutil.iter_modules(space.__path__)}))";
        for (checkout, expected) in [
            (&base, "tree tree tree tree tree base base [False, False, False] ['generated'] ['made', 'one']"),
            (&head, "tree tree tree tree tree head tree [True, True, True] ['generated', 'plugin'] ['made', 'one', 'two']"),
        ] {
            let variables = python.variables(checkout, None).unwrap();
            let output = Command::new(made.join("bin/python")).args(["-c", code]).envs(variables).output().unwrap();
            assert_eq!(String::from_utf8_lossy(&[output.stdout, output.stderr].concat()).trim(), expected);
        }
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
