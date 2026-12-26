//! The Python environments that tests can use: the one on the `PATH`, which
//! the sandbox has to show if it is in a directory that it hides, and the
//! virtual environments in the repository.

use std::ffi::OsStr;
use std::path::{Component, Path, PathBuf};

use super::sandbox::TOOLCHAIN_HOME_DIRS;

/// What Python needs of the directory that it is installed in.
const INSTALLED: &[&str] = &["bin", "lib", "lib64", "include"];

/// What an environment has besides, which is for nothing but Python. Not
/// `pip.conf`, which can hold a password. Nor `src`, where pip clones what
/// `pip install -e git+https://…` names, as git keeps a token of that address.
const ENVIRONMENT: &[&str] = &["share", "ssl", "pyvenv.cfg"];

/// More links than this in a row lead nowhere.
const MAX_LINKS: usize = 40;

/// How tests get Python.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Environment {
    /// What the sandbox has to show.
    pub shown: Vec<PathBuf>,
    /// The virtual environment to activate. With none, `PATH` decides.
    pub activate: Option<PathBuf>,
}

/// The environment that the first `python` of `path` belongs to, if all its
/// directories are the user's `own`.
pub fn environment_on_path(path: &OsStr, own: impl Fn(&Path) -> bool) -> Option<Environment> {
    let shown = needed_by(&first_python(path)?, own)?;
    Some(Environment { shown, activate: None })
}

/// Whether the first `python` of `path` belongs to an environment that the
/// user activated for a project: a virtual one, or one of conda that is not
/// its `base`, which can be active in every shell. That one has `condabin`, as
/// have others in which conda is installed. The user's `own` directory: a commit
/// could add what makes it look like an environment.
pub fn is_active(path: &OsStr, own: impl Fn(&Path) -> bool) -> bool {
    let python = first_python(path);
    let root = python.as_deref().and_then(Path::parent).and_then(Path::parent);
    root.is_some_and(|root| {
        let is_named = root.parent().is_some_and(|parent| parent.ends_with("envs"));
        let is_conda = root.join("conda-meta").is_dir() && (is_named || !root.join("condabin").is_dir());
        (root.join("pyvenv.cfg").is_file() || is_conda) && resolved(root, own).is_some()
    })
}

fn first_python(path: &OsStr) -> Option<PathBuf> {
    let mut programs = std::env::split_paths(path).filter(|dir| dir.is_absolute()).map(|dir| dir.join("python"));
    programs.find(|program| program.is_file())
}

/// The virtual environment in `dir`, if there is one that is no link, and all
/// its directories are the user's `own`.
pub fn environment_at(dir: &Path, own: impl Fn(&Path) -> bool) -> Option<Environment> {
    // `PATH` can't have a colon.
    let usable = dir.to_str().is_some_and(|dir| !dir.contains(':')) && dir.canonicalize().is_ok_and(|real| real == dir);
    let config = dir.join("pyvenv.cfg").symlink_metadata();
    let there = usable && config.is_ok_and(|config| config.is_file()) && dir.join("bin/python").is_file();
    let shown = there.then(|| needed_by(&dir.join("bin/python"), own))??;
    Some(Environment { shown, activate: Some(dir.to_path_buf()) })
}

impl Environment {
    /// `shell`, with the environment active. Only the shell inside the
    /// sandbox gets this `PATH`: it must not choose the program that starts
    /// the sandbox.
    pub fn shell(&self, shell: &str) -> String {
        let Some(dir) = &self.activate else { return shell.to_string() };
        let dir = dir.to_string_lossy().replace('\'', r"'\''");
        format!("VIRTUAL_ENV='{dir}'; PATH=\"$VIRTUAL_ENV/bin${{PATH:+:$PATH}}\"; export VIRTUAL_ENV PATH; {shell}")
    }
}

/// The directories that `python` needs, of those that the sandbox hides: its
/// environment's, and those of the installation that this was made from.
/// `None` if one of them, or a link on the way, isn't the user's `own`: it
/// could lead to anything else.
fn needed_by(python: &Path, own: impl Fn(&Path) -> bool) -> Option<Vec<PathBuf>> {
    let mut needed = Vec::new();
    let mut programs = vec![python.to_path_buf()];
    for number in 0..MAX_LINKS {
        let Some(program) = programs.get(number).cloned() else { break };
        resolved(&program, &own)?;
        let root = program.parent().and_then(Path::parent)?;
        let parts = parts(root);
        if !parts.is_empty() {
            let real = resolved(root, &own)?;
            // A link out of the environment is no part of it.
            let parts = parts.into_iter().filter(|part| real.join(part).canonicalize().is_ok_and(|part| part.starts_with(&real)));
            needed.extend(parts.flat_map(|part| [real.join(part), without_linked_home(root).join(part)]));
            programs.extend(made_from(root).filter(|program| !programs.contains(program)));
        }
        if let Ok(target) = program.read_link() {
            programs.push(joined(program.parent()?, &target));
        }
    }
    needed.retain(|place| hidden(place));
    needed.sort();
    needed.dedup();
    Some(needed)
}

/// `path` without links, if every link that leads there and what is there is
/// the user's `own`. Each is given to `own` without links above it.
fn resolved(path: &Path, own: impl Fn(&Path) -> bool) -> Option<PathBuf> {
    let mut place = PathBuf::new();
    let mut rest = path.to_path_buf();
    let mut links = 0;
    while let Some(first) = rest.components().next() {
        let after = rest.strip_prefix(first).ok()?.to_path_buf();
        if first == Component::ParentDir {
            place.pop();
        } else if first != Component::CurDir {
            place.push(first);
        }
        rest = after;
        if let Ok(target) = place.read_link() {
            links += 1;
            if links > MAX_LINKS || !own(&place) {
                return None;
            }
            place.pop();
            // An absolute one replaces `place`.
            rest = target.join(rest);
        }
    }
    (place.exists() && own(&place)).then_some(place)
}

/// What tests may see of `root`, if that is an environment or an installation
/// of Python. Nothing of the home directory or `~/.local`: with Python
/// installed there, `share` and `src` still hold everything else.
fn parts(root: &Path) -> Vec<&'static str> {
    let is_environment = root.join("pyvenv.cfg").is_file() || root.join("conda-meta").is_dir();
    let libraries = ["lib", "lib64"].iter().filter_map(|lib| root.join(lib).read_dir().ok()).flatten().flatten();
    let is_python = is_environment || libraries.map(|dir| dir.path()).any(|dir| dir.join("os.py").is_file());
    let real = root.canonicalize().unwrap_or_default();
    let is_shared = home().is_some_and(|(_, home)| home.starts_with(&real) || real == home.join(".local"));
    if !is_python || is_shared {
        return Vec::new();
    }
    [INSTALLED, if is_environment { ENVIRONMENT } else { &[] }].concat()
}

/// The Python that the virtual environment `root` was made from. Its own
/// `bin/python` doesn't have to be a link to it.
fn made_from(root: &Path) -> Option<PathBuf> {
    let config = std::fs::read_to_string(root.join("pyvenv.cfg")).ok()?;
    let home = config.lines().filter_map(|line| line.split_once('=')).find(|(name, _)| name.trim() == "home")?.1;
    // Debian has no `python`.
    let programs = ["python", "python3"].map(|name| Path::new(home.trim()).join(name));
    programs.into_iter().find(|program| program.is_absolute() && program.is_file())
}

/// `dir` and `path` below it, without `..`, as a link in a directory that is
/// a link itself needs it.
fn joined(dir: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        return path.to_path_buf();
    }
    let mut joined = dir.to_path_buf();
    for component in path.components() {
        match component {
            Component::ParentDir => {
                joined = joined.canonicalize().unwrap_or(joined);
                joined.pop();
            }
            component => joined.push(component),
        }
    }
    joined
}

/// The home directory as its owner names it, and without links.
fn home() -> Option<(PathBuf, PathBuf)> {
    let home = dirs::home_dir().filter(|home| home.parent().is_some())?;
    let real = home.canonicalize().ok()?;
    Some((home, real))
}

/// `path` with no link up to the home directory. The sandbox makes that one
/// anew, without the links in it, so any directory can be shown there.
fn without_linked_home(path: &Path) -> PathBuf {
    let moved = home().and_then(|(named, real)| Some(real.join(path.strip_prefix(named).ok()?)));
    moved.unwrap_or_else(|| path.to_path_buf())
}

/// Whether the sandbox hides `path`.
fn hidden(path: &Path) -> bool {
    let in_home = home().is_some_and(|(_, home)| {
        path.starts_with(&home) && !TOOLCHAIN_HOME_DIRS.iter().any(|dir| path.starts_with(home.join(dir)))
    });
    in_home || path.starts_with("/tmp") || path.starts_with("/run")
}

#[cfg(all(test, unix))]
pub mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

    fn write(path: PathBuf, text: &str) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    /// Below the home directory, which the sandbox hides.
    pub fn hidden_directory() -> Option<(tempfile::TempDir, PathBuf)> {
        let dir = tempfile::Builder::new().prefix(".autoreview-test").tempdir_in(dirs::home_dir()?).ok()?;
        let root = dir.path().canonicalize().ok()?;
        Some((dir, root))
    }

    #[test]
    fn what_a_commit_could_add_makes_nothing_active() {
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path().canonicalize().unwrap();
        write(root.join("local/bin/python"), "");
        let path = root.join("local/bin");
        assert!(!is_active(path.as_os_str(), |_| true));
        write(root.join("local/pyvenv.cfg"), "");
        assert!(is_active(path.as_os_str(), |_| true));
        assert!(!is_active(path.as_os_str(), |place| place != root.join("local")));
    }

    /// As uv does it: `python3.12` leads to the directory of its last release,
    /// and `~/bin/python` to the program.
    fn installation(root: &Path) {
        write(root.join("python3.12.5/bin/python3.12"), "");
        write(root.join("python3.12.5/lib/python3.12/os.py"), "");
        symlink("python3.12", root.join("python3.12.5/bin/python")).unwrap();
        symlink("python3.12.5", root.join("python3.12")).unwrap();
        write(root.join("bin/secret"), "");
        symlink("../python3.12/bin/python", root.join("bin/python")).unwrap();
    }

    #[test]
    fn an_environment_is_shown_with_what_it_was_made_from() {
        let Some((_dir, root)) = hidden_directory() else { return };
        installation(&root);
        let installed = ["python3.12.5/bin", "python3.12.5/lib", "python3.12/bin", "python3.12/lib"];
        for (kind, config) in [("link", ""), ("copy", "version = 3.12.5\nhome = ROOT/python3.12/bin\n"), ("relative", "home = bin\n")] {
            let environment = root.join(kind);
            write(environment.join("pyvenv.cfg"), &config.replace("ROOT", root.to_str().unwrap()));
            write(environment.join("lib/x"), "");
            write(environment.join("pip.conf"), "secret");
            symlink("lib", environment.join("lib64")).unwrap();
            std::fs::create_dir(environment.join("bin")).unwrap();
            if kind == "link" {
                symlink(root.join("bin/python"), environment.join("bin/python")).unwrap();
            } else {
                write(environment.join("bin/python"), "");
            }
            let mut expected: Vec<_> = ["bin", "lib", "lib64", "pyvenv.cfg"].map(|part| environment.join(part)).into();
            if kind != "relative" {
                expected.extend(installed.map(|part| root.join(part)));
            }
            expected.sort();
            assert_eq!(environment_at(&environment, |_| true), Some(Environment { shown: expected.clone(), activate: Some(environment.clone()) }));
            let path = std::env::join_paths([Path::new("relative"), &root, &environment.join("bin"), &root.join("bin")]).unwrap();
            assert_eq!(environment_on_path(&path, |_| true), Some(Environment { shown: expected, activate: None }));
        }
        let path = root.join("bin");
        let mut expected = installed.map(|part| root.join(part));
        expected.sort();
        assert_eq!(environment_on_path(path.as_os_str(), |_| true).unwrap().shown, expected);
        for refused in ["bin/python", "python3.12", "python3.12.5"] {
            assert_eq!(environment_on_path(path.as_os_str(), |dir| *dir != root.join(refused)), None, "{refused}");
        }
        assert_eq!(environment_on_path("/nowhere".as_ref(), |_| true), None);
    }

    /// `~/tools` is a link to a larger disk, or so.
    #[test]
    fn a_directory_behind_a_link_is_shown_at_both_places() {
        let Some((_dir, root)) = hidden_directory() else { return };
        installation(&root.join("disk"));
        symlink("disk", root.join("tools")).unwrap();
        write(root.join("disk/env/pyvenv.cfg"), "");
        write(root.join("disk/env/lib/package/x.py"), "");
        std::fs::create_dir(root.join("disk/env/bin")).unwrap();
        symlink(root.join("tools/python3.12/bin/python"), root.join("disk/env/bin/python")).unwrap();
        symlink(root.join("disk"), root.join("disk/env/share")).unwrap();
        let shown = environment_on_path(root.join("tools/env/bin").as_os_str(), |_| true).unwrap().shown;
        let shown: Vec<_> = shown.iter().map(|path| path.strip_prefix(&root).unwrap().to_str().unwrap()).collect();
        assert_eq!(
            shown,
            [
                "disk/env/bin", "disk/env/lib", "disk/env/pyvenv.cfg", "disk/python3.12.5/bin", "disk/python3.12.5/lib",
                "tools/env/bin", "tools/env/lib", "tools/env/pyvenv.cfg", "tools/python3.12/bin", "tools/python3.12/lib",
            ]
        );
    }

    /// A test must not see the rest of a directory that Python shares.
    #[test]
    fn of_an_installation_only_what_python_needs_is_shown() {
        let Some((_dir, root)) = hidden_directory() else { return };
        for (name, more) in [("python", &[][..]), ("conda", &["share", "ssl"])] {
            let root = root.join(name);
            for file in ["bin/python", "lib/python3.12/os.py", "include/x", "share/x", "src/x", "ssl/x", "etc/x"] {
                write(root.join(file), "");
            }
            if name == "conda" {
                std::fs::create_dir(root.join("conda-meta")).unwrap();
            }
            write(root.join("env/pyvenv.cfg"), &format!("home = {}/bin", root.display()));
            write(root.join("env/bin/python"), "");
            std::fs::rename(root.join("bin/python"), root.join("bin/python3")).unwrap();
            let shown = environment_at(&root.join("env"), |_| true).unwrap().shown;
            assert!(shown.contains(&root.join("lib")) && !shown.contains(&root.join("etc")));
            std::fs::rename(root.join("bin/python3"), root.join("bin/python")).unwrap();
            let expected: Vec<_> = ["bin", "include", "lib"].iter().chain(more).map(|part| root.join(part)).collect();
            assert_eq!(environment_on_path(root.join("bin").as_os_str(), |_| true).unwrap().shown, expected);
        }
        let home = dirs::home_dir().unwrap();
        for shared in [home.clone(), home.parent().unwrap().to_path_buf(), home.join(".local")] {
            assert!(parts(&shared).is_empty());
        }
    }

    #[test]
    fn every_link_on_the_way_is_checked() {
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path().canonicalize().unwrap();
        write(root.join("a/b/file"), "");
        symlink("a", root.join("one")).unwrap();
        symlink(root.join("one/../one/b"), root.join("a/two")).unwrap();
        symlink("three", root.join("three")).unwrap();
        let seen = std::cell::RefCell::new(Vec::new());
        let note = |path: &Path| {
            seen.borrow_mut().push(path.strip_prefix(&root).unwrap().display().to_string());
            true
        };
        assert_eq!(resolved(&root.join("one/two/./file"), note), Some(root.join("a/b/file")));
        assert_eq!(*seen.borrow(), ["one", "a/two", "one", "one", "a/b/file"]);
        assert_eq!(resolved(&root.join("three"), |_| true), None);
        assert_eq!(resolved(&root.join("missing"), |_| true), None);
    }

    #[test]
    fn links_in_a_circle_end() {
        let Some((_dir, root)) = hidden_directory() else { return };
        for (from, to) in [("a", "b"), ("b", "a")] {
            write(root.join(from).join("pyvenv.cfg"), &format!("home = {}/bin", root.join(to).display()));
            write(root.join(from).join("bin/python"), "");
        }
        assert_eq!(environment_at(&root.join("a"), |_| true).unwrap().shown.len(), 4);
    }

    #[test]
    fn only_a_real_directory_is_an_environment() {
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path().canonicalize().unwrap();
        for dir in ["good", "a:b", "linked-config", "no-python"] {
            write(root.join(dir).join("pyvenv.cfg"), "");
            write(root.join(dir).join("bin/python"), "");
        }
        std::fs::remove_file(root.join("no-python/bin/python")).unwrap();
        std::fs::remove_file(root.join("linked-config/pyvenv.cfg")).unwrap();
        symlink("../good/pyvenv.cfg", root.join("linked-config/pyvenv.cfg")).unwrap();
        symlink("good", root.join("link")).unwrap();
        assert!(environment_at(&root.join("good"), |_| true).is_some());
        for dir in ["a:b", "linked-config", "no-python", "link", "missing"] {
            assert_eq!(environment_at(&root.join(dir), |_| true), None, "{dir}");
        }
    }

    #[test]
    fn any_directory_can_be_activated() {
        for path in [Some("/usr/bin:/bin"), None] {
            let environment = Environment { shown: Vec::new(), activate: Some("/it's $HOME `x`".into()) };
            let shell = environment.shell("/bin/echo \"$VIRTUAL_ENV\" \"$PATH\"");
            let mut command = std::process::Command::new("/bin/sh");
            command.args(["-c", &shell]).env_clear().envs(path.map(|path| ("PATH", path)));
            let output = String::from_utf8(command.output().unwrap().stdout).unwrap();
            let expected = "/it's $HOME `x` /it's $HOME `x`/bin";
            assert!(output.starts_with(expected) && path.is_none_or(|path| output == format!("{expected}:{path}\n")), "{output}");
        }
        assert_eq!(Environment::default().shell("x"), "x");
    }
}
