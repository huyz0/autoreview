//! The Python environment that tests use: the one on the `PATH`, which the
//! sandbox has to show if it is in a directory that it hides, or else the
//! virtual environment in the repository.

use std::ffi::OsStr;
use std::path::{Component, Path, PathBuf};

use super::sandbox::TOOLCHAIN_HOME_DIRS;

/// What Python and its programs need. Not `pip.conf`, which can hold a
/// password.
const PARTS: &[&str] = &["bin", "lib", "lib64", "include", "share", "ssl", "pyvenv.cfg"];

/// More links than this in a row lead nowhere.
const MAX_LINKS: usize = 20;

/// How tests get Python.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Environment {
    /// What the sandbox has to show.
    pub shown: Vec<PathBuf>,
    /// The virtual environment to activate. With none, `PATH` decides.
    pub activate: Option<PathBuf>,
}

/// The environment that the first `python` of `path` belongs to.
pub fn environment_on_path(path: &OsStr) -> Environment {
    let mut programs = std::env::split_paths(path).filter(|dir| dir.is_absolute()).map(|dir| dir.join("python"));
    let shown = programs.find(|program| program.is_file()).map(|program| needed_by(&program)).unwrap_or_default();
    Environment { shown, activate: None }
}

/// The virtual environment in `dir`, if there is one that is no link.
pub fn environment_at(dir: &Path) -> Option<Environment> {
    // `PATH` can't have a colon.
    let usable = dir.to_str().is_some_and(|dir| !dir.contains(':')) && dir.canonicalize().is_ok_and(|real| real == dir);
    let config = dir.join("pyvenv.cfg").symlink_metadata();
    let there = usable && config.is_ok_and(|config| config.is_file()) && dir.join("bin/python").is_file();
    there.then(|| Environment { shown: needed_by(&dir.join("bin/python")), activate: Some(dir.to_path_buf()) })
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
fn needed_by(python: &Path) -> Vec<PathBuf> {
    let mut needed = Vec::new();
    let mut programs = vec![python.to_path_buf()];
    for number in 0..MAX_LINKS {
        let Some(program) = programs.get(number).cloned() else { break };
        if let Some(root) = program.parent().and_then(Path::parent).filter(|root| is_python(root)) {
            for part in PARTS.iter().map(|part| root.join(part)) {
                needed.extend(places(&part));
            }
            programs.extend(made_from(root).filter(|program| !programs.contains(program)));
        }
        if let Ok(target) = program.read_link() {
            programs.push(joined(program.parent().unwrap_or(&program), &target));
        }
    }
    needed.sort();
    needed.dedup();
    needed
}

/// Whether `root` is a virtual environment or an installation of Python, and
/// not a directory such as the home directory, with a `bin` of its own.
fn is_python(root: &Path) -> bool {
    let libraries = ["lib", "lib64"].iter().filter_map(|lib| root.join(lib).read_dir().ok()).flatten().flatten();
    root.join("pyvenv.cfg").is_file() || libraries.map(|dir| dir.path()).any(|dir| dir.join("os.py").is_file())
}

/// The Python that the virtual environment `root` was made from. Its own
/// `bin/python` doesn't have to be a link to it.
fn made_from(root: &Path) -> Option<PathBuf> {
    let config = std::fs::read_to_string(root.join("pyvenv.cfg")).ok()?;
    let home = config.lines().filter_map(|line| line.split_once('=')).find(|(name, _)| name.trim() == "home")?.1;
    Some(Path::new(home.trim()).join("python")).filter(|python| python.is_absolute())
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

/// Where the sandbox has to show `path`: at its place without links and, if
/// the last directory is a link that the sandbox hides, there also.
fn places(path: &Path) -> Vec<PathBuf> {
    let Ok(real) = path.canonicalize() else { return Vec::new() };
    let mut places = vec![real];
    // Nothing can be shown at a link that is there in the sandbox.
    let root = path.parent().unwrap_or(path);
    if let (Some(above), Some(name)) = (root.parent().and_then(|above| above.canonicalize().ok()), root.file_name()) {
        places.push(above.join(name).join(path.file_name().unwrap_or_default()));
    }
    places.retain(|place| hidden(place));
    places.dedup();
    places
}

/// Whether the sandbox hides `path`, which has no links above its root.
fn hidden(path: &Path) -> bool {
    let below = |dir: &Path| dir.parent().is_some() && path.starts_with(dir);
    let home = dirs::home_dir().and_then(|home| home.canonicalize().ok());
    let in_home = home.is_some_and(|home| {
        below(&home) && !TOOLCHAIN_HOME_DIRS.iter().any(|dir| path.starts_with(home.join(dir)))
    });
    in_home || below(Path::new("/tmp")) || below(Path::new("/run"))
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

    fn write(path: PathBuf, text: &str) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    /// Below the home directory, which the sandbox hides.
    fn scratch() -> Option<(tempfile::TempDir, PathBuf)> {
        let dir = tempfile::Builder::new().prefix(".autoreview-test").tempdir_in(dirs::home_dir()?).ok()?;
        let root = dir.path().canonicalize().ok()?;
        Some((dir, root))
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
        let Some((_dir, root)) = scratch() else { return };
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
            assert_eq!(environment_at(&environment), Some(Environment { shown: expected.clone(), activate: Some(environment.clone()) }));
            let path = std::env::join_paths([Path::new("relative"), &root, &environment.join("bin"), &root.join("bin")]).unwrap();
            assert_eq!(environment_on_path(&path), Environment { shown: expected, activate: None });
        }
        let path = root.join("bin");
        let mut expected = installed.map(|part| root.join(part));
        expected.sort();
        assert_eq!(environment_on_path(path.as_os_str()).shown, expected);
        assert_eq!(environment_on_path("/nowhere".as_ref()), Environment::default());
    }

    #[test]
    fn links_in_a_circle_end() {
        let Some((_dir, root)) = scratch() else { return };
        for (from, to) in [("a", "b"), ("b", "a")] {
            write(root.join(from).join("pyvenv.cfg"), &format!("home = {}/bin", root.join(to).display()));
            write(root.join(from).join("bin/python"), "");
        }
        assert_eq!(environment_at(&root.join("a")).unwrap().shown.len(), 4);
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
        assert!(environment_at(&root.join("good")).is_some());
        for dir in ["a:b", "linked-config", "no-python", "link", "missing"] {
            assert_eq!(environment_at(&root.join(dir)), None, "{dir}");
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
