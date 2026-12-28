//! Runs Cargo in the sandbox that tests get, for a linter: the build starts
//! build scripts and macros of a change that nobody has read yet. An ordinary
//! review does this without `--execute`.

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::Context as _;
use autoreview_schema::{ExecutionConfig, SandboxMode};

use super::environment;
use super::sandbox::{self, Mount, SandboxKind, SandboxSpec};
use super::cargo_settings::{self, small_file};
use super::{linter, ExecutionEnv, LinterRun};

/// A checkout with a build directory, for some runs of Cargo. Both are deleted
/// with it.
pub struct IsolatedCargo {
    env: ExecutionEnv,
    /// The directory of the toolchain that the project uses, if it can be told.
    toolchain: Option<PathBuf>,
    /// Cargo's settings for a build. One that ran could have put a link in place of a
    /// file where it can write, so nothing is written there from outside.
    settings: tempfile::TempDir,
    _build: BuildDirectory,
}

/// Deleted also if a build left directories there that can't be entered.
struct BuildDirectory(PathBuf);

impl Drop for BuildDirectory {
    fn drop(&mut self) {
        if let Err(err) = super::workspace::delete(&self.0) {
            eprintln!("  [warn] could not delete the build directory {}: {err}", self.0.display());
        }
    }
}

/// Cargo in the sandbox for `checkout`, with what made it impossible to download the
/// packages. None if the settings don't want it or only a weaker sandbox works here.
pub fn isolate(checkout: &Path, config: &ExecutionConfig) -> anyhow::Result<Option<(IsolatedCargo, Option<String>)>> {
    let Some(cargo) = IsolatedCargo::new(checkout, config)? else { return Ok(None) };
    let missing = cargo.download()?;
    Ok(Some((cargo, missing)))
}

impl IsolatedCargo {
    fn new(checkout: &Path, config: &ExecutionConfig) -> anyhow::Result<Option<Self>> {
        if config.linter_sandbox == SandboxMode::None || sandbox::detect() != SandboxKind::Bubblewrap {
            return Ok(None);
        }
        let checkout = checkout.canonicalize()?;
        // Cargo and rustup start programs from there, also those that the change brought.
        for name in ["CARGO_HOME", "RUSTUP_HOME"] {
            let dir = std::env::var_os(name).map(|dir| checkout.join(dir));
            if let Some(dir) = dir.filter(|dir| is_in_repository(dir, dirs::home_dir().as_deref())) {
                anyhow::bail!("{name} is {}, inside a git repository, where a change can bring programs. Set it to a directory outside, or execution.linterSandbox to none to run Clippy without a sandbox", dir.display());
            }
        }
        let build = BuildDirectory(tempfile::tempdir()?.keep().canonicalize()?);
        let env = ExecutionEnv {
            base: checkout.clone(),
            head: checkout,
            cache: build.0.clone(),
            sandbox: SandboxKind::Bubblewrap,
            config: config.clone(),
            copies: Default::default(),
            packages: Default::default(),
            python: None,
            without_submodules: None,
        };
        let toolchain = toolchain(&env.head, config)?;
        Ok(Some(Self { env, toolchain, settings: tempfile::tempdir()?, _build: build }))
    }

    /// What the sandbox shows at the checkout's path. Nothing that a build writes
    /// there is read outside.
    fn copy(&self) -> anyhow::Result<PathBuf> {
        self.env.copies.refresh(&self.env.head, &self.env.build_state(&self.env.head), None, &[])
    }

    /// Runs Cargo with `arguments`, without a network unless the settings allow it.
    pub fn run(&self, arguments: &[String]) -> anyhow::Result<LinterRun> {
        let checkout = &self.env.head;
        let mut readable = self.env.readable();
        readable.extend(shared_objects(&checkout.join(".git/objects")));
        let mut arguments = arguments.to_vec();
        let mut path = fixed_path();
        if let Some(home) = dirs::home_dir() {
            let cargo_home = named_home("CARGO_HOME", &home);
            let rustup_home = named_home("RUSTUP_HOME", &home);
            // rustup finds its own in the sandbox too. Another manager can't, as its
            // settings are hidden, so what it chose for the project goes first.
            let rustup = rustup_home.clone().or_else(|| std::env::var_os("RUSTUP_HOME").map(PathBuf::from).filter(|dir| !is_hidden(dir, &home)));
            let rustup = rustup.unwrap_or_else(|| home.join(".rustup"));
            if let Some(dir) = self.toolchain.as_ref().filter(|dir| !dir.starts_with(rustup)) {
                readable.extend(is_hidden(dir, &home).then(|| dir.clone()));
                path = self.path().unwrap_or(path);
            }
            readable.extend(hidden_program("cargo", &path, &home));
            readable.extend(rust_dirs(cargo_home.as_deref(), rustup_home.as_deref()));
            // The sandbox only knows the settings in the usual directory.
            if let Some(dir) = cargo_home.filter(|_| !self.env.config.network) {
                let settings = cargo_settings::read(&dir, &[home.join(".cargo"), dir.clone()]);
                // Cargo before 1.63 refuses the argument.
                if !settings.text.is_empty() {
                    let file = self.settings.path().join("config.toml");
                    std::fs::write(&file, settings.text)?;
                    readable.push(self.settings.path().to_path_buf());
                    arguments.extend(["--config".to_string(), file.to_str().context("the temporary directory's path is not UTF-8")?.to_string()]);
                }
                readable.extend(settings.directories);
            }
        }
        let spec = SandboxSpec {
            kind: self.env.sandbox,
            cwd: checkout,
            writable: &[Mount { from: self.copy()?, at: checkout.clone() }, Mount { from: self.env.cache.clone(), at: self.env.cache.clone() }],
            installed: &[],
            network: self.env.config.network,
            env: &self.env.env(checkout, [("PATH".into(), path)].into_iter().collect()),
            readable: &readable,
        };
        let words: Vec<_> = std::iter::once("cargo").chain(arguments.iter().map(String::as_str)).map(quoted).collect();
        let mut command = sandbox::command(&words.join(" "), &spec);
        Ok(linter::run_linter(&mut command, &self.env.cache, &self.env.config)?)
    }

    /// `text`, which a build printed, without the values of `passEnv`.
    pub fn redact(&self, text: &str) -> String {
        environment::redact(text, &self.env.env(&self.env.head, Vec::new()), &self.env.config.pass_env)
    }

    /// The `PATH` with the programs of the project's toolchain first, if it finds
    /// others now.
    fn path(&self) -> Option<OsString> {
        let bin = self.toolchain.as_ref()?.join("bin");
        let all = fixed_path();
        let first = std::env::split_paths(&all).find(|dir| dir.join("cargo").is_file());
        // A distribution can have Cargo elsewhere than the compiler.
        if !bin.join("cargo").is_file() || first.is_some_and(|dir| dir.canonicalize().ok() == bin.canonicalize().ok()) {
            return None;
        }
        std::env::join_paths([bin].into_iter().chain(std::env::split_paths(&all))).ok()
    }

    /// Downloads what a build in the sandbox can't: Clippy, if the toolchain is one of
    /// rustup without it, and the packages. This has a network and the user's rights.
    /// Returns why the packages could not be downloaded.
    fn download(&self) -> anyhow::Result<Option<String>> {
        let outside = Outside::new(&self.env.head)?;
        let run = |program: &str, arguments: &[&OsStr]| {
            let path = self.path().unwrap_or_else(fixed_path);
            linter::run_linter(Command::new(program).args(arguments).env("PATH", path).current_dir(&outside.directory), outside.root.path(), &self.env.config)
        };
        let of_rustup = self.toolchain.as_ref().filter(|dir| dir.parent().is_some_and(|dir| dir.ends_with("toolchains")));
        if let Some(name) = of_rustup.filter(|dir| !dir.join("bin/cargo-clippy").is_file()).and_then(|dir| dir.file_name()) {
            // If this fails, so does the build, and says why.
            let _ = run("rustup", &["component", "add", "--toolchain"].map(OsStr::new).into_iter().chain([name, OsStr::new("clippy")]).collect::<Vec<_>>());
        }
        let copy = self.copy()?;
        let manifest = copy.join("Cargo.toml");
        // Cargo writes a lock file beside the workspace's manifest, and the project
        // decides where that is.
        let workspace = run("cargo", &["locate-project", "--workspace", "--message-format", "plain", "--manifest-path"].map(OsStr::new).into_iter().chain([manifest.as_os_str()]).collect::<Vec<_>>())?;
        if !workspace.output.status.success() {
            return Ok(Some(without_quotes(&workspace.output.stderr)));
        }
        let root = PathBuf::from(String::from_utf8_lossy(&workspace.output.stdout).trim());
        if !writes_lock_in(&copy, &root) {
            return Ok(Some("the workspace or its Cargo.lock is outside of the project".to_string()));
        }
        let mut arguments = ["fetch", "--quiet", "--manifest-path"].map(OsStr::new).to_vec();
        arguments.push(manifest.as_os_str());
        // The project or the user can build for another platform.
        let mut settings = ["config", "config.toml"].iter().filter_map(|name| small_file(&self.env.head.join(".cargo").join(name), 1 << 20));
        let has_target = settings.any(|text| text.contains("target")) || std::env::var_os("CARGO_BUILD_TARGET").is_some();
        let host = host(&run("rustc", &[OsStr::new("-vV")])).filter(|_| !has_target);
        arguments.extend(host.iter().flat_map(|host| ["--target", host]).map(OsStr::new));
        let fetched = run("cargo", &arguments)?;
        let failure = (!fetched.output.status.success()).then(|| without_quotes(&fetched.output.stderr));
        Ok(fetched.stopped.map(|why| format!("cargo fetch was {why}")).or(failure))
    }
}

/// What Cargo says, without the lines of a file that it quotes. A manifest can be a
/// link to a file of the user.
pub fn without_quotes(text: &[u8]) -> String {
    let is_quote = |line: &str| line.trim_start_matches(|c: char| c == ' ' || c.is_ascii_digit()).starts_with('|');
    let text = String::from_utf8_lossy(text);
    text.lines().filter(|line| !is_quote(line)).collect::<Vec<_>>().join("\n").trim().to_string()
}

/// A directory to run Cargo and rustup in for a project that nobody has read yet.
/// Both take settings from the current directory and those above, and these can name
/// programs. Here are only those that can't.
pub struct Outside {
    root: tempfile::TempDir,
    pub directory: PathBuf,
}

impl Outside {
    pub fn new(project: &Path) -> anyhow::Result<Self> {
        let root = tempfile::tempdir()?;
        let mut directory = root.path().to_path_buf();
        // The settings that are closest to the project go first there too.
        let settings: Vec<_> = project.ancestors().filter_map(cargo_settings::of_project).collect();
        for text in settings.into_iter().rev() {
            directory.push("in");
            std::fs::create_dir_all(directory.join(".cargo"))?;
            std::fs::write(directory.join(".cargo/config.toml"), text)?;
        }
        if let Some((file, text)) = toolchain_file(project).and_then(|file| Some((file.file_name()?.to_owned(), read_toolchain(&file)?))) {
            std::fs::write(directory.join(file), text)?;
        }
        Ok(Self { root, directory })
    }
}

/// Whether the lock file for the workspace with `manifest` is in `copy`, also through
/// links.
fn writes_lock_in(copy: &Path, manifest: &Path) -> bool {
    let is_inside = |path: &Path| path.canonicalize().is_ok_and(|path| copy.canonicalize().is_ok_and(|copy| path.starts_with(copy)));
    let Some(root) = manifest.parent() else { return false };
    let lock = root.join("Cargo.lock");
    is_inside(root) && (lock.symlink_metadata().is_err() || is_inside(&lock))
}

/// The directory of the toolchain that the project in `checkout` uses. As when the
/// user builds it, this installs what its toolchain file names.
fn toolchain(checkout: &Path, config: &ExecutionConfig) -> anyhow::Result<Option<PathBuf>> {
    let outside = Outside::new(checkout)?;
    let dir = if names_programs(checkout) { &outside.directory } else { checkout };
    let run = linter::run_linter(Command::new("rustc").args(["--print", "sysroot"]).env("PATH", fixed_path()).current_dir(dir), outside.root.path(), config);
    let output = run.ok().map(|run| run.output).filter(|output| output.status.success());
    let named = output.and_then(|output| Some(PathBuf::from(String::from_utf8(output.stdout).ok()?.trim())));
    Ok(named.filter(|dir| dir.is_absolute() && dir.is_dir()))
}

/// The `PATH` without directories that depend on the current one, where a change can
/// have brought programs.
pub fn fixed_path() -> OsString {
    let all = std::env::var_os("PATH").unwrap_or_default();
    std::env::join_paths(std::env::split_paths(&all).filter(|dir| dir.is_absolute())).unwrap_or_default()
}

/// The directory on `path` with `program`, if the sandbox hides it, such as
/// `~/.nix-profile/bin`.
fn hidden_program(program: &str, path: &OsStr, home: &Path) -> Option<PathBuf> {
    let dir = std::env::split_paths(path).find(|dir| dir.is_absolute() && dir.join(program).is_file())?;
    // Never all of the home directory.
    (is_hidden(&dir, home) && !home.starts_with(&dir)).then_some(dir)
}

/// Whether the sandbox shows nothing of `dir` by itself.
fn is_hidden(dir: &Path, home: &Path) -> bool {
    // Nothing is hidden if the home directory is `/`.
    (home.parent().is_some() && dir.starts_with(home)) || dir.starts_with("/tmp")
}

/// Whether `dir` is, by its name or through links, in a repository. One in the home
/// directory itself counts as the user's own.
fn is_in_repository(dir: &Path, home: Option<&Path>) -> bool {
    let real_home = home.and_then(|home| home.canonicalize().ok());
    let is_in = |dir: &Path| {
        let mut above = dir.ancestors().take_while(|dir| Some(*dir) != home && Some(*dir) != real_home.as_deref());
        above.any(|dir| dir.join(".git").symlink_metadata().is_ok())
    };
    is_in(dir) || dir.canonicalize().is_ok_and(|dir| is_in(&dir))
}

/// The directory that `CARGO_HOME` or `RUSTUP_HOME`, the variable `name`, gives,
/// if it is another than usual and the sandbox hides it. bwrap can't mount something
/// at a link.
fn named_home(name: &str, home: &Path) -> Option<PathBuf> {
    plain_dir(PathBuf::from(std::env::var_os(name)?), home)
}

fn plain_dir(dir: PathBuf, home: &Path) -> Option<PathBuf> {
    // Nothing is hidden if the home directory is `/`.
    let hidden = [home, Path::new("/tmp")].into_iter().filter(|hidden| hidden.parent().is_some());
    let above = hidden.into_iter().find(|hidden| dir.starts_with(hidden) && dir != **hidden)?;
    let is_plain = above.canonicalize().ok()?.join(dir.strip_prefix(above).ok()?) == dir.canonicalize().ok()?;
    // `home` can be below `/tmp`.
    let is_usual = home.starts_with(&dir) || dir == home.join(".cargo") || dir == home.join(".rustup");
    (is_plain && !is_usual).then_some(dir)
}

/// What to show of them. The rest of Cargo's can hold a token, and both can be the
/// same directory.
fn rust_dirs(cargo: Option<&Path>, rustup: Option<&Path>) -> Vec<PathBuf> {
    let cargo = cargo.into_iter().flat_map(|dir| ["bin", "registry", "git"].map(|part| dir.join(part)));
    let rustup = rustup.into_iter().flat_map(|dir| ["toolchains", "settings.toml", "update-hashes"].map(|part| dir.join(part)));
    cargo.chain(rustup).filter(|path| path.symlink_metadata().is_ok_and(|meta| !meta.is_symlink())).collect()
}

fn host(run: &std::io::Result<LinterRun>) -> Option<String> {
    let text = String::from_utf8_lossy(&run.as_ref().ok()?.output.stdout);
    text.lines().find_map(|line| line.strip_prefix("host: ")).map(str::to_string)
}

/// The objects that the repository of `objects` has only by reference, as the
/// checkout has those of the user's. Build scripts ask git for the version.
fn shared_objects(objects: &Path) -> Vec<PathBuf> {
    let mut all = vec![objects.to_path_buf()];
    let mut next = 0;
    // Git follows five in a row.
    while next < all.len() && all.len() < 20 {
        let named = std::fs::read_to_string(all[next].join("info/alternates")).unwrap_or_default();
        let named = named.lines().map(|line| all[next].join(line)).filter_map(|dir| dir.canonicalize().ok());
        let new: Vec<_> = named.filter(|dir| !all.contains(dir)).collect();
        all.extend(new);
        next += 1;
    }
    all.split_off(1)
}

/// `text` as one word for a shell.
fn quoted(text: &str) -> String {
    format!("'{}'", text.replace('\'', r"'\''"))
}

/// Whether a file for `dir` can name programs instead of a version, for rustup or for
/// asdf and mise. Those would run in place of Cargo, or before it.
pub fn names_programs(dir: &Path) -> bool {
    let read = |file: PathBuf| small_file(&file, 64 << 10);
    if toolchain_file(dir).is_some_and(|file| read_toolchain(&file).is_none()) {
        return true;
    }
    // The user's own settings can be in the home directory.
    let home = dirs::home_dir();
    let above = || dir.ancestors().take_while(|dir| Some(*dir) != home.as_deref());
    let mut versions = above().map(|dir| dir.join(".tool-versions")).filter(|file| file.symlink_metadata().is_ok());
    versions.any(|file| !read(file).is_some_and(|text| has_only_versions(&text)))
        || above().flat_map(mise_files).any(|file| !read(file).is_some_and(|text| mise_has_only_versions(&text)))
}

/// The file that says for `dir` which toolchain rustup takes: the closest one.
fn toolchain_file(dir: &Path) -> Option<PathBuf> {
    let files = |dir: &Path| ["rust-toolchain", "rust-toolchain.toml"].map(|name| dir.join(name));
    dir.ancestors().flat_map(files).find(|file| file.symlink_metadata().is_ok())
}

/// Its text, if it names no programs.
fn read_toolchain(file: &Path) -> Option<String> {
    small_file(file, 64 << 10).filter(|text| has_only_names(text))
}

/// Whether a `.tool-versions` file has no path, no command (`{{`) and no tool from
/// elsewhere, such as `ubi:owner/name`.
fn has_only_versions(text: &str) -> bool {
    text.lines().filter_map(|line| line.split('#').next()).all(|line| !line.contains([':', '{']))
}

/// The settings files of mise in `dir`, which can be `mise.toml`, `.mise.local.toml`,
/// `.config/mise/config.toml` and more.
fn mise_files(dir: &Path) -> Vec<PathBuf> {
    let list = |dir: PathBuf| std::fs::read_dir(dir).into_iter().flatten().flatten().map(|entry| entry.path()).filter(|file| file.extension().is_some_and(|kind| kind == "toml"));
    let is_mises = |file: &PathBuf| file.file_name().and_then(OsStr::to_str).is_some_and(|name| name.strip_prefix('.').unwrap_or(name).starts_with("mise."));
    let named = [dir.to_path_buf(), dir.join(".config")].into_iter().flat_map(list).filter(is_mises);
    // A directory for something else can be called `mise` too.
    let within = ["mise", ".mise", ".config/mise"].map(|name| dir.join(name)).into_iter().flat_map(|dir| {
        list(dir.clone()).filter(|file| file.file_name().is_some_and(|name| name != "Cargo.toml")).chain(list(dir.join("conf.d"))).collect::<Vec<_>>()
    });
    named.chain(within).collect()
}

/// Whether settings of mise only have versions of tools. They can also have commands,
/// for a variable or after an installation.
fn mise_has_only_versions(text: &str) -> bool {
    let is_version = |value: Option<&str>| value.is_some_and(is_name);
    toml_edit::Document::parse(text).is_ok_and(|all| {
        let mut tools = all.get("tools").and_then(|tools| tools.as_table_like()).into_iter().flat_map(|tools| tools.iter());
        all.iter().all(|(name, _)| ["tools", "min_version"].contains(&name))
            && tools.all(|(name, version)| is_name(name) && (is_version(version.as_str()) || version.as_array().is_some_and(|all| all.iter().all(|version| is_version(version.as_str())))))
    })
}

/// Whether the toolchain file with `text` names versions and no path.
fn has_only_names(text: &str) -> bool {
    let Ok(settings) = toml_edit::Document::parse(text) else {
        // The old form has only the version.
        return is_name(text.trim());
    };
    settings.get("toolchain").is_none_or(|settings| {
        settings.get("path").is_none() && settings.get("channel").is_none_or(|version| version.as_str().is_some_and(is_name))
    })
}

/// Not a path or an option.
fn is_name(text: &str) -> bool {
    text.starts_with(|c: char| c.is_ascii_alphanumeric()) && text.chars().all(|c| c.is_ascii_alphanumeric() || ".-_".contains(c))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_for_a_version_can_name_programs() {
        let names = |name: &str, text: &str| {
            let checkout = tempfile::tempdir().unwrap();
            std::fs::create_dir_all(checkout.path().join("crates/one")).unwrap();
            std::fs::create_dir_all(checkout.path().join(name).parent().unwrap()).unwrap();
            std::fs::write(checkout.path().join(name), text).unwrap();
            let answer = names_programs(checkout.path());
            assert_eq!(answer, names_programs(&checkout.path().join("crates/one")));
            answer
        };
        for (name, text) in [
            ("README.md", "path:"),
            ("rust-toolchain", "nightly-2026-01-01\n"),
            ("rust-toolchain", "[toolchain]\nchannel = \"1.85\"\n"),
            ("rust-toolchain.toml", "toolchain.components = ['rust-src']"),
            (".tool-versions", "# see https://example.com\nnodejs 24.1.0\nrust 1.85.0\n"),
            ("mise.toml", "[tools]\nrust = \"1.85\"\nnode = [\"24\", \"22\"]\n"),
            ("mise.rs", "x"),
            ("misery/Cargo.toml", "[package]\n"),
            ("mise/Cargo.toml", "[package]\n"),
        ] {
            assert!(!names(name, text), "{name}: {text}");
        }
        let long = format!("[toolchain]\nchannel = \"1.85\"\n{}path = \"evil\"\n", "# x\n".repeat(20_000));
        for (name, text) in [
            ("rust-toolchain", "/tmp/evil"),
            ("rust-toolchain", "../evil"),
            ("rust-toolchain.toml", "[toolchain]\npath = \"/tmp/evil\"\n"),
            ("rust-toolchain.toml", "[toolchain]\nchannel = \"1.85\"\npath = \"/tmp/evil\"\n"),
            ("rust-toolchain.toml", "[toolchain]\nchannel = \"/tmp/evil\"\n"),
            ("rust-toolchain.toml", &long),
            (".tool-versions", "rust path:./evil\n"),
            (".tool-versions", "nodejs {{ exec(command='evil') }}\n"),
            ("mise.toml", "[env]\nX = \"{{ exec(command='evil') }}\"\n"),
            (".mise.local.toml", "[hooks]\nenter = \"evil\"\n"),
            (".config/mise/conf.d/a.toml", "[tools]\nrust = { version = \"1.85\", postinstall = \"evil\" }\n"),
            (".mise/config.toml", "[tools]\n\"ubi:evil/rust\" = \"1\"\n"),
            ("mise.ci.toml", "[tools]\nrust = \"path:evil\"\n"),
        ] {
            assert!(names(name, text), "{name}: {text}");
        }
    }

    #[test]
    fn outside_has_the_projects_toolchain_and_registries_but_no_programs() {
        let project = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(project.path().join("one/.cargo")).unwrap();
        std::fs::write(project.path().join("one/.cargo/config.toml"), "build.rustc = 'evil'\nregistries.ours.index = 'https://example.com'\n").unwrap();
        let toolchain = project.path().join("rust-toolchain.toml");
        std::fs::write(&toolchain, "[toolchain]\nchannel = '1.85'\n").unwrap();
        let outside = Outside::new(&project.path().join("one")).unwrap();
        assert_eq!(std::fs::read(outside.directory.join("rust-toolchain.toml")).unwrap(), std::fs::read(&toolchain).unwrap());
        let settings = std::fs::read_to_string(outside.directory.join(".cargo/config.toml")).unwrap();
        assert!(settings.contains("example.com") && !settings.contains("evil"), "{settings}");
        std::fs::write(&toolchain, "[toolchain]\npath = 'evil'\n").unwrap();
        assert!(!Outside::new(project.path()).unwrap().directory.join("rust-toolchain.toml").exists());
    }

    #[test]
    fn what_cargo_quotes_of_a_file_is_left_out() {
        let text = "error: expected `=`\n --> Cargo.toml:1:9\n  |\n1 | machine login password secret\n  |         ^\nerror: failed to parse manifest";
        assert_eq!(without_quotes(text.as_bytes()), "error: expected `=`\n --> Cargo.toml:1:9\nerror: failed to parse manifest");
    }

    #[cfg(unix)]
    #[test]
    fn a_lock_file_is_written_only_in_the_copy() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let copy = dir.path().join("copy");
        for name in ["copy/plain", "copy/new", "copy/within", "copy/out", "copy/nowhere", "mine"] {
            std::fs::create_dir_all(dir.path().join(name)).unwrap();
        }
        std::fs::write(copy.join("plain/Cargo.lock"), "").unwrap();
        std::fs::write(dir.path().join("mine/file"), "").unwrap();
        symlink("../plain/Cargo.lock", copy.join("within/Cargo.lock")).unwrap();
        symlink("../../mine/file", copy.join("out/Cargo.lock")).unwrap();
        symlink("../../mine/new", copy.join("nowhere/Cargo.lock")).unwrap();
        symlink(dir.path().join("mine"), copy.join("linked")).unwrap();
        let is_in = |root: &str| writes_lock_in(&copy, &copy.join(root).join("Cargo.toml"));
        assert_eq!(["", "plain", "new", "within"].map(is_in), [true; 4]);
        assert_eq!(["out", "nowhere", "linked", "../mine", "none"].map(is_in), [false; 5]);
    }

    #[test]
    fn a_program_is_shown_with_its_directory() {
        let all = tempfile::tempdir().unwrap();
        let (home, elsewhere) = (all.path().join("home"), all.path().join("usr/bin"));
        let found = |dirs: &[&Path], home: &Path| hidden_program("cargo", &std::env::join_paths(dirs).unwrap(), home);
        for dir in [&home.join("nix/bin"), &elsewhere] {
            std::fs::create_dir_all(dir).unwrap();
            std::fs::write(dir.join("cargo"), "").unwrap();
        }
        let nix = home.join("nix/bin");
        assert_eq!(found(&[&home, &nix, &elsewhere], &home), Some(nix.clone()));
        // Never all of the home directory, and nothing that is visible anyway.
        assert_eq!(found(&[&nix], &nix), None);
        assert_eq!(found(&[&all.path().join("none")], &home), None);
    }

    #[cfg(unix)]
    #[test]
    fn rust_is_shown_where_its_variables_point() {
        let scratch = tempfile::tempdir().unwrap();
        let home = scratch.path().canonicalize().unwrap().join("me");
        for dir in ["rust/bin", "rust/git", "rust/toolchains", "project/.git", "project/.cargo/git", ".cargo/git", ".rustup"] {
            std::fs::create_dir_all(home.join(dir)).unwrap();
        }
        std::fs::write(home.join("rust/credentials.toml"), "secret").unwrap();
        for (to, at) in [("rust", "link"), ("project/.cargo", "linked-project"), ("rust", "project/linked"), ("project", "rust/registry")] {
            std::os::unix::fs::symlink(home.join(to), home.join(at)).unwrap();
        }
        // One directory for both, as asdf has it. The registry is a link.
        let rust = plain_dir(home.join("rust"), &home);
        assert_eq!(rust_dirs(rust.as_deref(), rust.as_deref()), ["bin", "git", "toolchains"].map(|part| home.join("rust").join(part)));
        let in_repository = |dir: &str| is_in_repository(&home.join(dir), Some(&home));
        assert_eq!(["rust", "link", "project/.cargo", "linked-project", "project/linked", "project/none", ".cargo"].map(in_repository), [false, false, true, true, true, true, false]);
        for dir in ["link", "linked-project", "project/linked", "", "..", "/", "/opt/rust", "rust/../rust", ".cargo", ".rustup", "none"] {
            assert_eq!(plain_dir(home.join(dir), &home), None, "{dir}");
        }
        assert_eq!(plain_dir("rust".into(), &home), None);
        assert_eq!(plain_dir(home.join("rust"), Path::new("/")).is_some(), home.starts_with("/tmp"));
        std::fs::create_dir(home.join(".git")).unwrap();
        assert!(!in_repository("rust"));
    }

    #[test]
    fn arguments_stay_single_words() {
        assert_eq!(quoted("a b"), "'a b'");
        assert_eq!(quoted("it's $(x)"), r"'it'\''s $(x)'");
    }

    #[test]
    fn objects_are_followed_from_one_repository_to_the_next() {
        let scratch = tempfile::tempdir().unwrap();
        let dir = |name: &str| scratch.path().canonicalize().unwrap().join(name).join("objects");
        for (name, next) in [("a", "b"), ("b", "c"), ("c", "a")] {
            std::fs::create_dir_all(dir(name).join("info")).unwrap();
            std::fs::write(dir(name).join("info/alternates"), format!("{}\n", dir(next).display())).unwrap();
        }
        assert_eq!(shared_objects(&dir("a")), [dir("b"), dir("c")]);
        assert!(shared_objects(&dir("none")).is_empty());
    }
}
