//! Where a test command runs. A test executes code from the reviewed
//! change, build scripts included, so it runs with no network and, where
//! bubblewrap is installed, with the filesystem read-only except for the
//! scratch checkouts and caches.

use std::ffi::{OsStr, OsString};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

use super::cargo_settings;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxKind {
    /// `bwrap`: read-only root, writable scratch dirs, no network.
    Bubblewrap,
    /// `unshare -rn`: no network, but the filesystem is not isolated.
    Unshare,
    /// No isolation. Used only when the user passed `--execute-untrusted`.
    None,
}

impl SandboxKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Bubblewrap => "bubblewrap (read-only filesystem, no network)",
            Self::Unshare => "unshare (no network; filesystem not isolated)",
            Self::None => "none",
        }
    }
}

fn works(command: &mut Command) -> bool {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

/// The strongest sandbox that actually starts on this machine. A binary on
/// PATH is not enough: user namespaces are often disabled in containers, or
/// allowed but not a `/proc` of its own.
pub fn detect() -> SandboxKind {
    if works(read_only_system().args(["--tmpfs", "/tmp", "--unshare-net", "--", "true"])) {
        SandboxKind::Bubblewrap
    } else if works(Command::new("unshare").args(["-rn", "true"])) {
        SandboxKind::Unshare
    } else {
        SandboxKind::None
    }
}

/// A directory that a test sees at the path `at`. `from` is where it really
/// is; they differ only under bubblewrap, which can show one directory at
/// the path of another.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Mount {
    pub from: PathBuf,
    pub at: PathBuf,
}

/// What one sandboxed run may touch.
#[derive(Debug, Clone)]
pub struct SandboxSpec<'a> {
    pub kind: SandboxKind,
    pub cwd: &'a Path,
    /// Directories the test may write: the checkout and the caches.
    pub writable: &'a [Mount],
    /// npm packages to show read-only, in directories that a writable one
    /// has. The caller checks that they are there and that none is reached
    /// through a link: bwrap would follow it out of the sandbox.
    pub installed: &'a [Mount],
    pub network: bool,
    /// The whole environment: nothing else is passed on.
    pub env: &'a [(OsString, OsString)],
    /// Extra directories to keep readable, of the home directory, `/tmp` or
    /// `/run`.
    pub readable: &'a [PathBuf],
}

/// Directories under the home directory that build toolchains read. The
/// rest of the home directory (keys, tokens, browser profiles, mail) is
/// hidden from tests. `.cargo` is listed by part because
/// `.cargo/credentials.toml` holds a registry token, and `.m2` and
/// `.gradle` because their settings files can hold passwords.
pub const TOOLCHAIN_HOME_DIRS: &[&str] = &[
    ".cargo/bin",
    ".cargo/registry",
    ".cargo/git",
    ".rustup",
    "go/pkg/mod",
    "go/bin",
    ".local/go",
    ".local/bin",
    ".local/lib",
    ".pyenv",
    ".nvm",
    ".volta",
    ".bun",
    ".deno",
    ".sdkman",
    ".m2/repository",
    ".gradle/caches",
    ".gradle/wrapper",
    ".konan",
    ".cache/ms-playwright",
];

/// What stays visible below `/run`: the files that name the DNS servers,
/// without the resolver's socket beside them, and NixOS's programs.
/// In a Toolbox container the files of `/etc` are links to the host's.
const RUN_PATHS: &[&str] = &[
    "/run/systemd/resolve/resolv.conf",
    "/run/systemd/resolve/stub-resolv.conf",
    "/run/resolvconf/resolv.conf",
    "/run/NetworkManager/resolv.conf",
    "/run/host/etc/resolv.conf",
    "/run/host/etc/hosts",
    "/run/host/etc/host.conf",
    "/run/host/etc/localtime",
    "/run/current-system",
    "/run/opengl-driver",
];

/// bwrap arguments that hide the sockets of running services: Docker, the
/// desktop session, an agent. A read-only file system and a network of its
/// own do not stop a test from connecting to a socket file.
fn hide_services(bwrap: &mut Command, env: &[(OsString, OsString)]) {
    for dir in ["/run", "/var/run"] {
        if Path::new(dir).symlink_metadata().is_ok_and(|meta| meta.is_dir()) {
            bwrap.args(["--tmpfs", dir]);
        }
    }
    // fnm keeps the link to the current Node there.
    let fnm = env.iter().filter(|(name, _)| name == "FNM_MULTISHELL_PATH").map(|(_, value)| Path::new(value));
    for path in RUN_PATHS.iter().map(Path::new).chain(fnm.filter(|path| path.starts_with("/run"))) {
        bwrap.arg("--ro-bind-try").arg(path).arg(path);
    }
}

/// `/var/run` is a link to `/run` on most systems, and bwrap can't make a
/// mount point below a link.
fn without_var_run(path: &Path) -> PathBuf {
    match path.strip_prefix("/var/run") {
        Ok(rest) if Path::new("/var/run").is_symlink() => Path::new("/run").join(rest),
        _ => path.to_path_buf(),
    }
}

/// bwrap arguments that replace the home directory with an empty one and
/// put back the toolchain directories, read-only.
fn hide_home(bwrap: &mut Command, home: &Path) {
    if home.parent().is_none() {
        return;
    }
    bwrap.arg("--tmpfs").arg(home);
    for dir in TOOLCHAIN_HOME_DIRS.iter().map(|dir| home.join(dir)) {
        bwrap.arg("--ro-bind-try").arg(&dir).arg(&dir);
    }
}

/// Whether nothing shows `path`, which has no links, in the sandbox, so that it
/// has to be mounted.
fn is_hidden(path: &Path, home: &Path, readable: &[PathBuf]) -> bool {
    let home = home.canonicalize().ok().filter(|home| home.parent().is_some());
    let shown = home.iter().flat_map(|home| TOOLCHAIN_HOME_DIRS.iter().map(|dir| home.join(dir))).chain(readable.iter().cloned());
    let mut hidden = home.iter().cloned().chain(["/tmp", "/run", "/var/run"].map(PathBuf::from));
    hidden.any(|dir| path.starts_with(dir)) && !shown.into_iter().any(|dir| path.starts_with(dir))
}

/// The directory that `CARGO_HOME` or `RUSTUP_HOME`, the variable `name`, gives,
/// if the sandbox can show it: it is hidden, and nobody else can have a say in it.
/// So there is no link on the way, and it is in no repository, as a cache in a CI
/// job can be. A reviewed change could have brought either. Only a repository in
/// the home directory itself counts as the user's own.
fn rust_home(env: &[(OsString, OsString)], name: &str, home: &Path) -> Option<PathBuf> {
    let dir = env.iter().find(|(other, _)| other == name).map(|(_, dir)| PathBuf::from(dir))?;
    // Nothing is hidden if the home directory is `/`.
    let hidden = [home, Path::new("/tmp")].into_iter().filter(|hidden| hidden.parent().is_some());
    let above = hidden.into_iter().find(|hidden| dir.starts_with(hidden) && dir != **hidden)?;
    let is_plain = above.canonicalize().ok()?.join(dir.strip_prefix(above).ok()?) == dir.canonicalize().ok()?;
    let is_in_repository = dir.ancestors().take_while(|dir| *dir != home).any(|dir| dir.join(".git").symlink_metadata().is_ok());
    // `home` can be below `/tmp`. The usual directories are shown anyway.
    let is_usual = home.starts_with(&dir) || dir == home.join(".cargo") || dir == home.join(".rustup");
    (is_plain && !is_in_repository && !is_usual).then_some(dir)
}

/// What to show of Rust where `CARGO_HOME` and `RUSTUP_HOME` name other
/// directories than usual. The rest of Cargo's can hold a token, and both can be
/// the same directory. What has or is in one of `readable` is left to that. With a
/// network, Cargo has to be able to write packages, so theirs are left empty.
fn rust_dirs(env: &[(OsString, OsString)], home: &Path, readable: &[PathBuf], network: bool) -> Vec<PathBuf> {
    let cargo: &[&str] = if network { &["bin"] } else { &["bin", "registry", "git"] };
    let parts = [("CARGO_HOME", cargo), ("RUSTUP_HOME", &["toolchains", "settings.toml", "update-hashes"])];
    let homes = parts.into_iter().filter_map(|(name, parts)| Some((rust_home(env, name, home)?, parts)));
    let places = homes.flat_map(|(dir, parts)| parts.iter().map(move |part| dir.join(part)));
    let is_free = |place: &PathBuf| {
        place.symlink_metadata().is_ok_and(|meta| !meta.is_symlink()) && !readable.iter().any(|dir| dir.starts_with(place) || place.starts_with(dir))
    };
    let mut shown: Vec<_> = places.filter(is_free).flat_map(|dir| if dir.ends_with("registry") { registry_parts(&dir) } else { vec![dir] }).collect();
    // Else rustup would run in place of a Cargo that works, and find no toolchain.
    let rustup = env.iter().find(|(name, _)| name == "RUSTUP_HOME").map_or_else(|| home.join(".rustup"), |(_, dir)| dir.into());
    let visible: Vec<_> = shown.iter().chain(readable).cloned().collect();
    let is_visible = |path: PathBuf| path.canonicalize().is_ok_and(|real| [path, real].iter().all(|path| !is_hidden(path, home, &visible)));
    let has_toolchains = ["toolchains", "settings.toml"].iter().all(|part| is_visible(rustup.join(part)));
    shown.retain(|dir| has_toolchains || !dir.join("rustup").exists());
    shown
}

/// What to show of `registry` in a Cargo directory: all that is there, but so that
/// Cargo can add to it and to `src`, where it unpacks packages. It needs a new
/// directory for each place that they come from, such as one in the checkout.
fn registry_parts(registry: &Path) -> Vec<PathBuf> {
    let entries = |dir: &Path| {
        let all = dir.read_dir().into_iter().flatten().flatten();
        all.filter(|entry| entry.file_type().is_ok_and(|kind| !kind.is_symlink())).map(|entry| entry.path()).collect::<Vec<_>>()
    };
    let parts = entries(registry).into_iter();
    parts.flat_map(|part| if part.ends_with("src") { entries(&part) } else { vec![part] }).collect()
}

/// What to show below `home`, as source and place, so that the first Node on
/// `path` works with its npm: it can be unpacked anywhere. `shown` is
/// visible already.
///
/// A link in the reviewed change, or a directory with other programs, must
/// not make more visible. So the source is always the real place of a
/// complete Node, also where the `path` names a link to it.
fn node_dirs(path: &OsStr, home: &Path, mut shown: Vec<PathBuf>) -> Vec<(PathBuf, PathBuf)> {
    let on_path = std::env::split_paths(path).find(|dir| dir.is_absolute() && dir.join("node").is_file());
    let Some((on_path, programs)) = on_path.and_then(|dir| Some((dir.clone(), real_node(&dir, home)?))) else {
        return Vec::new();
    };
    let packages = packages_beside(&programs);
    let mut mounts = Vec::new();
    for place in [programs.clone(), on_path] {
        let places = [packages_beside(&place), place];
        // A mount would cover what is shown there, or fail inside of it.
        let is_free = |dir: &PathBuf| {
            dir.starts_with(home)
                && dir.components().all(|part| part != Component::ParentDir)
                && !shown.iter().any(|other| dir.starts_with(other) || other.starts_with(dir))
        };
        if places.iter().all(is_free) {
            mounts.extend([packages.clone(), programs.clone()].into_iter().zip(places.clone()));
            shown.extend(places);
        }
    }
    mounts
}

fn packages_beside(programs: &Path) -> PathBuf {
    programs.with_file_name("lib").join("node_modules")
}

/// The directory of the program that `node` in `dir` leads to, if that is a
/// Node with npm in a directory of its own below `home`. If its `lib` holds
/// more than packages, as in a Conda environment, the programs beside it can
/// need libraries that are not shown.
fn real_node(dir: &Path, home: &Path) -> Option<PathBuf> {
    let programs = dir.join("node").canonicalize().ok()?.parent()?.to_path_buf();
    let packages = packages_beside(&programs);
    let is_own = programs.ends_with("bin") && programs.starts_with(home) && programs.parent() != Some(home);
    let has_npm = packages.join("npm/package.json").is_file() && packages.canonicalize().ok()? == packages;
    let has_only_packages = packages.parent()?.read_dir().ok()?.count() == 1;
    // Nothing is hidden if the home directory is `/`.
    (home.parent().is_some() && is_own && has_npm && has_only_packages).then_some(programs)
}

/// A bubblewrap `Command` without rights that shows the whole file system
/// read-only.
fn read_only_system() -> Command {
    let mut bwrap = Command::new("bwrap");
    bwrap.args(["--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc"]);
    // Kernel settings of the whole machine, which root can change without
    // any capability.
    for dir in ["/proc/sys", "/proc/sysrq-trigger", "/proc/irq", "/proc/bus", "/proc/fs"] {
        bwrap.args(["--ro-bind-try", dir, dir]);
    }
    // Run as root, bwrap would leave the right to remount what is read-only.
    bwrap.args(["--unshare-pid", "--unshare-ipc", "--die-with-parent", "--cap-drop", "ALL"]);
    bwrap
}

/// A bubblewrap `Command`, still without a program, for autoreview's own
/// work in `dir`. Whatever links a test left there, only `dir` can change.
/// `reading` names what the work needs, in case it is below `/dev`. All
/// paths must be free of links, which bwrap can't always follow.
pub fn writing_only(dir: &Path, reading: &[&Path]) -> Command {
    let mut bwrap = read_only_system();
    for path in reading {
        bwrap.arg("--ro-bind").arg(path).arg(path);
    }
    bwrap.arg("--bind").arg(dir).arg(dir);
    bwrap.args(["--unshare-net", "--"]);
    bwrap
}

/// Run by `sh -c` with a command as its argument, so that the user can go on
/// working: the run uses only `processors`, with a low priority, and if memory
/// runs out, the system rather kills it than other programs. Each step is left out
/// where it doesn't work, as on macOS.
///
/// Many systems share the processors between sessions, and within one by the
/// priority. So a session of its own gets a low one too.
fn considerate(processors: Option<&str>, has_own_session: bool) -> String {
    let session = if has_own_session { "echo 10 > /proc/self/autogroup; " } else { "" };
    let pin = processors.map(|list| format!("taskset -cp {list} $$; ")).unwrap_or_default();
    let oom = "read -r score < /proc/self/oom_score_adj && [ \"$score\" -lt 500 ] && echo 500 > /proc/self/oom_score_adj; ";
    // `nice` alone doesn't tell the priority on macOS, where `renice` adds to it.
    format!("{{ {oom}{session}{pin}[ \"$(nice || ps -o nice= -p $$)\" -ge 10 ] || renice -n 10 -p $$; }} > /dev/null 2>&1; ")
}

/// The processors for a run, as `taskset` takes them: all that autoreview may
/// use but one, if there are at least eight. With fewer, a build would take
/// much longer, such as on the four of a CI job.
fn processors() -> Option<&'static str> {
    static LIST: OnceLock<Option<String>> = OnceLock::new();
    LIST.get_or_init(|| all_but_one(usable_processors())).as_deref()
}

/// The numbers of those that are switched on and that autoreview may use.
#[cfg(target_os = "linux")]
fn usable_processors() -> Vec<usize> {
    use rustix::thread::{sched_getaffinity, CpuSet};
    let usable = sched_getaffinity(None).unwrap_or_default();
    (0..CpuSet::MAX_CPU).filter(|number| usable.is_set(*number)).collect()
}

#[cfg(not(target_os = "linux"))]
fn usable_processors() -> Vec<usize> {
    Vec::new()
}

fn all_but_one(mut processors: Vec<usize>) -> Option<String> {
    let is_enough = processors.len() >= 8;
    processors.pop();
    is_enough.then(|| processors.iter().map(usize::to_string).collect::<Vec<_>>().join(","))
}

/// `unshare` with a shell that has a network of its own, still without
/// arguments. If possible it has a session and processes of its own too, which
/// is told: then a run can neither see nor end those of the user, and ends with
/// all it started when its shell or autoreview ends.
fn unshared_shell() -> (Command, bool) {
    static HAS_OWN_PROCESSES: OnceLock<bool> = OnceLock::new();
    if *HAS_OWN_PROCESSES.get_or_init(|| works(shell_with_own_processes().args(["-c", "true"]))) {
        return (shell_with_own_processes(), true);
    }
    let mut command = Command::new("unshare");
    command.args(["-rn", "sh"]);
    (command, false)
}

fn shell_with_own_processes() -> Command {
    let mut command = Command::new("setpriv");
    command.args(["--pdeathsig", "KILL", "unshare", "-rn", "--pid", "--fork", "--kill-child", "--mount-proc"]);
    // util-linux 2.36 and 2.37 leave these signals ignored.
    command.args(["env", "--default-signal=INT,TERM"]);
    // Process ids start at another number in each run. Else a test gets the same
    // one each time, and can fail as it finds a file in `/tmp` that it named
    // after its id the last time. On some systems they end at 32768.
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    let first_id = 1000 + now.as_nanos() / 1000 % 30_000;
    // The first process only waits, as bwrap's does: it gets no signals unless it
    // handles them, and what a test sends to group 1 goes to all processes.
    let first = format!("echo {first_id} > /proc/sys/kernel/ns_last_pid && setsid sh \"$@\"; exit $?");
    command.args(["sh", "-c", &first, "sh"]);
    command
}

/// A shell under bubblewrap, still without arguments, and the settings that it
/// has to write for Cargo, each with the file for them.
fn isolated_shell(spec: &SandboxSpec<'_>) -> (Command, Vec<(String, PathBuf)>) {
    let mut bwrap = read_only_system();
    bwrap.args(["--tmpfs", "/tmp"]);
    hide_services(&mut bwrap, spec.env);
    if let Some(home) = dirs::home_dir() {
        hide_home(&mut bwrap, &home);
        let mut shown: Vec<_> = TOOLCHAIN_HOME_DIRS.iter().map(|dir| home.join(dir)).collect();
        shown.extend(spec.readable.iter().chain(spec.writable.iter().map(|dir| &dir.at)).cloned());
        for dir in rust_dirs(spec.env, &home, spec.readable, spec.network) {
            bwrap.arg("--ro-bind-try").arg(&dir).arg(&dir);
            // A Node can be in the same directory as Cargo, with npm beside `bin`.
            shown.extend((!dir.ends_with("bin")).then_some(dir));
        }
        let path = spec.env.iter().find(|(name, _)| name == "PATH");
        for (dir, place) in path.map(|(_, path)| node_dirs(path, &home, shown)).unwrap_or_default() {
            bwrap.arg("--ro-bind-try").arg(dir).arg(place);
        }
    }
    // With a network, a mirror would ask for the token that is withheld.
    // The first shell writes them to a directory that is empty but for what is
    // shown above, where no other run finds them.
    let mut settings = Vec::new();
    if let Some(home) = dirs::home_dir().filter(|_| !spec.network) {
        let named = rust_home(spec.env, "CARGO_HOME", &home);
        // Cargo also reads those of each directory above the checkout.
        let usual = (named.is_none() || spec.cwd.starts_with(&home)).then(|| home.join(".cargo"));
        let tokens: Vec<_> = named.clone().into_iter().chain([home.join(".cargo")]).collect();
        settings.extend(named.into_iter().chain(usual).map(|dir| (cargo_settings::read(&dir, &tokens), dir.join("config.toml"))));
    }
    let packages = settings.iter().flat_map(|(settings, _)| &settings.directories).filter(|dir| dirs::home_dir().is_some_and(|home| is_hidden(dir, &home, spec.readable)));
    for dir in spec.readable.iter().chain(packages).map(|path| without_var_run(path)) {
        bwrap.arg("--ro-bind-try").arg(&dir).arg(&dir);
    }
    // Bound last, so a checkout under /tmp or the home directory
    // shows through the empty directories mounted above.
    for dir in spec.writable {
        bwrap.arg("--bind").arg(&dir.from).arg(&dir.at);
    }
    for dir in spec.installed {
        bwrap.arg("--ro-bind-try").arg(&dir.from).arg(&dir.at);
    }
    bwrap.arg("--new-session");
    if !spec.network {
        bwrap.arg("--unshare-net");
    }
    bwrap.arg("--chdir").arg(spec.cwd);
    bwrap.arg("--");
    // Else the run is in group 1, that of bwrap's first process.
    static HAS_SETSID: OnceLock<bool> = OnceLock::new();
    if *HAS_SETSID.get_or_init(|| works(Command::new("setsid").arg("true"))) {
        bwrap.arg("setsid");
    }
    bwrap.arg("sh");
    let settings = settings.into_iter().map(|(settings, file)| (settings.text, file)).filter(|(text, _)| !text.is_empty());
    (bwrap, settings.collect())
}

/// A `Command` that runs `shell` through `sh -c` inside the sandbox.
pub fn command(shell: &str, spec: &SandboxSpec<'_>) -> Command {
    let mut cargo_settings = Vec::new();
    let (mut command, has_own_session) = match spec.kind {
        SandboxKind::Bubblewrap => {
            let bwrap;
            (bwrap, cargo_settings) = isolated_shell(spec);
            (bwrap, true)
        }
        SandboxKind::Unshare if !spec.network => unshared_shell(),
        SandboxKind::Unshare | SandboxKind::None => (Command::new("sh"), false),
    };
    // Not if the user shows the file itself with `readablePaths`.
    let write_settings = "run=$1; shift; while [ $# -gt 0 ]; do { mkdir -p \"${2%/*}\"; printf %s \"$1\" > \"$2\"; } 2> /dev/null; shift 2; done; ";
    let script = considerate(processors(), has_own_session) + write_settings + "exec sh -c \"$run\"";
    command.args(["-c", &script, "sh", shell]);
    for (text, file) in cargo_settings {
        command.arg(text).arg(file);
    }
    command.current_dir(spec.cwd);
    command.env_clear();
    command.envs(spec.env.iter().map(|(key, value)| (key, value)));
    command
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bubblewrap_binds_only_the_writable_dirs() {
        let writable = [
            Mount { from: "/tmp/copy".into(), at: "/tmp/scratch/head".into() },
            Mount { from: "/tmp/scratch/cache".into(), at: "/tmp/scratch/cache".into() },
        ];
        let spec = SandboxSpec {
            kind: SandboxKind::Bubblewrap,
            cwd: Path::new("/tmp/scratch/head"),
            writable: &writable,
            installed: &[],
            network: false,
            env: &[],
            readable: &[],
        };
        let command = command("cargo test x", &spec);
        let args: Vec<_> = command.get_args().map(|arg| arg.to_string_lossy().into_owned()).collect();
        assert_eq!(command.get_program(), "bwrap");
        assert!(args.windows(3).any(|w| w == ["--bind", "/tmp/copy", "/tmp/scratch/head"]));
        assert!(args.windows(2).any(|w| w == ["--cap-drop", "ALL"]));
        assert!(args.contains(&"--unshare-net".to_string()));
        assert!(args.windows(5).any(|w| w[..2] == ["sh", "-c"] && w[3..] == ["sh", "cargo test x"]));
        if let Some(home) = dirs::home_dir() {
            let home = home.to_string_lossy().into_owned();
            let hidden = args.windows(2).position(|w| w == ["--tmpfs", home.as_str()]).expect("home is hidden");
            let writable = args.iter().position(|arg| arg == "--bind").unwrap();
            assert!(hidden < writable, "writable dirs are bound after the home directory is hidden");
            assert!(!args.iter().any(|arg| arg.ends_with("/.cargo") || arg.ends_with(".ssh")));
        }
    }

    /// A home directory with a Node and its npm in each of `nodes`.
    fn home_with(nodes: &[&str]) -> (tempfile::TempDir, PathBuf) {
        let scratch = tempfile::tempdir().unwrap();
        let home = scratch.path().canonicalize().unwrap();
        for dir in nodes.iter().map(|dir| home.join(dir)) {
            std::fs::create_dir_all(dir.join("bin")).unwrap();
            std::fs::create_dir_all(dir.join("lib/node_modules/npm")).unwrap();
            std::fs::write(dir.join("bin/node"), "").unwrap();
            std::fs::write(dir.join("lib/node_modules/npm/package.json"), "{}").unwrap();
        }
        (scratch, home)
    }

    /// `node_dirs` for a `PATH` of directories below `home`, as "source > place".
    fn shown_node(home: &Path, path: &str, readable: &[&str]) -> Vec<String> {
        let path = std::env::join_paths(path.split(':').map(|dir| home.join(dir))).unwrap();
        let shown = TOOLCHAIN_HOME_DIRS.iter().chain(readable).map(|dir| home.join(dir)).collect();
        let short = |dir: &Path| dir.strip_prefix(home).unwrap().to_string_lossy().into_owned();
        node_dirs(&path, home, shown).iter().map(|(dir, at)| format!("{} > {}", short(dir), short(at))).collect()
    }

    #[test]
    fn node_is_shown_wherever_it_is_unpacked() {
        let (_scratch, home) = home_with(&[".local/node", "tools/v24", ".nvm/v24", "conda", ""]);
        assert_eq!(
            shown_node(&home, "none:.local/node/bin:tools/v24/bin", &[]),
            [
                ".local/node/lib/node_modules > .local/node/lib/node_modules",
                ".local/node/bin > .local/node/bin"
            ]
        );
        // Shown anyway, or something inside it is.
        assert!(shown_node(&home, ".nvm/v24/bin", &[]).is_empty());
        assert!(shown_node(&home, "tools/v24/bin", &["tools"]).is_empty());
        assert!(shown_node(&home, "tools/v24/bin", &["tools/v24/bin/mine"]).is_empty());
        // The user's own programs, and a Conda environment.
        assert!(shown_node(&home, "bin", &[]).is_empty());
        std::fs::write(home.join("conda/lib/libnode.so.137"), "").unwrap();
        assert!(shown_node(&home, "conda/bin", &[]).is_empty());
        assert!(shown_node(&home, "none", &[]).is_empty());
        assert!(node_dirs(OsStr::new("bin:."), &home, Vec::new()).is_empty());
    }

    #[test]
    #[cfg(unix)]
    fn a_link_to_node_shows_only_node() {
        use std::os::unix::fs::symlink;
        let (_scratch, home) = home_with(&["tools/v24", "repo"]);
        let real = [
            "tools/v24/lib/node_modules > tools/v24/lib/node_modules",
            "tools/v24/bin > tools/v24/bin",
        ];
        // Beside other programs, whose directory is visible or not.
        for (dir, more) in [
            (".local/bin", vec![]),
            ("bin", vec!["tools/v24/lib/node_modules > lib/node_modules", "tools/v24/bin > bin"]),
        ] {
            std::fs::create_dir_all(home.join(dir)).unwrap();
            symlink(home.join("tools/v24/bin/node"), home.join(dir).join("node")).unwrap();
            assert_eq!(shown_node(&home, dir, &[]), [real.to_vec(), more].concat(), "{dir}");
        }
        symlink("v24", home.join("tools/current")).unwrap();
        let current = [
            "tools/v24/lib/node_modules > tools/current/lib/node_modules",
            "tools/v24/bin > tools/current/bin",
        ];
        assert_eq!(shown_node(&home, "tools/current/bin", &[]), [real, current].concat());
        // A place inside of what is shown by then would stop bwrap.
        std::fs::create_dir_all(home.join("tools/v24/bin/more")).unwrap();
        symlink("../node", home.join("tools/v24/bin/more/node")).unwrap();
        assert_eq!(shown_node(&home, "tools/v24/bin/more", &[]), real);
        // Packages that lead elsewhere, as a reviewed change can hold.
        std::fs::rename(home.join("repo/lib/node_modules"), home.join("private")).unwrap();
        symlink("../../private", home.join("repo/lib/node_modules")).unwrap();
        assert!(shown_node(&home, "repo/bin", &[]).is_empty());
    }

    #[test]
    fn bubblewrap_shows_fnms_link_but_no_socket_below_run() {
        let link = "/run/user/1000/fnm_multishells/1_2";
        let spec = SandboxSpec {
            kind: SandboxKind::Bubblewrap,
            cwd: Path::new("/"),
            writable: &[],
            installed: &[],
            network: true,
            env: &[("FNM_MULTISHELL_PATH".into(), link.into())],
            readable: &["/var/run/postgresql".into()],
        };
        let command = command("true", &spec);
        let args: Vec<_> = command.get_args().map(|arg| arg.to_string_lossy().into_owned()).collect();
        assert!(args.windows(3).any(|w| w == ["--ro-bind-try", link, link]));
        let sockets = if Path::new("/var/run").is_symlink() { "/run/postgresql" } else { "/var/run/postgresql" };
        assert!(args.windows(3).any(|w| w == ["--ro-bind-try", sockets, sockets]));
        assert!(!args.contains(&"/run/systemd/resolve".to_string()));
    }

    /// The exit code and output of `shell` in a sandbox.
    #[cfg(unix)]
    fn run(kind: SandboxKind, shell: &str) -> (Option<i32>, String) {
        let env = [("PATH".into(), std::env::var_os("PATH").unwrap())];
        let spec = SandboxSpec { kind, cwd: Path::new("/"), writable: &[], installed: &[], network: false, env: &env, readable: &[] };
        let output = command(shell, &spec).stdin(Stdio::null()).output().unwrap();
        let text = [output.stdout, output.stderr].concat();
        (output.status.code(), String::from_utf8(text).unwrap().trim().replace('\n', " "))
    }

    /// Whether a run has a session and processes of its own.
    #[cfg(target_os = "linux")]
    fn is_apart(kind: SandboxKind) -> bool {
        kind == SandboxKind::Bubblewrap || (kind == SandboxKind::Unshare && unshared_shell().1)
    }

    /// The sandboxes that work here.
    #[cfg(unix)]
    fn kinds() -> Vec<SandboxKind> {
        let mut kinds = vec![SandboxKind::None];
        kinds.extend(works(Command::new("unshare").args(["-rn", "true"])).then_some(SandboxKind::Unshare));
        kinds.extend((detect() == SandboxKind::Bubblewrap).then_some(SandboxKind::Bubblewrap));
        kinds
    }

    #[test]
    #[cfg(unix)]
    fn a_command_runs_as_it_is_in_every_sandbox() {
        for kind in kinds() {
            assert_eq!(run(kind, "echo \"it's $0 $#\" '$1' \\\\; # end"), (Some(0), "it's sh 0 $1 \\".into()), "{kind:?}");
            assert_eq!(run(kind, "echo why >&2; exit 7"), (Some(7), "why".into()), "{kind:?}");
            assert_eq!(run(kind, "no-such-program-x").0, Some(127), "{kind:?}");
            assert_eq!(run(kind, "kill -9 $$; true").0.unwrap_or(137), 137, "{kind:?}");
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn a_run_is_considerate() {
        let tools = ["renice", "taskset", "nice"].iter().all(|tool| works(Command::new(tool).arg("--version")));
        let score: i32 = std::fs::read_to_string("/proc/self/oom_score_adj").unwrap().trim().parse().unwrap();
        if !tools {
            return;
        }
        let shell = |script: &str| {
            let output = Command::new("sh").args(["-c", script]).output().unwrap();
            String::from_utf8(output.stdout).unwrap().trim().to_string()
        };
        let own_nice = shell("nice");
        let allowed = "sed -n 's/^Cpus_allowed_list:.//p' /proc/self/status";
        let expected = processors().map_or_else(|| shell(allowed), |list| shell(&format!("taskset -c {list} {allowed}")));
        let lowest = format!("nice -n 19 sh -c '{} nice'", considerate(None, false));
        assert_eq!(shell(&lowest), "19", "a run doesn't get a higher priority than autoreview has");
        let first = usable_processors()[0].to_string();
        assert_eq!(shell(&(considerate(Some(&first), false) + allowed)), first);
        for kind in kinds() {
            let (_, text) = run(kind, &format!("cat /proc/self/oom_score_adj; nice; {allowed}"));
            let parts: Vec<_> = text.split(' ').collect();
            assert_eq!(parts[0], score.max(500).to_string(), "{kind:?}");
            if own_nice == "0" {
                assert_eq!(parts[1], "10", "{kind:?}");
            }
            assert_eq!(parts[2], expected, "{kind:?}");
            if is_apart(kind) && Path::new("/proc/self/autogroup").exists() {
                // The system refuses a second change within a tenth of a second.
                let is_low = || {
                    std::thread::sleep(std::time::Duration::from_millis(150));
                    run(kind, "cat /proc/self/autogroup").1.ends_with("nice 10")
                };
                assert!((0..20).any(|_| is_low()), "{kind:?}");
            }
        }
    }

    #[test]
    fn one_processor_is_left_free() {
        assert_eq!(all_but_one((0..8).collect()).as_deref(), Some("0,1,2,3,4,5,6"));
        assert_eq!(all_but_one(vec![2, 4, 5, 6, 7, 8, 10, 12]).as_deref(), Some("2,4,5,6,7,8,10"));
        assert_eq!((all_but_one((0..7).collect()), all_but_one(Vec::new())), (None, None));
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn a_run_does_not_see_the_users_processes() {
        for kind in kinds() {
            // The pattern doesn't match itself.
            let own = format!("grep -q '[a]utoreview' /proc/{}/cmdline && echo seen", std::process::id());
            assert_eq!(run(kind, &own).1.contains("seen"), !is_apart(kind), "{kind:?}");
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn a_run_gets_signals_as_usual() {
        for kind in kinds() {
            assert_eq!(run(kind, "sleep 20 & kill -TERM $!; wait $!").0, Some(143), "{kind:?}");
            if works(Command::new("python3").arg("--version")) && works(Command::new("setsid").arg("true")) {
                let own_group = "import os, signal; signal.signal(signal.SIGWINCH, lambda *_: print('told')); os.killpg(os.getpgrp(), signal.SIGWINCH)";
                assert_eq!(run(kind, &format!("python3 -c \"{own_group}\"")), (Some(0), "told".into()), "{kind:?}");
            }
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn process_ids_differ_between_runs() {
        // Under bubblewrap each run has its own `/tmp`.
        for kind in kinds().into_iter().filter(|kind| *kind != SandboxKind::Bubblewrap) {
            let ids: std::collections::HashSet<_> = (0..3).map(|_| run(kind, "echo $$").1).collect();
            // Two can be the same by chance.
            assert!(ids.len() > 1, "{kind:?}: {ids:?}");
        }
    }

    #[test]
    #[cfg(unix)]
    fn only_rust_is_shown_where_its_variables_point() {
        let scratch = tempfile::tempdir().unwrap();
        let home = scratch.path().canonicalize().unwrap().join("me");
        for dir in ["rust/bin", "rust/git", "rust/toolchains/x", "project/.git", "project/.cargo/git", ".cargo/git", ".rustup/toolchains", "git", "toolchains"] {
            std::fs::create_dir_all(home.join(dir)).unwrap();
        }
        std::fs::write(home.join("rust/credentials.toml"), "secret").unwrap();
        for (to, at) in [("rust", "link"), ("project/.cargo", "linked-project"), ("rust", "project/linked"), ("git", "rust/registry")] {
            std::os::unix::fs::symlink(home.join(to), home.join(at)).unwrap();
        }
        let shown = |cargo: &str, rustup: &str, readable: &str| -> Vec<String> {
            let env = [("CARGO_HOME".into(), home.join(cargo).into()), ("RUSTUP_HOME".into(), home.join(rustup).into())];
            let dirs = rust_dirs(&env, &home, &[home.join(readable)], readable == "network");
            dirs.iter().map(|dir| dir.strip_prefix(&home).unwrap().display().to_string()).collect()
        };
        // One directory for both, as asdf has it. The registry is a link.
        assert_eq!(shown("rust", "rust", "x"), ["rust/bin", "rust/git", "rust/toolchains"]);
        assert_eq!(shown("rust", "rust", "rust/toolchains/x"), ["rust/bin", "rust/git"]);
        assert_eq!(shown("rust", "rust", "network"), ["rust/bin", "rust/toolchains"]);
        for dir in ["link", "project/.cargo", "linked-project", "project/linked", "", "..", "/", "/opt/rust", "rust/../rust", ".cargo", ".rustup"] {
            assert!(shown(dir, dir, "x").is_empty(), "{dir}");
        }
        assert!(rust_dirs(&[("CARGO_HOME".into(), "rust".into())], &home, &[], false).is_empty());
        // rustup is of no use without its toolchains.
        std::fs::write(home.join("rust/bin/rustup"), "").unwrap();
        assert_eq!(shown("rust", "rust", "x"), ["rust/git", "rust/toolchains"]);
        std::fs::write(home.join("rust/settings.toml"), "").unwrap();
        assert_eq!(shown("rust", "rust", "x"), ["rust/bin", "rust/git", "rust/toolchains", "rust/settings.toml"]);
        assert_eq!(shown("rust", "link", "x"), ["rust/git"]);
        std::fs::remove_file(home.join("rust/bin/rustup")).unwrap();
        // Cargo can add to the registry and to `src`.
        std::fs::remove_file(home.join("rust/registry")).unwrap();
        for dir in ["src/a", "cache"] {
            std::fs::create_dir_all(home.join("rust/registry").join(dir)).unwrap();
        }
        let mut registry = shown("rust", "none", "x");
        registry.sort();
        assert_eq!(registry, ["rust/bin", "rust/git", "rust/registry/cache", "rust/registry/src/a"]);
        std::fs::remove_dir_all(home.join("rust/registry")).unwrap();
        // A repository in the home directory is the user's own.
        std::fs::create_dir(home.join(".git")).unwrap();
        assert_eq!(shown("rust", "none", "x"), ["rust/bin", "rust/git"]);
        // Nothing is hidden there.
        let elsewhere = tempfile::tempdir_in("/var/tmp").unwrap();
        std::fs::create_dir(elsewhere.path().join("bin")).unwrap();
        assert!(rust_dirs(&[("CARGO_HOME".into(), elsewhere.path().into())], Path::new("/"), &[], false).is_empty());
    }

    /// In a process of its own, as it needs another home directory.
    #[test]
    #[cfg(target_os = "linux")]
    fn a_build_finds_packages_where_the_user_does() {
        const INNER: &str = "AUTOREVIEW_TEST_INNER";
        let has_cargo = works(Command::new("cargo").arg("--version").current_dir(std::env::temp_dir()));
        if detect() != SandboxKind::Bubblewrap || !has_cargo {
            return;
        }
        if std::env::var_os(INNER).is_none() {
            let real_home = dirs::home_dir().unwrap();
            let rustup = std::env::var_os("RUSTUP_HOME").map_or(real_home.join(".rustup"), PathBuf::from);
            let name = "execution::sandbox::tests::a_build_finds_packages_where_the_user_does";
            // The usual directories, and those that the variables can name.
            for cargo in [".cargo", ".local/share/cargo"] {
                let home = tempfile::tempdir().unwrap();
                let mut again = Command::new(std::env::current_exe().unwrap());
                again.args(["--exact", name, "--nocapture"]).env(INNER, cargo).env("HOME", home.path());
                again.env("RUSTUP_HOME", &rustup).env_remove("CARGO_HOME");
                if cargo != ".cargo" {
                    let own = home.path().join(".local/share/rustup");
                    std::fs::create_dir_all(own.join("toolchains")).unwrap();
                    if std::fs::copy(rustup.join("settings.toml"), own.join("settings.toml")).is_ok() {
                        for toolchain in rustup.join("toolchains").read_dir().unwrap().map(Result::unwrap) {
                            std::os::unix::fs::symlink(toolchain.path(), own.join("toolchains").join(toolchain.file_name())).unwrap();
                        }
                        again.env("RUSTUP_HOME", own);
                    }
                    again.env("CARGO_HOME", home.path().join(cargo));
                }
                let output = again.output().unwrap();
                assert!(output.status.success(), "{}", String::from_utf8_lossy(&[output.stdout, output.stderr].concat()));
            }
            return;
        }
        let home = dirs::home_dir().unwrap();
        let cargo = std::env::var(INNER).unwrap();
        let config = format!("{cargo}/config.toml");
        let write = |path: &str, text: &str| {
            let path = home.join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        };
        let package = |name: &str, more: &str| format!("[package]\nname = \"{name}\"\nversion = \"1.0.0\"\nedition = \"2021\"\n{more}");
        write("vendor/theirs/Cargo.toml", &package("theirs", ""));
        write("vendor/theirs/src/lib.rs", "");
        write("vendor/theirs/.cargo-checksum.json", "{\"files\": {}}");
        write("ours/Cargo.toml", &package("ours", "[dependencies]\ntheirs = \"1\"\n"));
        write("ours/src/lib.rs", "");
        write(&format!("{cargo}/registry/x"), "");
        write(&format!("{cargo}/credentials.toml"), "secret");
        // bwrap can't mount at a link outside of the home directory.
        let elsewhere = tempfile::tempdir_in("/var/tmp").unwrap();
        let link = elsewhere.path().join("link");
        std::os::unix::fs::symlink(home.join("vendor"), &link).unwrap();
        let sources = "[source.crates-io]\nreplace-with = \"vendored\"\n[source.vendored]\n";
        // Cargo takes paths from the directory above.
        let base = home.join(&cargo).parent().unwrap().to_path_buf();
        std::os::unix::fs::symlink(&link, base.join("theirs")).unwrap();
        write(&config, &format!("{sources}directory = \"theirs\"\n[registry]\ntoken = \"secret\"\n"));
        let checkout = home.join("ours");
        let env: Vec<_> = ["PATH", "HOME", "CARGO_HOME", "RUSTUP_HOME", "RUSTUP_TOOLCHAIN"].iter().filter_map(|name| Some((name.into(), std::env::var_os(name)?))).collect();
        let writable = [Mount { from: checkout.clone(), at: checkout.clone() }];
        let run = |readable: &[PathBuf], shell: &str| {
            let spec = SandboxSpec { kind: SandboxKind::Bubblewrap, cwd: &checkout, writable: &writable, installed: &[], network: false, env: &env, readable };
            let output = command(shell, &spec).stdin(Stdio::null()).output().unwrap();
            (output.status.success(), String::from_utf8([output.stdout, output.stderr].concat()).unwrap())
        };
        let (is_built, text) = run(&[], &format!("cat ~/{config} ~/{cargo}/credentials.toml; ls ~/{cargo}/registry/x && cargo check --offline"));
        assert!(is_built && text.contains("vendored") && !text.contains("secret"), "{text}");
        // Settings that the change can have brought don't say what to show, and
        // are left alone.
        write("ours/.cargo/config.toml", &format!("[source.a]\ndirectory = {:?}\n", home.join("private")));
        write("private/key", "");
        std::fs::create_dir(checkout.join(".git")).unwrap();
        let in_project = |cargo_home: OsString| {
            let mut env = env.clone();
            env.retain(|(name, _)| name != "CARGO_HOME");
            env.push(("CARGO_HOME".into(), cargo_home));
            let spec = SandboxSpec { kind: SandboxKind::Bubblewrap, cwd: &checkout, writable: &writable, installed: &[], network: false, env: &env, readable: &[] };
            let output = command("cat .cargo/config.toml; ls ~/private", &spec).stdin(Stdio::null()).output().unwrap();
            String::from_utf8(output.stdout).unwrap()
        };
        for cargo_home in [checkout.join(".cargo").into_os_string(), ".cargo".into()] {
            let text = in_project(cargo_home);
            assert!(text.contains("source.a") && !text.contains("key"), "{text}");
        }
        // Cargo reads `~/.cargo/config.toml` for a checkout below, whatever else is
        // named, and doesn't need anything else there.
        if cargo != ".cargo" {
            write(&format!("{cargo}/registry/src/old/x"), "");
            let (is_writable, text) = run(&[], &format!("cd ~/{cargo}/registry/src && ls old/x && mkdir new ../more && ! touch old/y"));
            assert!(is_writable, "{text}");
            std::fs::create_dir(home.join(".cargo")).unwrap();
            std::fs::rename(home.join(&config), home.join(".cargo/config.toml")).unwrap();
            std::os::unix::fs::symlink(&link, home.join("theirs")).unwrap();
            let (is_built, text) = run(&[], "rm -rf target; cargo check --offline");
            assert!(is_built, "{text}");
            std::fs::rename(home.join(".cargo/config.toml"), home.join(&config)).unwrap();
        }
        // The user's own file is left alone, and wins where it is shown.
        let (is_same, text) = run(&[home.join(&config)], &format!("cat ~/{config}"));
        assert!(is_same && text.contains("secret") && !text.contains("Read-only"), "{text}");
    }

    #[test]
    fn network_flag_keeps_the_network() {
        let spec = SandboxSpec {
            kind: SandboxKind::Unshare,
            cwd: Path::new("/"),
            writable: &[],
            installed: &[],
            network: true,
            env: &[],
            readable: &[],
        };
        assert_eq!(command("true", &spec).get_program(), "sh");
    }
}
