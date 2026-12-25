//! Where a test command runs. A test executes code from the reviewed
//! change, build scripts included, so it runs with no network and, where
//! bubblewrap is installed, with the filesystem read-only except for the
//! scratch checkouts and caches.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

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
/// PATH is not enough: user namespaces are often disabled in containers.
pub fn detect() -> SandboxKind {
    if works(Command::new("bwrap").args([
        "--ro-bind", "/", "/", "--dev", "/dev", "--unshare-net", "--", "true",
    ])) {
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
    ".local/share/pnpm",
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

/// pnpm's downloaded packages, below `.local/share/pnpm`, which has pnpm and
/// the Node versions it installed.
const PNPM_STORE: &str = ".local/share/pnpm/store";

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
    // `pnpm install` has to be able to write there.
    if let Ok(store) = home.join(PNPM_STORE).canonicalize() {
        bwrap.arg("--tmpfs").arg(store);
    }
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

/// A `Command` that runs `shell` through `sh -c` inside the sandbox.
pub fn command(shell: &str, spec: &SandboxSpec<'_>) -> Command {
    let mut command = match spec.kind {
        SandboxKind::Bubblewrap => {
            let mut bwrap = read_only_system();
            bwrap.args(["--tmpfs", "/tmp"]);
            hide_services(&mut bwrap, spec.env);
            if let Some(home) = dirs::home_dir() {
                hide_home(&mut bwrap, &home);
            }
            for dir in spec.readable.iter().map(|path| without_var_run(path)) {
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
            bwrap.args(["--", "sh", "-c", shell]);
            bwrap
        }
        SandboxKind::Unshare if !spec.network => {
            let mut unshare = Command::new("unshare");
            unshare.args(["-rn", "sh", "-c", shell]);
            unshare
        }
        SandboxKind::Unshare | SandboxKind::None => {
            let mut sh = Command::new("sh");
            sh.args(["-c", shell]);
            sh
        }
    };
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
        assert_eq!(args[args.len() - 3..], ["sh", "-c", "cargo test x"]);
        if let Some(home) = dirs::home_dir() {
            let home = home.to_string_lossy().into_owned();
            let hidden = args.windows(2).position(|w| w == ["--tmpfs", home.as_str()]).expect("home is hidden");
            let writable = args.iter().position(|arg| arg == "--bind").unwrap();
            assert!(hidden < writable, "writable dirs are bound after the home directory is hidden");
            assert!(!args.iter().any(|arg| arg.ends_with("/.cargo") || arg.ends_with(".ssh")));
        }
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

    #[test]
    #[cfg(target_os = "linux")]
    fn pnpm_can_write_a_store_of_its_own() {
        if detect() != SandboxKind::Bubblewrap {
            return;
        }
        let home = tempfile::tempdir().unwrap();
        let home = home.path().canonicalize().unwrap();
        let (pnpm, store, other) = (home.join(".local/share/pnpm"), home.join(PNPM_STORE), home.join("other"));
        std::fs::create_dir_all(&store).unwrap();
        std::fs::create_dir(&other).unwrap();
        let run = || {
            let mut bwrap = read_only_system();
            hide_home(&mut bwrap, &home);
            let script = r#"touch "$1/store/x" && ! touch "$1/y""#;
            assert!(bwrap.args(["sh", "-c", script, "sh"]).arg(&pnpm).status().unwrap().success());
            assert!(!store.join("x").exists());
        };
        run();
        std::fs::remove_dir(&store).unwrap();
        std::os::unix::fs::symlink(&other, &store).unwrap();
        run();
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
