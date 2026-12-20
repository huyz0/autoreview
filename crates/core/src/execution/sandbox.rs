//! Where a test command runs. A test executes code from the reviewed
//! change, build scripts included, so it runs with no network and, where
//! bubblewrap is installed, with the filesystem read-only except for the
//! scratch checkouts and caches.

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

/// What one sandboxed run may touch.
#[derive(Debug, Clone)]
pub struct SandboxSpec<'a> {
    pub kind: SandboxKind,
    pub cwd: &'a Path,
    /// Directories the test may write: the checkout and the caches.
    pub writable: &'a [PathBuf],
    pub network: bool,
    pub env: &'a [(String, String)],
}

/// A `Command` that runs `shell` through `sh -c` inside the sandbox.
pub fn command(shell: &str, spec: &SandboxSpec<'_>) -> Command {
    let mut command = match spec.kind {
        SandboxKind::Bubblewrap => {
            let mut bwrap = Command::new("bwrap");
            bwrap.args(["--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc"]);
            bwrap.args(["--tmpfs", "/tmp"]);
            for dir in spec.writable {
                bwrap.arg("--bind").arg(dir).arg(dir);
            }
            bwrap.args(["--unshare-pid", "--die-with-parent", "--new-session"]);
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
    command.envs(spec.env.iter().map(|(key, value)| (key, value)));
    command
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bubblewrap_binds_only_the_writable_dirs() {
        let writable = [PathBuf::from("/tmp/scratch/head"), PathBuf::from("/tmp/scratch/cache")];
        let spec = SandboxSpec {
            kind: SandboxKind::Bubblewrap,
            cwd: Path::new("/tmp/scratch/head"),
            writable: &writable,
            network: false,
            env: &[],
        };
        let command = command("cargo test x", &spec);
        let args: Vec<_> = command.get_args().map(|arg| arg.to_string_lossy().into_owned()).collect();
        assert_eq!(command.get_program(), "bwrap");
        assert!(args.windows(3).any(|w| w == ["--bind", "/tmp/scratch/head", "/tmp/scratch/head"]));
        assert!(args.contains(&"--unshare-net".to_string()));
        assert_eq!(args[args.len() - 3..], ["sh", "-c", "cargo test x"]);
    }

    #[test]
    fn network_flag_keeps_the_network() {
        let spec = SandboxSpec {
            kind: SandboxKind::Unshare,
            cwd: Path::new("/"),
            writable: &[],
            network: true,
            env: &[],
        };
        assert_eq!(command("true", &spec).get_program(), "sh");
    }
}
