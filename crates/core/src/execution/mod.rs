//! Execution-verified review: autoreview writes throwaway tests, runs them
//! against the base and head commits in scratch checkouts, and treats a
//! failure it actually saw as evidence. Nothing here runs unless the user
//! passes `--execute`; the test commands come from trusted config or the
//! built-in defaults, never from the reviewed change.

pub mod command;
pub mod fix;
pub mod fixer;
pub mod probe;
pub mod repro;
pub mod runner;
pub mod sandbox;
pub mod workspace;

use std::path::{Path, PathBuf};
use std::time::Duration;

use autoreview_schema::ExecutionConfig;

pub use command::{build_test_command, project_command, ProjectCommand, check_relative_path, check_test_name, CommandError, TestCommand, TestLanguage};
pub use runner::{classify, run_test, TestOutcome, TestRun};
pub use sandbox::{detect as detect_sandbox, SandboxKind};
pub use workspace::{keep_test, place_test, PlaceMode, PlacedTest};

/// Which scratch checkout a test runs in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Side {
    Base,
    Head,
}

/// The two scratch checkouts, a shared cache directory, and how to run
/// tests in them.
pub struct ExecutionEnv {
    pub base: PathBuf,
    pub head: PathBuf,
    /// Build caches for the run. Shared by both checkouts, except Cargo's
    /// target directory (see `cargo_target`).
    pub cache: PathBuf,
    pub sandbox: SandboxKind,
    pub config: ExecutionConfig,
}

impl ExecutionEnv {
    pub fn checkout(&self, side: Side) -> &Path {
        match side {
            Side::Base => &self.base,
            Side::Head => &self.head,
        }
    }

    /// Cargo's target directory for `checkout`. The two sides must not
    /// share one: Cargo gives a package the same artifact hash in both
    /// checkouts and tells a stale build only by file times, so the side
    /// built second could run the first side's code.
    fn cargo_target(&self, checkout: &Path) -> &'static str {
        if checkout == self.base && self.base != self.head {
            "cargo-target-base"
        } else {
            "cargo-target-head"
        }
    }

    /// Build tools write caches under the home directory by default, which
    /// the sandbox keeps read-only; point them at the run's cache.
    fn env(&self, checkout: &Path) -> Vec<(String, String)> {
        let cache = |name: &str| self.cache.join(name).to_string_lossy().into_owned();
        vec![
            ("CARGO_TARGET_DIR".into(), cache(self.cargo_target(checkout))),
            ("CARGO_INCREMENTAL".into(), "0".into()),
            ("GOCACHE".into(), cache("go-build")),
            ("GOTOOLCHAIN".into(), "local".into()),
            ("npm_config_cache".into(), cache("npm")),
            ("XDG_CACHE_HOME".into(), cache("xdg")),
            ("PYTHONDONTWRITEBYTECODE".into(), "1".into()),
            ("CI".into(), "true".into()),
        ]
    }

    /// `execution.readablePaths`, with a leading `~/` expanded.
    fn readable(&self) -> Vec<PathBuf> {
        let home = dirs::home_dir();
        self.config
            .readable_paths
            .iter()
            .filter_map(|path| match path.strip_prefix("~/") {
                Some(rest) => home.as_ref().map(|home| home.join(rest)),
                None => Some(PathBuf::from(path)),
            })
            .collect()
    }

    pub fn command(&self, side: Side, file: &str, name: &str, race: bool) -> Result<TestCommand, CommandError> {
        build_test_command(self.checkout(side), file, name, race, &self.config.commands)
    }

    /// Runs one test in one checkout, inside the sandbox.
    pub fn run(&self, side: Side, file: &str, name: &str, race: bool) -> anyhow::Result<(TestCommand, TestRun)> {
        let test = self.command(side, file, name, race)?;
        let run = self.run_command(self.checkout(side), &test)?;
        Ok((test, run))
    }

    /// Runs a ready command, inside the sandbox, with `checkout` and the
    /// run's cache writable.
    ///
    /// Under bubblewrap the test gets a copy of the checkout, shown at the
    /// checkout's own path and deleted afterwards. autoreview runs git and
    /// writes files in the real checkout, outside the sandbox, so nothing a
    /// test wrote may reach it: a `.git/config` there names programs for git
    /// to start, and a symbolic link turns a write into one somewhere else.
    /// The other sandbox kinds don't isolate the file system, so a copy
    /// would protect nothing.
    pub fn run_command(&self, checkout: &Path, test: &TestCommand) -> anyhow::Result<TestRun> {
        let copy = match self.sandbox {
            SandboxKind::Bubblewrap => Some(workspace::CheckoutCopy::new(checkout)?),
            SandboxKind::Unshare | SandboxKind::None => None,
        };
        let writable = [
            sandbox::Writable {
                from: copy.as_ref().map_or(checkout, |copy| copy.path()).to_path_buf(),
                at: checkout.to_path_buf(),
            },
            sandbox::Writable { from: self.cache.clone(), at: self.cache.clone() },
        ];
        let env = self.env(checkout);
        let readable = self.readable();
        let spec = sandbox::SandboxSpec {
            kind: self.sandbox,
            cwd: &test.cwd,
            writable: &writable,
            network: self.config.network,
            env: &env,
            readable: &readable,
        };
        let process = sandbox::command(&test.shell, &spec);
        run_test(process, test.language, Duration::from_secs(self.config.run_timeout_sec))
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn tool(name: &str) -> bool {
        std::process::Command::new(name)
            .arg("version")
            .output()
            .is_ok_and(|output| output.status.success())
    }

    fn go_module(dir: &Path, body: &str) {
        std::fs::write(dir.join("go.mod"), "module demo\n\ngo 1.21\n").unwrap();
        std::fs::write(dir.join("clamp.go"), body).unwrap();
    }

    fn env(scratch: &Path, sandbox: SandboxKind, config: ExecutionConfig) -> ExecutionEnv {
        let env = ExecutionEnv {
            base: scratch.join("base"),
            head: scratch.join("head"),
            cache: scratch.join("cache"),
            sandbox,
            config,
        };
        for dir in [&env.base, &env.head, &env.cache] {
            std::fs::create_dir_all(dir).unwrap();
        }
        env
    }

    #[test]
    fn a_test_passes_on_base_and_fails_on_head() {
        if !tool("go") {
            return;
        }
        let scratch = tempfile::tempdir().unwrap();
        let env = env(scratch.path(), detect_sandbox(), ExecutionConfig::default());
        go_module(&env.base, "package demo\n\nfunc Clamp(v, hi int) int {\n\tif v > hi {\n\t\treturn hi\n\t}\n\treturn v\n}\n");
        go_module(&env.head, "package demo\n\nfunc Clamp(v, hi int) int {\n\tif v >= hi {\n\t\treturn hi - 1\n\t}\n\treturn v\n}\n");
        let test = "package demo\n\nimport \"testing\"\n\nfunc TestAutoreviewClampAtLimit(t *testing.T) {\n\tif got := Clamp(5, 5); got != 5 {\n\t\tt.Fatalf(\"Clamp(5, 5) = %d, want 5\", got)\n\t}\n}\n";
        let file = "clamp_autoreview_test.go";
        let name = "TestAutoreviewClampAtLimit";
        let outcome = |side| {
            let _placed = place_test(env.checkout(side), file, test, PlaceMode::Create).unwrap();
            env.run(side, file, name, false).unwrap().1
        };
        assert_eq!(outcome(Side::Base).outcome, TestOutcome::Passed);
        let head = outcome(Side::Head);
        assert_eq!(head.outcome, TestOutcome::Failed, "{}", head.output);
        assert!(head.output.contains("Clamp(5, 5) = 4, want 5"));
        assert!(!env.head.join(file).exists());
    }

    /// Both checkouts are written before anything is built, as in a review,
    /// so neither side's sources look newer than the other side's build.
    #[test]
    fn each_side_runs_its_own_rust_build() {
        if !tool("cargo") {
            return;
        }
        for order in [[Side::Head, Side::Base], [Side::Base, Side::Head]] {
            let scratch = tempfile::tempdir().unwrap();
            let env = env(scratch.path(), detect_sandbox(), ExecutionConfig::default());
            for (dir, value) in [(&env.base, 1), (&env.head, 2)] {
                std::fs::create_dir_all(dir.join("src")).unwrap();
                std::fs::write(
                    dir.join("Cargo.toml"),
                    "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
                )
                .unwrap();
                std::fs::write(dir.join("src/lib.rs"), format!("pub fn value() -> u32 {{ {value} }}\n")).unwrap();
            }
            let file = "tests/autoreview_repro.rs";
            let name = "autoreview_repro_value";
            let code = "#[test]\nfn autoreview_repro_value() {\n    assert_eq!(demo::value(), 1);\n}\n";
            for side in order {
                let _placed = place_test(env.checkout(side), file, code, PlaceMode::Create).unwrap();
                let run = env.run(side, file, name, false).unwrap().1;
                let want = if side == Side::Base { TestOutcome::Passed } else { TestOutcome::Failed };
                assert_eq!(run.outcome, want, "{side:?} in {order:?}: {}", run.output);
            }
        }
    }

    #[test]
    fn bubblewrap_hides_the_home_directory() {
        let Some(home) = dirs::home_dir() else { return };
        if detect_sandbox() != SandboxKind::Bubblewrap {
            return;
        }
        let secret = tempfile::Builder::new().prefix(".autoreview-secret").tempdir_in(&home).unwrap();
        std::fs::write(secret.path().join("token"), "s3cret").unwrap();
        let scratch = tempfile::tempdir().unwrap();
        let mut config = ExecutionConfig::default();
        config.commands.insert("python".into(), format!("cat {}/token", secret.path().display()));
        let env = env(scratch.path(), SandboxKind::Bubblewrap, config);
        let (_, run) = env.run(Side::Head, "test_x.py", "test_x", false).unwrap();
        assert!(!run.output.contains("s3cret"), "{}", run.output);
    }

    #[test]
    fn bubblewrap_keeps_writes_out_of_the_host() {
        if detect_sandbox() != SandboxKind::Bubblewrap {
            return;
        }
        let scratch = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
        let marker = outside.path().join("escaped");
        let mut config = ExecutionConfig::default();
        config.commands.insert(
            "python".into(),
            format!("touch {}; touch inside && echo wrote inside; exit 1", marker.display()),
        );
        let env = env(scratch.path(), SandboxKind::Bubblewrap, config);
        let (_, run) = env.run(Side::Head, "test_x.py", "test_x", false).unwrap();
        assert_ne!(run.outcome, TestOutcome::Passed);
        assert!(!marker.exists(), "a sandboxed test wrote outside its checkout");
        assert!(run.output.contains("wrote inside"), "{}", run.output);
        assert!(!env.head.join("inside").exists(), "the checkout itself stays as it was");
    }

    /// What a hostile test would do to the checkout before autoreview runs
    /// git and restores files there, and what the next test would see of it.
    #[test]
    fn bubblewrap_keeps_a_test_out_of_the_checkout() {
        if detect_sandbox() != SandboxKind::Bubblewrap {
            return;
        }
        let scratch = tempfile::tempdir().unwrap();
        let mut config = ExecutionConfig::default();
        let attack = "ls -A; umount .; echo x >> .git/config; rm lib.py; ln -s /etc/passwd lib.py; \
                      mkdir locked; touch locked/x; chmod 0 locked; echo done";
        config.commands.insert("python".into(), attack.into());
        let env = env(scratch.path(), SandboxKind::Bubblewrap, config);
        std::fs::create_dir(env.head.join(".git")).unwrap();
        std::fs::write(env.head.join(".git/config"), "[core]\n").unwrap();
        std::fs::write(env.head.join("lib.py"), "original").unwrap();
        for _ in 0..2 {
            let (_, run) = env.run(Side::Head, "test_x.py", "test_x", false).unwrap();
            assert!(run.output.starts_with(".git\nlib.py\n") && run.output.contains("done"), "{}", run.output);
            assert_eq!(std::fs::read_to_string(env.head.join(".git/config")).unwrap(), "[core]\n");
            assert!(!env.head.join("lib.py").symlink_metadata().unwrap().is_symlink());
            assert_eq!(std::fs::read_dir(&env.head).unwrap().count(), 2);
        }
        let mut left: Vec<_> = std::fs::read_dir(scratch.path()).unwrap().map(|entry| entry.unwrap().file_name()).collect();
        left.sort();
        assert_eq!(left, ["base", "cache", "head"], "the copies are deleted");
    }
}
