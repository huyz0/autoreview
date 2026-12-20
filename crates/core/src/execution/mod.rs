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
    /// Build caches shared by both checkouts, so the second build of the
    /// same crate or module is incremental.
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

    /// Build tools write caches under the home directory by default, which
    /// the sandbox keeps read-only; point them at the shared cache.
    fn env(&self) -> Vec<(String, String)> {
        let cache = |name: &str| self.cache.join(name).to_string_lossy().into_owned();
        vec![
            ("CARGO_TARGET_DIR".into(), cache("cargo-target")),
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
    /// shared cache writable.
    pub fn run_command(&self, checkout: &Path, test: &TestCommand) -> anyhow::Result<TestRun> {
        let writable = [checkout.to_path_buf(), self.cache.clone()];
        let env = self.env();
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
            format!("touch {}; touch inside; exit 1", marker.display()),
        );
        let env = env(scratch.path(), SandboxKind::Bubblewrap, config);
        let (_, run) = env.run(Side::Head, "test_x.py", "test_x", false).unwrap();
        assert_ne!(run.outcome, TestOutcome::Passed);
        assert!(!marker.exists(), "a sandboxed test wrote outside its checkout");
        assert!(env.head.join("inside").exists());
    }
}
