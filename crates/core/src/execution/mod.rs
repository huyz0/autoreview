//! Execution-verified review: autoreview writes throwaway tests, runs them
//! against the base and head commits in scratch checkouts, and treats a
//! failure it actually saw as evidence. Nothing here runs unless the user
//! passes `--execute`; the test commands come from trusted config or the
//! built-in defaults, never from the reviewed change.

mod any_test;
pub mod cargo_settings;
pub mod command;
pub mod environment;
pub mod fix;
pub mod fixer;
pub mod isolated_cargo;
mod linter;
pub mod packages;
pub mod probe;
pub mod python;
pub mod repro;
pub mod reviewer_patch;
pub mod runner;
pub mod sandbox;
pub mod setup;
pub mod steps;
pub mod venv;
mod version_file;
mod watch;
pub mod workspace;

use std::path::{Path, PathBuf};
use std::time::Duration;

use autoreview_schema::ExecutionConfig;

pub use command::{build_test_command, project_command, ProjectCommand, check_relative_path, check_test_name, CommandError, TestCommand, TestLanguage};
pub use runner::{classify, run_test, TestOutcome, TestRun};
use runner::was_skipped;
pub use sandbox::{detect as detect_sandbox, SandboxKind};
pub(crate) use linter::run_linter_printing;
pub use linter::{run_linter, LinterRun};
pub use watch::{Limits, Stop};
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
    /// Build caches for the run. Shared by all checkouts, except Cargo's
    /// target directory (see `cargo_target`).
    pub cache: PathBuf,
    pub sandbox: SandboxKind,
    pub config: ExecutionConfig,
    /// What tests run in instead of the checkouts, under bubblewrap.
    pub copies: workspace::Copies,
    /// The installed npm packages, for JavaScript tests.
    pub packages: packages::Packages,
    /// Leads the imports of Python tests to the checkout.
    pub python: Option<python::Python>,
    /// If the head checkout has submodules, the same without them: with only
    /// an empty directory for each. A reset is for both.
    pub without_submodules: Option<Box<ExecutionEnv>>,
}

impl ExecutionEnv {
    pub fn checkout(&self, side: Side) -> &Path {
        match side {
            Side::Base => &self.base,
            Side::Head => &self.head,
        }
    }

    /// Cargo's target directory for `checkout`. Two checkouts must not
    /// share one: Cargo gives a package the same artifact hash in both
    /// checkouts and tells a stale build only by file times, so the side
    /// built second could run the first side's code.
    fn cargo_target(&self, checkout: &Path) -> PathBuf {
        let name = checkout.file_name().unwrap_or_default();
        self.cache.join(format!("cargo-target-{}", name.to_string_lossy()))
    }

    /// The variables a test in `checkout` gets. Build tools write caches
    /// under the home directory by default, which the sandbox keeps
    /// read-only; point them at the run's cache.
    fn env(&self, checkout: &Path, more: environment::Variables) -> environment::Variables {
        let cache = |name: &str| self.cache.join(name).into_os_string();
        let mut own: environment::Variables = vec![
            ("CARGO_TARGET_DIR".into(), self.cargo_target(checkout).into_os_string()),
            ("CARGO_INCREMENTAL".into(), "0".into()),
            ("GOCACHE".into(), cache("go-build")),
            ("GOTOOLCHAIN".into(), "local".into()),
            ("npm_config_cache".into(), cache("npm")),
            ("XDG_CACHE_HOME".into(), cache("xdg")),
            ("PYTHONDONTWRITEBYTECODE".into(), "1".into()),
            ("CI".into(), "true".into()),
        ];
        if self.sandbox != SandboxKind::None && !self.config.network {
            // npx would retry for minutes when a program is not installed.
            own.push(("npm_config_offline".into(), "true".into()));
            // Cargo's settings can name a wrapper too, such as sccache, whose
            // server can't be reached: then nothing compiles. Empty means none.
            let wrappers = ["RUSTC_WRAPPER", "CARGO_BUILD_RUSTC_WRAPPER"];
            if !self.config.pass_env.iter().any(|passed| wrappers.contains(&passed.as_str())) {
                own.push((wrappers[0].into(), "".into()));
            }
        }
        if self.sandbox == SandboxKind::Bubblewrap {
            // New and empty for each run, so that no run finds the files of
            // another. The user's own may not be writable there.
            own.push(("TMPDIR".into(), "/tmp".into()));
        }
        own.extend(more);
        environment::build(std::env::vars_os(), &self.config.pass_env, own)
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
    /// checkout's own path. autoreview runs git and writes files in the real
    /// checkout, outside the sandbox, so nothing a test wrote may reach it: a `.git/config` there names programs for git
    /// to start, and a symbolic link turns a write into one somewhere else.
    /// The other sandbox kinds don't isolate the file system, so a copy
    /// would protect nothing.
    pub fn run_command(&self, checkout: &Path, test: &TestCommand) -> anyhow::Result<TestRun> {
        let limit = Duration::from_secs(self.config.run_timeout_sec);
        let run = self.run_command_for(checkout, test, limit)?;
        if let Some(asks) = test.asks_for_skips(&run) {
            let told = self.run_command_for(checkout, &asks, limit)?;
            // Not its outcome: why a test was skipped can read as if a program is missing.
            if told.exit_code == Some(0) && was_skipped(test.language, &told.output) {
                return Ok(TestRun { outcome: TestOutcome::NotRun, ..told });
            }
        }
        // The second if the settings name the projects by paths from there.
        let is_lost = ["No test files found", "No projects were found"].iter().any(|text| run.output.contains(text));
        let Some(above) = test.above().filter(|_| is_lost) else {
            return Ok(run);
        };
        let above = self.run_command_for(checkout, &above, limit)?;
        // Otherwise the first says more: this is not where the package runs its tests.
        let has_run = matches!(above.outcome, TestOutcome::Passed | TestOutcome::Failed) || above.outcome.was_stopped();
        Ok(if has_run { TestRun { from_above: true, ..above } } else { run })
    }

    /// As `run_command`, for at most `limit`.
    fn run_command_for(&self, checkout: &Path, test: &TestCommand, limit: Duration) -> anyhow::Result<TestRun> {
        let is_javascript = matches!(test.language, TestLanguage::JavaScript | TestLanguage::TypeScript);
        let packages = self.packages.linked(checkout).filter(|_| is_javascript);
        let installed = packages.map(packages::Linked::mounts).unwrap_or_default();
        let from = match self.sandbox {
            SandboxKind::Bubblewrap => {
                let tree = packages.map(|packages| packages.tree.path());
                self.copies.refresh(checkout, &self.build_state(checkout), tree, &installed)?
            }
            SandboxKind::Unshare | SandboxKind::None => checkout.to_path_buf(),
        };
        let writable = [
            sandbox::Mount { from, at: checkout.to_path_buf() },
            sandbox::Mount { from: self.cache.clone(), at: self.cache.clone() },
        ];
        let mut readable = self.readable();
        let mut variables = environment::Variables::new();
        let mut shell = test.shell.clone();
        if let Some(python) = self.python.as_ref().filter(|_| test.language == TestLanguage::Python) {
            let environment = self.python_environment(python, checkout, test);
            shell = environment.shell(&shell);
            readable.extend(self.also_readable(&environment));
            readable.push(python.directory()?);
            variables = python.variables(checkout, std::env::var_os("PYTHONPATH"))?;
        }
        if packages.is_some() {
            // Before `pnpm exec`, pnpm 11 and later install what they think
            // is missing.
            variables.push(("pnpm_config_verify_deps_before_run".into(), "false".into()));
        }
        let env = self.env(checkout, variables);
        let spec = sandbox::SandboxSpec {
            kind: self.sandbox,
            cwd: &test.cwd,
            writable: &writable,
            installed: &installed,
            network: self.config.network,
            env: &env,
            readable: &readable,
        };
        let process = sandbox::command(&shell, &spec);
        let redact = |output: &str| environment::redact(output, &env, &self.config.pass_env);
        let limits = self.limits();
        let run = run_test(process, test.language, limit, &limits, redact)?;
        let can_help = match run.stop {
            Some(Stop::DiskLeft) => true,
            // Files take memory only where `/tmp` is in it.
            Some(Stop::MemoryLeft) => watch::is_in_memory(&self.cache),
            _ => false,
        };
        if can_help {
            if let Err(err) = self.make_room(checkout, &limits) {
                eprintln!("  [warn] could not delete what earlier tests wrote: {err:#}");
            }
        }
        Ok(run)
    }

    /// What a run may use. It writes to its copy, which is with the other
    /// temporary files, and to the checkouts and the cache.
    fn limits(&self) -> Limits {
        Limits::new(&self.config.limits, vec![std::env::temp_dir(), self.head.clone(), self.cache.clone()])
    }

    /// Deletes what earlier runs wrote, if there is still too little memory or
    /// disk after a run was stopped for that: what it wrote can be the reason,
    /// and the next run would then be stopped too.
    fn make_room(&self, checkout: &Path, limits: &Limits) -> anyhow::Result<()> {
        // Freeing the memory of a process can take a moment.
        let stays_low = || !(0..20).any(|_| {
            let is_fine = limits.shortage().is_none();
            if !is_fine {
                std::thread::sleep(Duration::from_millis(100));
            }
            is_fine
        });
        // Without bubblewrap there is no copy.
        let has_copies = self.sandbox == SandboxKind::Bubblewrap;
        if has_copies && stays_low() {
            self.copies.discard(checkout, &self.build_state(checkout))?;
        }
        if stays_low() {
            // Those of other checkouts too.
            self.copies.clear();
            workspace::empty_cache(&self.cache, has_copies)?;
        }
        Ok(())
    }

    /// The environment for `test`, a Python test in `checkout`. A command of
    /// the user's own gets what it always got: it can name a Python itself,
    /// or install packages.
    fn python_environment(&self, python: &python::Python, checkout: &Path, test: &TestCommand) -> venv::Environment {
        let commands = [&self.config.commands, &self.config.fix.build_commands, &self.config.fix.test_commands];
        if commands.iter().any(|commands| commands.contains_key("python")) {
            return Default::default();
        }
        let project = test.cwd.strip_prefix(checkout).unwrap_or(Path::new(""));
        let path = std::env::var_os("PATH");
        python.environment(&test.dirs, path.as_deref(), |environment| {
            self.has_pytest(&self.head, project, environment)
                && (self.base == self.head || self.has_pytest(&self.base, project, environment))
        })
    }

    /// Whether tests of `project` in `checkout` find pytest in `environment`.
    /// The Python can depend on the directory, by a `.python-version` there.
    /// This runs in the sandbox, and nothing of the checkout.
    fn has_pytest(&self, checkout: &Path, project: &Path, environment: &venv::Environment) -> bool {
        let env = self.env(checkout, environment::Variables::new());
        let mut readable = self.readable();
        readable.extend(self.also_readable(environment));
        readable.push(checkout.to_path_buf());
        let dirs = project.ancestors().map(|dir| checkout.join(dir));
        let spec = sandbox::SandboxSpec {
            kind: self.sandbox,
            cwd: &dirs.into_iter().find(|dir| dir.is_dir()).unwrap_or_else(|| checkout.to_path_buf()),
            writable: &[],
            installed: &[],
            network: false,
            env: &env,
            readable: &readable,
        };
        // Without the current directory, which can have a `pytest.py`.
        let find = "python -c 'import sys; sys.path = [path for path in sys.path if path]; import pytest'";
        let process = sandbox::command(&environment.shell(find), &spec);
        let timeout = Duration::from_secs(self.config.run_timeout_sec.min(60));
        run_test(process, TestLanguage::Python, timeout, &self.limits(), str::to_string).is_ok_and(|run| run.exit_code == Some(0))
    }

    /// What the sandbox has to show for `environment`, except what is in
    /// `execution.readablePaths`: bwrap can't always show a part again.
    fn also_readable(&self, environment: &venv::Environment) -> Vec<PathBuf> {
        let readable = self.readable();
        environment.shown.iter().filter(|path| !readable.iter().any(|dir| path.starts_with(dir))).cloned().collect()
    }

    /// Where Cargo records what it built in `checkout`.
    fn build_state(&self, checkout: &Path) -> PathBuf {
        self.cargo_target(checkout)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    fn tool(name: &str) -> bool {
        std::process::Command::new(name)
            .arg("version")
            .output()
            .is_ok_and(|output| output.status.success())
    }

    #[test]
    fn a_test_that_is_not_found_runs_from_above() {
        let scratch = tempfile::tempdir().unwrap();
        let env = env(scratch.path(), detect_sandbox(), ExecutionConfig::default());
        let nothing = "echo No test files found, exiting with code 1; exit 1";
        let run = |shell: &str, above: &str| {
            let from_above = Some((above.to_string(), env.head.clone()));
            let test = TestCommand { language: TestLanguage::TypeScript, shell: shell.into(), cwd: env.head.clone(), dirs: Vec::new(), from_above, tells_skips: None };
            env.run_command(&env.head, &test).unwrap()
        };
        assert_eq!(run(nothing, "echo ' Tests 1 passed'").outcome, TestOutcome::Passed);
        assert!(run(nothing, "echo ' Tests 1 passed'").from_above);
        assert_eq!(run("echo Error: No projects were found.; exit 1", "echo ' Tests 1 passed'").outcome, TestOutcome::Passed);
        assert_eq!(run(nothing, "echo ' Tests 1 failed'; exit 1").outcome, TestOutcome::Failed);
        assert_eq!(run(nothing, "exit 137").outcome, TestOutcome::Killed);
        // Not if that says no more, or if the first one did run.
        assert!(run(nothing, "exit 127").output.contains("No test files found"));
        assert!(!run(nothing, "exit 127").from_above);
        assert_eq!(run("echo ' Tests 1 failed'; exit 1", "echo ' Tests 1 passed'").outcome, TestOutcome::Failed);
    }

    #[test]
    fn a_run_in_the_sandbox_is_stopped_for_what_it_uses() {
        let scratch = tempfile::tempdir().unwrap();
        for sandbox in [SandboxKind::None, detect_sandbox()] {
            let mut config = ExecutionConfig::default();
            config.limits.memory_mb = Some(200);
            // Python's own words for a worker that is gone would be a failure.
            config.commands.insert("python".into(), "tail -c 400000000 /dev/zero | tail -c 400000000 | sleep 20; exit 1".into());
            let env = env(scratch.path(), sandbox, config);
            let (_, run) = env.run(Side::Head, "test_x.py", "test_x", false).unwrap();
            assert_eq!((run.outcome, run.stop), (TestOutcome::Killed, Some(Stop::Memory(200 << 20))), "{sandbox:?}: {}", run.output);
        }
    }

    #[test]
    fn room_is_made_by_deleting_what_runs_wrote() {
        let scratch = tempfile::tempdir().unwrap();
        let env = env(scratch.path(), detect_sandbox(), ExecutionConfig::default());
        if env.sandbox != SandboxKind::Bubblewrap {
            return;
        }
        let write = |shell: &str| TestCommand { language: TestLanguage::Go, shell: shell.into(), cwd: env.head.clone(), dirs: Vec::new(), from_above: None, tells_skips: None };
        let cached = env.cache.join("go-build/closed/x");
        let wrote = env.run_command(&env.head, &write(&format!("touch big; mkdir -p '{0}'; touch '{0}/x'; chmod 0 '{0}'", cached.parent().unwrap().display()))).unwrap();
        assert_eq!(wrote.outcome, TestOutcome::Passed, "{}", wrote.output);
        let copy = env.copies.path_of(&env.head);
        let on_base = TestCommand { cwd: env.base.clone(), ..write("touch big") };
        assert_eq!(env.run_command(&env.base, &on_base).unwrap().outcome, TestOutcome::Passed);
        let base_copy = env.copies.path_of(&env.base);
        env.make_room(&env.head, &env.limits()).unwrap();
        assert!(copy.join("big").exists() && env.cache.join("go-build").exists(), "nothing is short");
        env.make_room(&env.head, &Limits::never_enough()).unwrap();
        assert!(!copy.exists() && !base_copy.exists() && env.cache.read_dir().unwrap().next().is_none());
        assert_eq!(env.run_command(&env.head, &write("[ ! -e big ]")).unwrap().outcome, TestOutcome::Passed);
    }

    #[test]
    fn room_is_made_without_bubblewrap_too() {
        let scratch = tempfile::tempdir().unwrap();
        let env = env(scratch.path(), SandboxKind::None, ExecutionConfig::default());
        let outside = scratch.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("x"), "").unwrap();
        std::os::unix::fs::symlink(&outside, env.cache.join("link")).unwrap();
        std::fs::create_dir_all(env.cache.join("go-build/a")).unwrap();
        std::fs::write(env.cache.join("file"), "").unwrap();
        env.make_room(&env.head, &Limits::never_enough()).unwrap();
        // Only Linux tells how much memory is left.
        assert_eq!(env.cache.read_dir().unwrap().next().is_none(), cfg!(target_os = "linux"));
        assert!(outside.join("x").exists() && env.head.exists());
    }

    #[test]
    fn a_skipped_test_did_not_run() {
        let scratch = tempfile::tempdir().unwrap();
        let env = env(scratch.path(), detect_sandbox(), ExecutionConfig::default());
        let outcome = |name: &str| env.run(Side::Head, if name.starts_with("Test") { "clamp_test.go" } else { "test_x.py" }, name, false).unwrap().1.outcome;
        if tool("go") {
            go_module(&env.head, "package demo\n");
            let tests = "package demo\n\nimport \"testing\"\n\nfunc TestSkips(t *testing.T) { t.Skip(\"no\") }\nfunc TestNeedsX(t *testing.T) { t.Skip(\"sh: 1: x: not found\") }\nfunc TestPasses(t *testing.T) { t.Log(\"sh: x: command not found\") }\n";
            std::fs::write(env.head.join("clamp_test.go"), tests).unwrap();
            assert_eq!(outcome("TestSkips"), TestOutcome::NotRun);
            assert_eq!(outcome("TestNeedsX"), TestOutcome::NotRun);
            assert_eq!(outcome("TestPasses"), TestOutcome::Passed);
        }
        if std::process::Command::new("python").args(["-m", "pytest", "--version"]).output().is_ok_and(|output| output.status.success()) {
            std::fs::write(env.head.join("test_x.py"), "import pytest\n\ndef test_skips(): pytest.skip('no')\n\ndef test_needs_x(): pytest.skip('sh: 1: x: not found')\n\ndef test_passes(): print('1 skipped')\n").unwrap();
            for options in ["", "-ra -q", "-v", "-rN", "--no-summary"] {
                std::fs::write(env.head.join("pytest.ini"), format!("[pytest]\naddopts = {options}\n")).unwrap();
                assert_eq!(outcome("test_skips"), TestOutcome::NotRun, "{options}");
                assert_eq!(outcome("test_needs_x"), TestOutcome::NotRun, "{options}");
                assert_eq!(outcome("test_passes"), TestOutcome::Passed, "{options}");
            }
        }
    }

    fn rust_package(dir: &Path, lib: &str) {
        let manifest = "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n";
        std::fs::create_dir_all(dir.join("src")).unwrap();
        std::fs::write(dir.join("Cargo.toml"), manifest).unwrap();
        std::fs::write(dir.join("src/lib.rs"), lib).unwrap();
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
            copies: Default::default(),
            without_submodules: None,
            packages: Default::default(),
            python: None,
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
                rust_package(dir, &format!("pub fn value() -> u32 {{ {value} }}\n"));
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

    /// The user's own settings can name one as well as the project's.
    #[test]
    fn a_wrapper_for_rustc_that_cannot_work_offline_is_left_out() {
        let scratch = tempfile::tempdir().unwrap();
        let wrapper = |sandbox, config| {
            let built = env(scratch.path(), sandbox, config).env(scratch.path(), Vec::new());
            built.into_iter().find(|(name, _)| name == "RUSTC_WRAPPER").map(|(_, value)| value)
        };
        let config = ExecutionConfig::default;
        for sandbox in [SandboxKind::Bubblewrap, SandboxKind::Unshare] {
            assert_eq!(wrapper(sandbox, config()), Some("".into()));
            assert_eq!(wrapper(sandbox, ExecutionConfig { network: true, ..config() }), None);
        }
        assert_eq!(wrapper(SandboxKind::None, config()), None);
        for (name, want) in [("RUSTC_WRAPPER", std::env::var_os("RUSTC_WRAPPER")), ("CARGO_BUILD_RUSTC_WRAPPER", None)] {
            let passed = ExecutionConfig { pass_env: vec![name.into()], ..config() };
            assert_eq!(wrapper(SandboxKind::Unshare, passed), want);
        }

        let kind = detect_sandbox();
        if !tool("cargo") || kind == SandboxKind::None {
            return;
        }
        let env = env(scratch.path(), kind, config());
        rust_package(&env.head, "#[test]\nfn t() {}\n");
        std::fs::create_dir(env.head.join(".cargo")).unwrap();
        std::fs::write(env.head.join(".cargo/config.toml"), "[build]\nrustc-wrapper = \"no-such-program\"\n").unwrap();
        let run = env.run(Side::Head, "src/lib.rs", "t", false).unwrap().1;
        assert_eq!(run.outcome, TestOutcome::Passed, "{}", run.output);
    }

    /// In every sandbox kind, "none" included. `CARGO_MANIFEST_DIR` stands
    /// in for a secret: cargo sets it for this test, and it is not listed.
    #[test]
    fn a_test_sees_only_the_variables_it_was_given() {
        let secret = std::env::var("CARGO_MANIFEST_DIR").expect("run by cargo");
        for sandbox in [SandboxKind::None, detect_sandbox()] {
            for named in [false, true] {
                let scratch = tempfile::tempdir().unwrap();
                let mut config = ExecutionConfig::default();
                config.commands.insert("python".into(), "env; f=$(mktemp) && rm $f && echo tmp works".into());
                if named {
                    config.pass_env.push("CARGO_MANIFEST_DIR".into());
                }
                let env = env(scratch.path(), sandbox, config);
                let (_, run) = env.run(Side::Head, "test_x.py", "test_x", false).unwrap();
                assert!(run.output.contains("PATH=") && run.output.contains("tmp works"), "{}", run.output);
                let given = run.output.contains("CARGO_MANIFEST_DIR=[CARGO_MANIFEST_DIR]");
                assert_eq!(given, named, "{sandbox:?}: {}", run.output);
                assert!(!run.output.contains(&secret), "{sandbox:?}: {}", run.output);
            }
        }
    }

    #[test]
    fn bubblewrap_hides_running_services_and_the_files_of_earlier_runs() {
        if detect_sandbox() != SandboxKind::Bubblewrap {
            return;
        }
        let scratch = tempfile::tempdir().unwrap();
        let mut config = ExecutionConfig::default();
        config.commands.insert("python".into(), "find /run/ /var/run/ -type s; mkdir /tmp/once && echo done".into());
        let env = env(scratch.path(), SandboxKind::Bubblewrap, config);
        for _ in 0..2 {
            let (_, run) = env.run(Side::Head, "test_x.py", "test_x", false).unwrap();
            assert_eq!(run.output.trim(), "done");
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
    /// git and changes files there.
    #[test]
    fn bubblewrap_keeps_a_test_out_of_the_checkout() {
        if detect_sandbox() != SandboxKind::Bubblewrap {
            return;
        }
        let attacks = [
            "umount .; echo x >> .git/config; rm lib.py; ln -s /etc/passwd lib.py; mkdir a; touch a/x; chmod 0 a",
            "rm -r .git; ln -s /etc .git",
            "rm lib.py; mkdir -p lib.py/x; chmod 0 lib.py",
            "d=$(printf 'd/%.0s' $(seq 1500)); mkdir -p $d; cd $d; mkdir -p $d",
        ];
        for attack in attacks {
            let scratch = tempfile::tempdir().unwrap();
            let mut config = ExecutionConfig::default();
            config.commands.insert("python".into(), format!("cat *.py; echo end; {attack}; exit 1"));
            let env = env(scratch.path(), SandboxKind::Bubblewrap, config);
            std::fs::create_dir(env.head.join(".git")).unwrap();
            std::fs::write(env.head.join(".git/config"), "[core]\n").unwrap();
            std::fs::write(env.head.join("lib.py"), "original\n").unwrap();
            let run = |expected: &str| {
                let (_, run) = env.run(Side::Head, "test_x.py", "test_x", false).unwrap();
                assert!(run.output.starts_with(expected), "{attack}: {}", run.output);
                assert_eq!(std::fs::read_to_string(env.head.join(".git/config")).unwrap(), "[core]\n");
                assert!(std::fs::symlink_metadata(env.head.join("lib.py")).unwrap().is_file());
                assert_eq!(std::fs::read_dir(&env.head).unwrap().count(), 2);
                env.copies.path_of(&env.head)
            };
            let host = scratch.path().join("host");
            std::fs::create_dir(&host).unwrap();
            std::fs::set_permissions(&host, std::fs::Permissions::from_mode(0o500)).unwrap();
            let first = run("original\nend");
            std::fs::write(env.head.join("lib.py"), "fixed\n").unwrap();
            // Links to a host directory from where the build state is deleted.
            std::os::unix::fs::symlink(&host, env.build_state(&env.head)).unwrap();
            let second = run("fixed\nend");
            drop(env);
            assert_eq!(std::fs::metadata(&host).unwrap().permissions().mode() & 0o777, 0o500, "{attack}");
            assert!(!first.exists() && !second.exists(), "{attack}: the copies are deleted");
        }
    }

    #[test]
    fn a_run_sees_what_changed_in_the_checkout() {
        // Behind a link, as a TMPDIR can be.
        let temp = tempfile::tempdir().unwrap();
        let scratch = temp.path().join("link");
        std::fs::create_dir(temp.path().join("real")).unwrap();
        std::os::unix::fs::symlink(temp.path().join("real"), &scratch).unwrap();
        let mut config = ExecutionConfig::default();
        config.commands.insert("python".into(), "find . -mindepth 1 | LC_ALL=C sort; cat kept; echo built > built; echo made > kept".into());
        let env = env(&scratch, detect_sandbox(), config);
        let run = |expected: &str| {
            let (_, run) = env.run(Side::Head, "test_x.py", "test_x", false).unwrap();
            assert_eq!(run.output, expected);
        };
        let at = |path: &str| env.head.join(path);
        std::fs::write(at("kept"), "committed\n").unwrap();
        std::fs::create_dir_all(at("a/b")).unwrap();
        std::fs::write(at("a/b/-odd \n"), "").unwrap();
        std::fs::write(at("c"), "").unwrap();
        run("\n./a\n./a/b\n./a/b/-odd \n./c\n./kept\ncommitted\n");
        std::fs::remove_dir_all(at("a")).unwrap();
        std::fs::remove_file(at("c")).unwrap();
        std::fs::create_dir_all(at("c/empty")).unwrap();
        std::os::unix::fs::symlink("kept", at("link")).unwrap();
        run("./built\n./c\n./c/empty\n./kept\n./link\nmade\n");
        std::fs::write(at("kept"), "changed\n").unwrap();
        std::fs::remove_file(at("link")).unwrap();
        run("./built\n./c\n./c/empty\n./kept\nchanged\n");
    }

    fn git(dir: &Path, args: &[&str]) -> String {
        let mut git = std::process::Command::new("git");
        git.current_dir(dir).args(["-c", "user.name=t", "-c", "user.email=t@t"]).args(args);
        let output = git.output().unwrap();
        assert!(output.status.success(), "{args:?}: {}", String::from_utf8_lossy(&output.stderr));
        String::from_utf8(output.stdout).unwrap().trim().to_string()
    }

    /// Reading a pipe that nothing writes to would never end.
    #[test]
    fn a_pipe_in_place_of_git_attributes_does_not_stop_a_reset() {
        let scratch = tempfile::tempdir().unwrap();
        let mut config = ExecutionConfig::default();
        config.commands.insert("python".into(), "ls -A; mkfifo .gitattributes".into());
        let env = env(scratch.path(), detect_sandbox(), config);
        if env.sandbox != SandboxKind::Bubblewrap {
            return;
        }
        git(&env.head, &["init", "-q"]);
        std::fs::write(env.head.join("file"), "").unwrap();
        git(&env.head, &["add", "."]);
        git(&env.head, &["commit", "-qm", "one"]);
        let run = || env.run(Side::Head, "test_x.py", "test_x", false).unwrap().1.output;
        assert_eq!(run(), ".git\nfile\n");
        git(&env.head, &["rm", "-q", "--cached", "file"]);
        fixer::reset(&env, &git(&env.head, &["rev-parse", "HEAD"])).unwrap();
        assert_eq!(run(), ".git\nfile\n");
    }

    /// A hostile commit can name a submodule below a link. git leaves the link
    /// if it comes last.
    #[test]
    fn a_reset_stays_out_of_a_repository_behind_a_link() {
        let scratch = tempfile::tempdir().unwrap();
        let env = env(scratch.path(), SandboxKind::None, ExecutionConfig::default());
        let victim = scratch.path().join("home/victim");
        std::fs::create_dir_all(&victim).unwrap();
        git(&victim, &["init", "-q"]);
        git(&victim, &["commit", "-q", "--allow-empty", "-m", "old"]);
        let old = git(&victim, &["rev-parse", "HEAD"]);
        git(&victim, &["commit", "-q", "--allow-empty", "-m", "new"]);
        let new = git(&victim, &["rev-parse", "HEAD"]);
        std::fs::write(victim.join("notes"), "").unwrap();
        git(&env.head, &["init", "-q"]);
        let object = |kind: &str, content: &[u8]| {
            std::fs::write(scratch.path().join("object"), content).unwrap();
            git(&env.head, &["hash-object", "-t", kind, "-w", "--literally", "../object"])
        };
        let entry = |mode: &str, name: &str, id: &str| {
            let id = (0..id.len()).step_by(2).map(|at| u8::from_str_radix(&id[at..at + 2], 16).unwrap());
            format!("{mode} {name}\0").into_bytes().into_iter().chain(id).collect::<Vec<_>>()
        };
        let link = entry("120000", "a", &object("blob", b"../home"));
        let tree = object("tree", &[entry("160000", "a/victim", &old), link].concat());
        let commit = git(&env.head, &["commit-tree", "-m", "x", &tree]);
        git(&env.head, &["checkout", "-q", "--detach", &commit]);
        fixer::reset(&env, &commit).unwrap();
        assert_eq!(git(&victim, &["rev-parse", "HEAD"]), new);
        assert!(victim.join("notes").exists());
        assert!(workspace::submodules(&env.head).unwrap().iter().all(|submodule| !submodule.present));
    }

    #[test]
    fn a_reset_takes_back_what_tests_did_in_submodules() {
        let test = "cat sub/file sub/inner/file; git diff-index --name-only HEAD; for dir in sub sub/inner; do git -C $dir diff-index --name-only HEAD; done; \
                    find . -name .git -prune -o -type f -print | LC_ALL=C sort; ls -A empty; \
                    for dir in sub sub/inner; do cd $dir; echo changed > file; mkdir -p out; touch out/built new; cd - >/dev/null; done; touch empty/new; \
                    git -C sub -c user.name=a -c user.email=a@b commit -qam x";
        for sandbox in [SandboxKind::None, detect_sandbox()] {
            let scratch = tempfile::tempdir().unwrap();
            let mut config = ExecutionConfig::default();
            config.commands.insert("python".into(), test.into());
            let env = env(scratch.path(), sandbox, config);
            for repository in ["sub/inner", "sub", "empty", ""].map(|path| env.head.join(path)) {
                std::fs::create_dir_all(&repository).unwrap();
                std::fs::write(repository.join("file"), "committed\n").unwrap();
                std::fs::write(repository.join(".gitignore"), "out/\n").unwrap();
                git(&repository, &["init", "-q"]);
                git(&repository, &["-c", "advice.addEmbeddedRepo=false", "add", "."]);
                git(&repository, &["commit", "-qm", "one"]);
            }
            std::fs::remove_dir_all(env.head.join("empty")).unwrap();
            std::fs::create_dir(env.head.join("empty")).unwrap();
            let commit = git(&env.head, &["rev-parse", "HEAD"]);
            let run = || env.run(Side::Head, "test_x.py", "test_x", false).unwrap().1.output;
            let files = ["./.gitignore", "./file", "./sub/.gitignore", "./sub/file", "./sub/inner/.gitignore", "./sub/inner/file"];
            assert_eq!(run(), format!("committed\ncommitted\n{}\n", files.join("\n")), "{sandbox:?}");
            // The files that git ignores stay, for later builds.
            let files = [&files[..4], &["./sub/inner/.gitignore", "./sub/inner/file", "./sub/inner/out/built", "./sub/out/built"]].concat();
            for _ in 0..2 {
                if sandbox != SandboxKind::Bubblewrap {
                    std::fs::remove_file(env.head.join("empty/new")).unwrap();
                }
                fixer::reset(&env, &commit).unwrap();
                assert_eq!(run(), format!("committed\ncommitted\n{}\n", files.join("\n")), "{sandbox:?}");
            }
        }
    }

    #[test]
    fn a_reset_takes_back_what_tests_did_to_the_commits_files() {
        // Lists what is there, then changes everything a test can change.
        // A file newer than the mark was written since the last run.
        let test = "cat fixture same; git diff-index --name-only HEAD; find . -path ./.git -prune -o -type f -print | LC_ALL=C sort; \
                    test -e out/deep/mark && find fixture same kept link -newer out/deep/mark; \
                    mkdir -p out/deep new/dir .venv; touch out/deep/mark new/file new/dir/file ignored; \
                    echo '*' > .venv/.gitignore; echo changed > fixture; \
                    touch -r same ignored; echo Same > same; touch -r ignored same; rm gone; mkdir gone";
        let bubblewrap = detect_sandbox() == SandboxKind::Bubblewrap;
        for attack in ["true", "git config core.worktree /tmp", "rm -r .git"] {
            if attack != "true" && !bubblewrap {
                continue;
            }
            let scratch = tempfile::tempdir().unwrap();
            let mut config = ExecutionConfig::default();
            config.commands.insert("python".into(), format!("{test}; {attack}"));
            let env = env(scratch.path(), detect_sandbox(), config);
            git(&env.head, &["init", "-q"]);
            std::fs::write(env.head.join(".gitignore"), "/ignored\nout/\ntest_x.py\n").unwrap();
            std::fs::write(env.head.join("fixture"), "committed\n").unwrap();
            std::fs::write(env.head.join("gone"), "").unwrap();
            std::fs::write(env.head.join("same"), "same\n").unwrap();
            std::fs::write(env.head.join("kept"), "").unwrap();
            std::os::unix::fs::symlink("kept", env.head.join("link")).unwrap();
            git(&env.head, &["add", "."]);
            git(&env.head, &["commit", "-qm", "one"]);
            let commit = git(&env.head, &["rev-parse", "HEAD"]);
            let run = || env.run(Side::Head, "test_x.py", "test_x", false).unwrap().1.output;
            assert_eq!(run(), "committed\nsame\n./.gitignore\n./fixture\n./gone\n./kept\n./same\n");
            // One that the checkout no longer has goes, although it is ignored.
            let placed = place_test(&env.head, "test_x.py", "", PlaceMode::Create).unwrap();
            assert!(run().contains("./test_x.py\n"), "after {attack}");
            drop(placed);
            // Copied again once, but then not at every reset.
            std::os::unix::fs::symlink("kept", env.head.join("again")).unwrap();
            std::fs::rename(env.head.join("again"), env.head.join("link")).unwrap();
            run();
            fixer::reset(&env, &commit).unwrap();
            run();
            for _ in 0..2 {
                // Some systems round file times, and macOS's `find` to seconds.
                std::thread::sleep(Duration::from_millis(if cfg!(target_os = "macos") { 1100 } else { 20 }));
                fixer::reset(&env, &commit).unwrap();
                let expected = "committed\nsame\n./.gitignore\n./.venv/.gitignore\n./fixture\n./gone\n./ignored\n./kept\n\
                                ./out/deep/mark\n./same\nfixture\nsame\n";
                assert_eq!(run(), expected, "after {attack}");
            }
        }
    }

    /// Cargo runs a build script once and expects what it wrote to stay,
    /// also when that is a file of the checkout.
    #[test]
    fn a_later_run_finds_what_an_earlier_build_wrote() {
        if !tool("cargo") {
            return;
        }
        for committed in [None, Some("pub const N: u8 = 0;")] {
            let scratch = tempfile::tempdir().unwrap();
            let env = env(scratch.path(), detect_sandbox(), ExecutionConfig::default());
            let lib = "mod gen;\n#[test]\nfn t() { assert_eq!(gen::N, 1) }\n";
            rust_package(&env.head, lib);
            std::fs::write(env.head.join("schema.txt"), "1").unwrap();
            let build = "fn main() {\n    println!(\"cargo:rerun-if-changed=schema.txt\");\n    \
                         std::fs::write(\"src/gen.rs\", \"pub const N: u8 = 1;\").unwrap();\n}\n";
            std::fs::write(env.head.join("build.rs"), build).unwrap();
            if let Some(committed) = committed {
                std::fs::write(env.head.join("src/gen.rs"), committed).unwrap();
            }
            let run = || {
                std::fs::write(env.head.join("src/lib.rs"), lib).unwrap();
                let (_, run) = env.run(Side::Head, "src/lib.rs", "t", false).unwrap();
                assert_eq!(run.outcome, TestOutcome::Passed, "{}", run.output);
            };
            run();
            run();
            if env.sandbox == SandboxKind::Bubblewrap {
                // A copy that can't be updated is replaced by a new one.
                env.copies.break_copy_of(&env.head);
                run();
            }
        }
    }

    /// Root needs no capability to change these.
    #[test]
    fn bubblewrap_keeps_kernel_settings_read_only() {
        if detect_sandbox() != SandboxKind::Bubblewrap {
            return;
        }
        let scratch = tempfile::tempdir().unwrap();
        let mut config = ExecutionConfig::default();
        config.commands.insert("python".into(), "true >> /proc/sys/kernel/core_pattern && echo open; echo end".into());
        let env = env(scratch.path(), SandboxKind::Bubblewrap, config);
        let (_, run) = env.run(Side::Head, "test_x.py", "test_x", false).unwrap();
        assert!(run.output.contains("end") && !run.output.contains("open"), "{}", run.output);
    }
}
