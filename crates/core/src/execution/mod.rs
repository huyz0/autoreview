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
    /// What tests run in instead of the checkouts, under bubblewrap.
    pub copies: workspace::Copies,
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
    /// checkout's own path. autoreview runs git and
    /// writes files in the real checkout, outside the sandbox, so nothing a
    /// test wrote may reach it: a `.git/config` there names programs for git
    /// to start, and a symbolic link turns a write into one somewhere else.
    /// The other sandbox kinds don't isolate the file system, so a copy
    /// would protect nothing.
    pub fn run_command(&self, checkout: &Path, test: &TestCommand) -> anyhow::Result<TestRun> {
        self.run_reading(checkout, test, self.readable())
    }

    /// Takes back what tests did to the files of `commit` in the copy of
    /// `checkout`, as `git reset` and `git clean` do in a checkout that
    /// tests ran in. Tests could change the copy's git config, so git gets
    /// the same sandbox as they do.
    fn reset_copy(&self, checkout: &Path, commit: &str) -> anyhow::Result<()> {
        if !self.copies.has(checkout) {
            return Ok(());
        }
        // The first command keeps the second from writing files again that
        // have not changed, which would make Cargo build them again.
        let shell = format!(
            "git update-index -q --refresh; git -c core.autocrlf=false reset -q --hard {commit} && git clean -q -f -d"
        );
        let command = TestCommand { language: TestLanguage::Go, shell, cwd: checkout.to_path_buf() };
        // The checkout borrows the objects of the user's repository.
        let mut readable = self.readable();
        let borrowed = std::fs::read_to_string(checkout.join(".git/objects/info/alternates")).unwrap_or_default();
        readable.extend(borrowed.lines().map(PathBuf::from));
        match self.run_reading(checkout, &command, readable) {
            Ok(run) if run.exit_code == Some(0) => Ok(()),
            _ => self.copies.start_over(checkout, &self.build_state(checkout)),
        }
    }

    /// Where Cargo records what it built in `checkout`.
    fn build_state(&self, checkout: &Path) -> PathBuf {
        self.cache.join(self.cargo_target(checkout))
    }

    fn run_reading(&self, checkout: &Path, test: &TestCommand, readable: Vec<PathBuf>) -> anyhow::Result<TestRun> {
        let from = match self.sandbox {
            SandboxKind::Bubblewrap => self.copies.refresh(checkout, &self.build_state(checkout))?,
            SandboxKind::Unshare | SandboxKind::None => checkout.to_path_buf(),
        };
        let writable = [
            sandbox::Writable { from, at: checkout.to_path_buf() },
            sandbox::Writable { from: self.cache.clone(), at: self.cache.clone() },
        ];
        let env = self.env(checkout);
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
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    fn tool(name: &str) -> bool {
        std::process::Command::new(name)
            .arg("version")
            .output()
            .is_ok_and(|output| output.status.success())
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
        let scratch = tempfile::tempdir().unwrap();
        let mut config = ExecutionConfig::default();
        config.commands.insert("python".into(), "find . -mindepth 1 | LC_ALL=C sort; cat kept; echo built > built; echo made > kept".into());
        let env = env(scratch.path(), detect_sandbox(), config);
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

    #[test]
    fn a_reset_takes_back_what_tests_did_to_the_commits_files() {
        let scratch = tempfile::tempdir().unwrap();
        let git = |dir: &Path, args: &[&str]| {
            let mut git = std::process::Command::new("git");
            git.current_dir(dir).args(["-c", "user.name=t", "-c", "user.email=t@t"]).args(args);
            let output = git.output().unwrap();
            assert!(output.status.success(), "{args:?}: {}", String::from_utf8_lossy(&output.stderr));
            String::from_utf8(output.stdout).unwrap().trim().to_string()
        };
        // Like a scratch checkout, which borrows the repository's objects.
        let home = dirs::home_dir().filter(|home| home.is_dir());
        let source = home.and_then(|home| tempfile::tempdir_in(home).ok()).unwrap_or_else(|| tempfile::tempdir().unwrap());
        git(source.path(), &["init", "-q"]);
        std::fs::write(source.path().join(".gitignore"), "ignored\n").unwrap();
        std::fs::write(source.path().join("fixture"), "committed\n").unwrap();
        std::fs::write(source.path().join("same"), "").unwrap();
        git(source.path(), &["add", "."]);
        git(source.path(), &["commit", "-qm", "one"]);
        for attack in ["true", "rm -r .git"] {
            let mut config = ExecutionConfig::default();
            let test = "cat fixture; ls; { stat -c %Y same || stat -f %m same; } > ignored.new 2>/dev/null; cat ignored; mv ignored.new ignored; \
                        echo changed > fixture; touch new";
            config.commands.insert("python".into(), format!("{test}; {attack}"));
            let dir = scratch.path().join(attack.replace(' ', "-"));
            std::fs::create_dir(&dir).unwrap();
            let env = env(&dir, detect_sandbox(), config);
            std::fs::remove_dir(&env.head).unwrap();
            let clone = ["clone", "-q", "--shared", source.path().to_str().unwrap(), env.head.to_str().unwrap()];
            git(&dir, &clone);
            let commit = git(&env.head, &["rev-parse", "HEAD"]);
            let run = || env.run(Side::Head, "test_x.py", "test_x", false).unwrap().1.output;
            let first = run();
            assert!(first.starts_with("committed\nfixture\nsame\n"), "{first}");
            if env.sandbox != SandboxKind::Bubblewrap && attack != "true" {
                continue;
            }
            std::thread::sleep(Duration::from_millis(1100));
            fixer::reset(&env, &commit).unwrap();
            let second = run();
            if attack == "true" {
                let time = second.strip_prefix("committed\nfixture\nignored\nsame\n").unwrap_or_else(|| panic!("{second}"));
                fixer::reset(&env, &commit).unwrap();
                assert_eq!(run().lines().last(), time.lines().last(), "an unchanged file is not written again");
            } else {
                assert!(second.starts_with("committed\nfixture\nsame\n"), "{second}");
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
