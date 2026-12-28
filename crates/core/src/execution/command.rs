//! Test command templates. The template comes from trusted config or the
//! built-in defaults; the model supplies only a test file and a test name,
//! and both are checked against a strict character set before they reach a
//! shell, so a model (or a prompt-injected diff) can't append commands.

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

use super::runner::{counts_passed, TestRun};

/// A language autoreview knows how to run one test for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TestLanguage {
    Rust,
    Go,
    Python,
    JavaScript,
    TypeScript,
    Java,
    Kotlin,
}

impl TestLanguage {
    pub fn for_path(path: &str) -> Option<Self> {
        let extension = Path::new(path).extension()?.to_str()?;
        Some(match extension {
            "rs" => Self::Rust,
            "go" => Self::Go,
            "py" => Self::Python,
            "js" | "jsx" | "mjs" | "cjs" => Self::JavaScript,
            "ts" | "tsx" | "mts" | "cts" => Self::TypeScript,
            "java" => Self::Java,
            "kt" => Self::Kotlin,
            _ => return None,
        })
    }

    /// The key under `execution.commands` in config.
    pub fn key(self) -> &'static str {
        match self {
            Self::Rust => "rust",
            Self::Go => "go",
            Self::Python => "python",
            Self::JavaScript => "javascript",
            Self::TypeScript => "typescript",
            Self::Java => "java",
            Self::Kotlin => "kotlin",
        }
    }

    /// Files that mark the directory a test command runs in.
    pub(super) fn manifests(self) -> &'static [&'static str] {
        match self {
            Self::Rust => &["Cargo.toml"],
            Self::Go => &["go.mod"],
            Self::Python => &["pyproject.toml", "setup.cfg", "setup.py", "pytest.ini", "tox.ini"],
            Self::JavaScript | Self::TypeScript => &["package.json"],
            Self::Java | Self::Kotlin => &["pom.xml", "build.gradle", "build.gradle.kts"],
        }
    }

    /// The built-in command, or `None` where no default is safe to guess.
    fn default_template(self, jest: bool) -> Option<&'static str> {
        Some(match self {
            Self::Rust => "cargo test --offline --quiet {name}",
            Self::Go => "go test {dir} -count=1{race} -run '^{name}$'",
            Self::Python => "python -m pytest -q -p no:cacheprovider {file}::{name}",
            Self::JavaScript | Self::TypeScript => {
                if jest {
                    "npx --no-install jest {file} -t '{name}'"
                } else {
                    "npx --no-install vitest run {file} -t '{name}'"
                }
            }
            Self::Java | Self::Kotlin => return None,
        })
    }

    /// As the built-in command, but it tells which tests were skipped. That
    /// takes options which make the output of a failed test harder to read.
    /// `None` where the built-in command tells it.
    fn skips_template(self) -> Option<&'static str> {
        match self {
            Self::Go => Some("go test {dir} -v -count=1{race} -run '^{name}$'"),
            // Without `-q`, which a project's own settings can have too.
            Self::Python => Some("python -m pytest -rpsxX -p no:cacheprovider {file}::{name}"),
            _ => None,
        }
    }
}

/// What a fix check runs for a project: a compile check, or the tests of
/// the package a file is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProjectCommand {
    Build,
    /// A second compile check, judged on its own: an old warning must not
    /// hide that the code no longer compiles.
    Vet,
    PackageTests,
    /// Builds all that a test needs and runs no test. With Go's race
    /// detector if `race`.
    Setup { race: bool },
}

impl TestLanguage {
    /// The built-in fix-check command, or `None` where no default is safe.
    fn default_project_template(self, kind: ProjectCommand, jest: bool) -> Option<&'static str> {
        Some(match (kind, self) {
            (ProjectCommand::Build, Self::Rust) => "cargo check --offline --quiet --all-targets",
            // Without the commit in the binary: the sandbox can hide the
            // repository that the checkout shares its objects with.
            (ProjectCommand::Build, Self::Go) => "go build -buildvcs=false -o /dev/null {dir}",
            (ProjectCommand::Vet, Self::Go) => "go vet {dir}",
            // Not by time and size, which a fix that is put back can share
            // with the code without it.
            (ProjectCommand::Build, Self::Python) => "python -m compileall -q --invalidation-mode checked-hash {dir}",
            (ProjectCommand::Build, Self::TypeScript) => "npx --no-install tsc --noEmit -p .",
            (ProjectCommand::PackageTests, Self::Rust) => "cargo test --offline --quiet",
            (ProjectCommand::PackageTests, Self::Go) => "go test {dir} -count=1",
            (ProjectCommand::PackageTests, Self::Python) => "python -m pytest -q -p no:cacheprovider",
            (ProjectCommand::PackageTests, Self::JavaScript | Self::TypeScript) => {
                if jest {
                    "npx --no-install jest {dir}"
                } else {
                    "npx --no-install vitest run --dir {dir}"
                }
            }
            (ProjectCommand::Setup { .. }, Self::Rust) => "cargo test --offline --quiet --color never --no-run",
            // `go test` builds nothing for a package without tests.
            (ProjectCommand::Setup { race: false }, Self::Go) => {
                "go build -buildvcs=false -o /dev/null {dir}; go test {dir} -run '^$' -exec true"
            }
            (ProjectCommand::Setup { race: true }, Self::Go) => {
                "go build -buildvcs=false -race -o /dev/null {dir}; go test {dir} -race -run '^$' -exec true"
            }
            _ => return None,
        })
    }
}

/// The compile check or package tests for the project `file` is in.
/// `Ok(None)` when the language has no such command and config sets none.
pub fn project_command(
    checkout: &Path,
    file: &str,
    kind: ProjectCommand,
    overrides: &BTreeMap<String, String>,
) -> Result<Option<TestCommand>, CommandError> {
    check_relative_path(file)?;
    let language =
        TestLanguage::for_path(file).ok_or_else(|| CommandError::UnknownLanguage(file.to_string()))?;
    let file_path = Path::new(file);
    let own = overrides.contains_key(language.key());
    let package = project_dir(checkout, file_path, language);
    let jest = jest_dir(checkout, &package, language).filter(|_| !own && kind == ProjectCommand::PackageTests);
    let uses_jest = jest.is_some();
    let project = jest.unwrap_or(package);
    let cwd = checkout.join(&project);
    let template = match overrides.get(language.key()) {
        Some(template) => template.as_str(),
        None => match language.default_project_template(kind, uses_jest) {
            Some(template) => template,
            None => return Ok(None),
        },
    };
    let relative = file_path.strip_prefix(&project).unwrap_or(file_path);
    let dir = match relative.parent().map(|dir| dir.to_string_lossy().into_owned()) {
        Some(dir) if !dir.is_empty() => format!("./{dir}"),
        _ => ".".to_string(),
    };
    let shell = template.replace("{dir}", &dir);
    // The project's comes first: this runs all its tests.
    let dirs = vec![project, file_path.parent().unwrap_or(file_path).to_path_buf()];
    Ok(Some(TestCommand { language, shell, cwd, dirs, from_above: None, tells_skips: None }))
}

/// The test language for a source or test file, by extension.
pub fn language_for_path(path: &str) -> Option<TestLanguage> {
    TestLanguage::for_path(path)
}

/// The directory to run Jest in for the tests of `package`, if they use Jest and
/// not Vitest: the nearest one, from `package` to the checkout's root, whose
/// package.json names one of the two, or that has settings of one. In a monorepo
/// that is often the root.
fn jest_dir(checkout: &Path, package: &Path, language: TestLanguage) -> Option<PathBuf> {
    if !matches!(language, TestLanguage::JavaScript | TestLanguage::TypeScript) {
        return None;
    }
    let of = |dir: &Path| {
        let manifest = std::fs::read_to_string(checkout.join(dir).join("package.json")).unwrap_or_default();
        let names = |program: &str| manifest.contains(&format!("\"{program}\""));
        // What package.json names comes first.
        match (names("vitest"), names("jest")) {
            (true, _) => Some(false),
            (_, true) => Some(true),
            _ if has_settings(checkout, dir, &["vitest.config", "vitest.workspace"]) => Some(false),
            _ => has_settings(checkout, dir, &["jest.config"]).then_some(true),
        }
    };
    let (dir, is_jest) = package.ancestors().find_map(|dir| Some((dir, of(dir)?)))?;
    is_jest.then(|| dir.to_path_buf())
}

/// Whether `dir` has a settings file with one of `names`.
fn has_settings(checkout: &Path, dir: &Path, names: &[&str]) -> bool {
    const ENDINGS: &[&str] = &["ts", "mts", "cts", "js", "mjs", "cjs", "json"];
    names.iter().any(|name| ENDINGS.iter().any(|ending| checkout.join(dir).join(format!("{name}.{ending}")).is_file()))
}

/// The nearest directory above `package` with settings of Vitest. Vitest finds
/// them from `package` too, but takes the paths in them, such as `root`, from
/// the directory that it runs in.
fn vitest_settings_above(checkout: &Path, package: &Path) -> Option<PathBuf> {
    let has = |dir: &Path| has_settings(checkout, dir, &["vitest.config", "vite.config", "vitest.workspace"]);
    (!has(package)).then(|| package.ancestors().skip(1).find(|dir| has(dir)))?.map(Path::to_path_buf)
}

/// One test, ready to run: the shell command and the directory to run it in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestCommand {
    pub language: TestLanguage,
    pub shell: String,
    /// Absolute: the checkout joined with the project directory.
    pub cwd: PathBuf,
    /// Where to look for an environment, relative to the checkout: from the
    /// directory of the test, which unlike `cwd` is the same in the base and
    /// the head. For a command that is for a whole project, from the project's
    /// and then from that of the changed file.
    pub dirs: Vec<PathBuf>,
    /// The same test from a directory above, as `shell` and `cwd`, if the
    /// command finds no test file.
    pub from_above: Option<(String, PathBuf)>,
    /// The same test, as `shell`, with an output that tells if it was
    /// skipped, where that of `shell` can hide it.
    pub tells_skips: Option<String>,
}

impl TestCommand {
    /// The command to type in the root of `checkout`.
    pub fn shown(&self, checkout: &Path) -> String {
        let dir = self.cwd.strip_prefix(checkout).unwrap_or(&self.cwd);
        if dir.as_os_str().is_empty() {
            self.shell.clone()
        } else {
            format!("(cd {} && {})", dir.display(), self.shell)
        }
    }

    /// `self` as it runs from the directory above.
    pub(super) fn above(&self) -> Option<Self> {
        let (shell, cwd) = self.from_above.clone()?;
        Some(Self { shell, cwd, from_above: None, ..self.clone() })
    }

    /// The command to run after `run`, as it succeeded but may have been skipped.
    pub fn asks_for_skips(&self, run: &TestRun) -> Option<Self> {
        let shell = self.tells_skips.clone()?;
        (run.exit_code == Some(0) && !counts_passed(self.language, &run.output)).then(|| Self { shell, tells_skips: None, ..self.clone() })
    }

    /// The command that `run` is the result of.
    pub(super) fn that_ran(self, run: &TestRun) -> Self {
        self.above().filter(|_| run.from_above).unwrap_or(self)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommandError {
    UnsafePath(String),
    UnsafeName(String),
    UnknownLanguage(String),
    NoCommand(&'static str),
}

impl std::fmt::Display for CommandError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsafePath(path) => write!(f, "test file path '{path}' is not a plain relative path"),
            Self::UnsafeName(name) => write!(f, "test name '{name}' has characters outside [A-Za-z0-9_.:/-]"),
            Self::UnknownLanguage(path) => write!(f, "no test language for '{path}'"),
            Self::NoCommand(language) => {
                write!(f, "no test command for {language}; set execution.commands.{language}")
            }
        }
    }
}

impl std::error::Error for CommandError {}

/// Says that `language` has no command.
pub(super) fn no_command(language: TestLanguage) -> String {
    CommandError::NoCommand(language.key()).to_string()
}

/// A path inside the checkout: relative, no `..`, and only characters that
/// need no shell quoting.
pub fn check_relative_path(path: &str) -> Result<(), CommandError> {
    let plain = !path.is_empty()
        && path.len() <= 240
        && path
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/'))
        && Path::new(path)
            .components()
            .all(|component| matches!(component, Component::Normal(_)));
    if plain {
        Ok(())
    } else {
        Err(CommandError::UnsafePath(path.to_string()))
    }
}

/// A test name: identifiers joined by `::`, `.` or `/`.
pub fn check_test_name(name: &str) -> Result<(), CommandError> {
    let plain = !name.is_empty()
        && name.len() <= 200
        && !name.starts_with('-')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':' | '/'));
    if plain {
        Ok(())
    } else {
        Err(CommandError::UnsafeName(name.to_string()))
    }
}

/// The nearest directory at or above `file`'s directory, inside the
/// checkout, that holds one of the language's manifests; the checkout root
/// when none does. Returned relative to the checkout.
fn project_dir(checkout: &Path, file: &Path, language: TestLanguage) -> PathBuf {
    let mut dir = file.parent().map(Path::to_path_buf).unwrap_or_default();
    loop {
        if language
            .manifests()
            .iter()
            .any(|manifest| checkout.join(&dir).join(manifest).is_file())
        {
            return dir;
        }
        if !dir.pop() {
            return PathBuf::new();
        }
    }
}

/// Fills in the template for `file` and `name`. `overrides` are the
/// trusted `execution.commands` entries. `race` turns on Go's race
/// detector where the template has a `{race}` placeholder (the built-in Go
/// one does); a template without it runs as written.
pub fn build_test_command(
    checkout: &Path,
    file: &str,
    name: &str,
    race: bool,
    overrides: &BTreeMap<String, String>,
) -> Result<TestCommand, CommandError> {
    check_relative_path(file)?;
    check_test_name(name)?;
    let language =
        TestLanguage::for_path(file).ok_or_else(|| CommandError::UnknownLanguage(file.to_string()))?;
    let file_path = Path::new(file);
    let own = overrides.get(language.key()).map(String::as_str);
    let package = project_dir(checkout, file_path, language);
    let jest = jest_dir(checkout, &package, language).filter(|_| own.is_none());
    let template = own
        .or_else(|| language.default_template(jest.is_some()))
        .ok_or(CommandError::NoCommand(language.key()))?;
    let is_vitest = own.is_none() && template.contains(" vitest ");
    let above = is_vitest.then(|| vitest_settings_above(checkout, &package)).flatten();
    let project = jest.unwrap_or(package);
    let fill = |template: &str, dir: &Path| fill_in(template, file_path.strip_prefix(dir).unwrap_or(file_path), name, race);
    let shell = |dir: &Path| fill(template, dir);
    let tells_skips = language.skips_template().filter(|_| own.is_none()).map(|template| fill(template, &project));
    Ok(TestCommand {
        language,
        shell: shell(&project),
        cwd: checkout.join(&project),
        dirs: vec![file_path.parent().unwrap_or(file_path).to_path_buf()],
        from_above: above.map(|dir| (shell(&dir), checkout.join(&dir))),
        tells_skips,
    })
}

/// `template` for the test `name` in the file `relative` to where it runs.
fn fill_in(template: &str, relative: &Path, name: &str, race: bool) -> String {
    let relative_text = relative.to_string_lossy();
    let dir = match relative.parent().map(|dir| dir.to_string_lossy().into_owned()) {
        Some(dir) if !dir.is_empty() => format!("./{dir}"),
        _ => ".".to_string(),
    };
    let stem = relative
        .file_stem()
        .map(|stem| stem.to_string_lossy().into_owned())
        .unwrap_or_default();
    template
        .replace("{file}", &relative_text)
        .replace("{name}", name)
        .replace("{stem}", &stem)
        .replace("{dir}", &dir)
        .replace("{race}", if race { " -race" } else { "" })
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::runner::TestOutcome;

    #[test]
    fn rejects_paths_that_leave_the_checkout_or_need_quoting() {
        for path in ["../x_test.go", "/etc/passwd", "a/../../b.py", "a b.py", "x.py;rm -rf ~", "$(id).rs", ""] {
            assert!(check_relative_path(path).is_err(), "{path}");
        }
        assert!(check_relative_path("crates/core/tests/autoreview_repro.rs").is_ok());
    }

    #[test]
    fn rejects_names_that_could_inject() {
        for name in ["a b", "x;id", "x' || id #", "$(id)", "-rf", "a\nb", ""] {
            assert!(check_test_name(name).is_err(), "{name:?}");
        }
        assert!(check_test_name("TestParse/empty_input").is_ok());
        assert!(check_test_name("TestCache::test_eviction").is_ok());
    }

    #[test]
    fn the_environment_is_looked_for_where_the_tests_are() {
        let checkout = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(checkout.path().join("svc/docs")).unwrap();
        std::fs::write(checkout.path().join("svc/pyproject.toml"), "").unwrap();
        let test = build_test_command(checkout.path(), "svc/docs/test_x.py", "x", false, &BTreeMap::new()).unwrap();
        assert_eq!(test.dirs, [Path::new("svc/docs")]);
        for kind in [ProjectCommand::Build, ProjectCommand::PackageTests] {
            let all = project_command(checkout.path(), "svc/docs/conf.py", kind, &BTreeMap::new()).unwrap().unwrap();
            assert_eq!(all.dirs, [Path::new("svc"), Path::new("svc/docs")]);
        }
    }

    #[test]
    fn a_go_setup_builds_what_a_race_test_needs() {
        let setup = |race| project_command(Path::new("/x"), "a/b.go", ProjectCommand::Setup { race }, &BTreeMap::new()).unwrap().unwrap().shell;
        assert_eq!(setup(true).matches(" -race ").count(), 2);
        assert_eq!(setup(true).replace(" -race", ""), setup(false));
    }

    #[test]
    fn go_runs_in_the_module_directory() {
        let checkout = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(checkout.path().join("svc/internal/cache")).unwrap();
        std::fs::write(checkout.path().join("svc/go.mod"), "module svc\n").unwrap();
        let command = build_test_command(
            checkout.path(),
            "svc/internal/cache/lru_autoreview_test.go",
            "TestAutoreviewEviction",
            false,
            &BTreeMap::new(),
        )
        .unwrap();
        assert_eq!(command.cwd, checkout.path().join("svc"));
        assert_eq!(command.shell, "go test ./internal/cache -count=1 -run '^TestAutoreviewEviction$'");
        let raced = build_test_command(
            checkout.path(),
            "svc/internal/cache/lru_autoreview_test.go",
            "TestAutoreviewEviction",
            true,
            &BTreeMap::new(),
        )
        .unwrap();
        assert_eq!(raced.shell, "go test ./internal/cache -count=1 -race -run '^TestAutoreviewEviction$'");
    }

    #[test]
    fn config_overrides_the_default() {
        let checkout = tempfile::tempdir().unwrap();
        std::fs::write(checkout.path().join("Cargo.toml"), "[package]\n").unwrap();
        let overrides = BTreeMap::from([(
            "rust".to_string(),
            "cargo nextest run --test {stem} {name}".to_string(),
        )]);
        let command =
            build_test_command(checkout.path(), "tests/repro.rs", "repro_overflow", false, &overrides).unwrap();
        assert_eq!(command.shell, "cargo nextest run --test repro repro_overflow");
        assert_eq!(command.cwd, checkout.path().join(""));
    }

    #[test]
    fn fix_checks_build_and_test_the_go_package() {
        let checkout = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(checkout.path().join("svc/internal/cache")).unwrap();
        std::fs::write(checkout.path().join("svc/go.mod"), "module svc\n").unwrap();
        let file = "svc/internal/cache/lru.go";
        let none = BTreeMap::new();
        let build = project_command(checkout.path(), file, ProjectCommand::Build, &none).unwrap().unwrap();
        assert_eq!(build.cwd, checkout.path().join("svc"));
        assert_eq!(build.shell, "go build -buildvcs=false -o /dev/null ./internal/cache");
        let vet = project_command(checkout.path(), file, ProjectCommand::Vet, &none).unwrap().unwrap();
        assert_eq!(vet.shell, "go vet ./internal/cache");
        let tests = project_command(checkout.path(), file, ProjectCommand::PackageTests, &none).unwrap().unwrap();
        assert_eq!(tests.shell, "go test ./internal/cache -count=1");
        let java = project_command(checkout.path(), "src/Main.java", ProjectCommand::Build, &none).unwrap();
        assert!(java.is_none());
        let custom = BTreeMap::from([("go".to_string(), "make vet DIR={dir}".to_string())]);
        let build = project_command(checkout.path(), file, ProjectCommand::Build, &custom).unwrap().unwrap();
        assert_eq!(build.shell, "make vet DIR=./internal/cache");
    }

    #[test]
    fn java_needs_a_configured_command() {
        let checkout = tempfile::tempdir().unwrap();
        let error = build_test_command(checkout.path(), "src/test/java/FooTest.java", "FooTest", false, &BTreeMap::new())
            .unwrap_err();
        assert_eq!(error, CommandError::NoCommand("java"));
    }

    #[test]
    fn javascript_picks_jest_only_when_vitest_is_absent() {
        let checkout = tempfile::tempdir().unwrap();
        std::fs::write(checkout.path().join("package.json"), r#"{"devDependencies":{"jest":"29"}}"#).unwrap();
        let command = build_test_command(checkout.path(), "src/a.test.ts", "parses", false, &BTreeMap::new()).unwrap();
        assert!(command.shell.starts_with("npx --no-install jest src/a.test.ts"));
    }

    #[test]
    fn a_package_takes_the_test_runner_from_above() {
        let checkout = tempfile::tempdir().unwrap();
        let write = |file: &str, text: &str| {
            let path = checkout.path().join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        };
        let none = BTreeMap::new();
        let command = |file: &str| build_test_command(checkout.path(), file, "x", false, &none).unwrap();
        write("packages/a/package.json", r#"{"devDependencies":{"@jest/globals":"30"}}"#);
        write("packages/b/package.json", r#"{"devDependencies":{"vitest":"4"}}"#);
        write("package.json", r#"{"devDependencies":{"jest":"30"}}"#);
        let a = command("packages/a/src/a.test.ts");
        assert_eq!((a.shell.as_str(), a.cwd), ("npx --no-install jest packages/a/src/a.test.ts -t 'x'", checkout.path().join("")));
        let all = project_command(checkout.path(), "packages/a/src/a.ts", ProjectCommand::PackageTests, &none).unwrap().unwrap();
        assert_eq!((all.shell.as_str(), all.cwd), ("npx --no-install jest ./packages/a/src", checkout.path().join("")));
        let build = project_command(checkout.path(), "packages/a/src/a.ts", ProjectCommand::Build, &none).unwrap().unwrap();
        assert_eq!(build.cwd, checkout.path().join("packages/a"));
        // Settings on the way there say where the package runs it.
        write("packages/a/jest.config.js", "");
        let a = command("packages/a/src/a.test.ts");
        assert_eq!(a.shown(checkout.path()), "(cd packages/a && npx --no-install jest src/a.test.ts -t 'x')");
        // Of Vitest, here from a package that the settings load.
        write("packages/c/package.json", r#"{"scripts":{"test":"vitest run"}}"#);
        write("packages/c/vitest.config.ts", "");
        assert!(command("packages/c/src/c.test.ts").shell.starts_with("npx --no-install vitest run src/c.test.ts"));
        // The nearer one counts, and an own command runs where it always did.
        let b = command("packages/b/src/b.test.ts");
        assert_eq!((b.shell.as_str(), b.cwd), ("npx --no-install vitest run src/b.test.ts -t 'x'", checkout.path().join("packages/b")));
        assert_eq!(b.from_above, None);
        let own = BTreeMap::from([("typescript".to_string(), "run {file}".to_string())]);
        let own = build_test_command(checkout.path(), "packages/a/src/a.test.ts", "x", false, &own).unwrap();
        assert_eq!((own.shell.as_str(), own.cwd, own.from_above), ("run src/a.test.ts", checkout.path().join("packages/a"), None));
        // Settings above are for a second try, unless the package has its own.
        write("vite.config.ts", "");
        let above = ("npx --no-install vitest run packages/b/src/b.test.ts -t 'x'".to_string(), checkout.path().join(""));
        let b = command("packages/b/src/b.test.ts");
        assert_eq!(b.from_above, Some(above.clone()));
        let run = |from_above| TestRun { outcome: TestOutcome::Passed, exit_code: Some(0), output: String::new(), wall_ms: 1, from_above, stop: None };
        assert_eq!(b.clone().that_ran(&run(false)), b);
        assert_eq!(b.that_ran(&run(true)).shown(checkout.path()), above.0);
        write("packages/b/vitest.config.mts", "");
        assert_eq!(command("packages/b/src/b.test.ts").from_above, None);
    }
}
