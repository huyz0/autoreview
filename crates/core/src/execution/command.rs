//! Test command templates. The template comes from trusted config or the
//! built-in defaults; the model supplies only a test file and a test name,
//! and both are checked against a strict character set before they reach a
//! shell, so a model (or a prompt-injected diff) can't append commands.

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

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
    fn manifests(self) -> &'static [&'static str] {
        match self {
            Self::Rust => &["Cargo.toml"],
            Self::Go => &["go.mod"],
            Self::Python => &["pyproject.toml", "setup.cfg", "setup.py", "pytest.ini", "tox.ini"],
            Self::JavaScript | Self::TypeScript => &["package.json"],
            Self::Java | Self::Kotlin => &["pom.xml", "build.gradle", "build.gradle.kts"],
        }
    }

    /// The built-in command, or `None` where no default is safe to guess.
    /// `project` is the directory the command will run in.
    fn default_template(self, project: &Path) -> Option<&'static str> {
        Some(match self {
            Self::Rust => "cargo test --offline --quiet {name}",
            Self::Go => "go test {dir} -count=1{race} -run '^{name}$'",
            Self::Python => "python -m pytest -q -p no:cacheprovider {file}::{name}",
            Self::JavaScript | Self::TypeScript => {
                if uses_jest(project) {
                    "npx --no-install jest {file} -t '{name}'"
                } else {
                    "npx --no-install vitest run {file} -t '{name}'"
                }
            }
            Self::Java | Self::Kotlin => return None,
        })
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
}

impl TestLanguage {
    /// The built-in fix-check command, or `None` where no default is safe.
    fn default_project_template(self, kind: ProjectCommand, project: &Path) -> Option<&'static str> {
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
                if uses_jest(project) {
                    "npx --no-install jest {dir}"
                } else {
                    "npx --no-install vitest run --dir {dir}"
                }
            }
            _ => return None,
        })
    }
}

/// Options that keep a built-in command for all of a project out of its
/// submodules, whose own tests may need what isn't installed. The other
/// commands stay in one package, or have no such option. The submodules are
/// relative to the project, and `dir` is what `{dir}` stands for.
fn leave_out(template: &str, submodules: &[&str], dir: &Path) -> String {
    let below = submodules.iter().filter_map(|path| Path::new(path).strip_prefix(dir).ok()?.to_str());
    let below: Vec<_> = below.filter(|path| !path.is_empty()).collect();
    if template.contains(" pytest ") {
        return submodules.iter().map(|path| format!(" --ignore='{path}'")).collect();
    }
    // One option, as Vitest 1 takes no more. It is relative to `--dir`.
    if template.contains(" vitest ") {
        return match below[..] {
            [] => String::new(),
            [path] => format!(" --exclude '{path}/**'"),
            _ => format!(" --exclude '{{{}}}/**'", below.join(",")),
        };
    }
    if template.contains(" compileall ") && !below.is_empty() {
        return format!(" -x '^[.]/({})/'", submodules.join("|").replace('.', "[.]"));
    }
    String::new()
}

/// Whether `path` stands for itself between single quotes, in a pattern too.
fn is_plain(path: &str) -> bool {
    check_relative_path(&path.replace(' ', "_")).is_ok()
}

/// The compile check or package tests for the project `file` is in, without
/// its `submodules` where that is possible. `Ok(None)` when the language has
/// no such command and config sets none.
pub fn project_command(
    checkout: &Path,
    file: &str,
    kind: ProjectCommand,
    overrides: &BTreeMap<String, String>,
    submodules: &[PathBuf],
) -> Result<Option<TestCommand>, CommandError> {
    check_relative_path(file)?;
    let language =
        TestLanguage::for_path(file).ok_or_else(|| CommandError::UnknownLanguage(file.to_string()))?;
    let file_path = Path::new(file);
    let project = project_dir(checkout, file_path, language);
    let cwd = checkout.join(&project);
    let relative = file_path.strip_prefix(&project).unwrap_or(file_path);
    let template = match overrides.get(language.key()) {
        Some(template) => template.clone(),
        None => match language.default_project_template(kind, &cwd) {
            Some(template) => {
                let inside = submodules.iter().filter_map(|path| path.strip_prefix(&project).ok()?.to_str());
                let named: Vec<_> = inside.filter(|path| is_plain(path)).collect();
                template.to_string() + &leave_out(template, &named, relative.parent().unwrap_or(Path::new("")))
            }
            None => return Ok(None),
        },
    };
    let dir = match relative.parent().map(|dir| dir.to_string_lossy().into_owned()) {
        Some(dir) if !dir.is_empty() => format!("./{dir}"),
        _ => ".".to_string(),
    };
    Ok(Some(TestCommand { language, shell: template.replace("{dir}", &dir), cwd }))
}

/// The test language for a source or test file, by extension.
pub fn language_for_path(path: &str) -> Option<TestLanguage> {
    TestLanguage::for_path(path)
}

fn uses_jest(project: &Path) -> bool {
    std::fs::read_to_string(project.join("package.json"))
        .is_ok_and(|manifest| manifest.contains("\"jest\"") && !manifest.contains("\"vitest\""))
}

/// One test, ready to run: the shell command and the directory to run it in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestCommand {
    pub language: TestLanguage,
    pub shell: String,
    /// Absolute: the checkout joined with the project directory.
    pub cwd: PathBuf,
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
    let project = project_dir(checkout, file_path, language);
    let cwd = checkout.join(&project);
    let template = match overrides.get(language.key()) {
        Some(template) => template.as_str(),
        None => language
            .default_template(&cwd)
            .ok_or(CommandError::NoCommand(language.key()))?,
    };
    let relative = file_path.strip_prefix(&project).unwrap_or(file_path);
    let relative_text = relative.to_string_lossy();
    let dir = match relative.parent().map(|dir| dir.to_string_lossy().into_owned()) {
        Some(dir) if !dir.is_empty() => format!("./{dir}"),
        _ => ".".to_string(),
    };
    let stem = relative
        .file_stem()
        .map(|stem| stem.to_string_lossy().into_owned())
        .unwrap_or_default();
    let shell = template
        .replace("{file}", &relative_text)
        .replace("{name}", name)
        .replace("{stem}", &stem)
        .replace("{dir}", &dir)
        .replace("{race}", if race { " -race" } else { "" });
    Ok(TestCommand { language, shell, cwd })
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let build = project_command(checkout.path(), file, ProjectCommand::Build, &none, &[]).unwrap().unwrap();
        assert_eq!(build.cwd, checkout.path().join("svc"));
        assert_eq!(build.shell, "go build -buildvcs=false -o /dev/null ./internal/cache");
        let vet = project_command(checkout.path(), file, ProjectCommand::Vet, &none, &[]).unwrap().unwrap();
        assert_eq!(vet.shell, "go vet ./internal/cache");
        let tests = project_command(checkout.path(), file, ProjectCommand::PackageTests, &none, &[]).unwrap().unwrap();
        assert_eq!(tests.shell, "go test ./internal/cache -count=1");
        let java = project_command(checkout.path(), "src/Main.java", ProjectCommand::Build, &none, &[]).unwrap();
        assert!(java.is_none());
        let custom = BTreeMap::from([("go".to_string(), "make vet DIR={dir}".to_string())]);
        let build = project_command(checkout.path(), file, ProjectCommand::Build, &custom, &[]).unwrap().unwrap();
        assert_eq!(build.shell, "make vet DIR=./internal/cache");
    }

    #[test]
    fn a_command_for_the_whole_project_leaves_out_its_submodules() {
        let checkout = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(checkout.path().join("app")).unwrap();
        for manifest in ["pyproject.toml", "package.json", "Cargo.toml"] {
            std::fs::write(checkout.path().join("app").join(manifest), "").unwrap();
        }
        let submodules = ["app/libs/a b.c", "elsewhere", "app/x", "app/$(id)", "app/it's"].map(PathBuf::from);
        let shell = |file: &str, kind| project_command(checkout.path(), file, kind, &BTreeMap::new(), &submodules).unwrap().unwrap().shell;
        for (file, options) in [("app/a.py", " . -x '^[.]/(libs/a b[.]c|x)/'"), ("app/libs/a.py", " ./libs -x '^[.]/(libs/a b[.]c|x)/'"), ("app/y/a.py", " ./y")] {
            let command = "python -m compileall -q --invalidation-mode checked-hash".to_string() + options;
            assert_eq!(shell(file, ProjectCommand::Build), command);
            let command = "python -m pytest -q -p no:cacheprovider --ignore='libs/a b.c' --ignore='x'";
            assert_eq!(shell(file, ProjectCommand::PackageTests), command);
        }
        for (file, options) in [("app/a.js", " . --exclude '{libs/a b.c,x}/**'"), ("app/libs/a.js", " ./libs --exclude 'a b.c/**'"), ("app/y/a.js", " ./y")] {
            let command = "npx --no-install vitest run --dir".to_string() + options;
            assert_eq!(shell(file, ProjectCommand::PackageTests), command);
        }
        assert_eq!(shell("app/a.rs", ProjectCommand::PackageTests), "cargo test --offline --quiet");
        let own = BTreeMap::from([("python".to_string(), "python -m pytest .".to_string())]);
        let command = project_command(checkout.path(), "app/a.py", ProjectCommand::PackageTests, &own, &submodules).unwrap().unwrap();
        assert_eq!(command.shell, "python -m pytest .");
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
}
