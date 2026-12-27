use autoreview_langsupport::{language_for_path, Language};
use globset::{Glob, GlobSetBuilder};
use std::collections::HashMap;
use std::path::Path;
use std::process::Command;

#[derive(Debug, Clone)]
pub struct FileChange {
    pub path: String,
    pub old_path: Option<String>,
    pub additions: u32,
    pub deletions: u32,
}

#[derive(Debug, Clone)]
pub struct DiffFacts {
    pub repo_root: String,
    pub base_ref: String,
    pub head_ref: String,
    pub files: Vec<FileChange>,
    pub languages: HashMap<String, u32>,
    pub sensitive_path_hit: bool,
    pub sensitive_paths: Vec<String>,
    pub dependency_change: bool,
    pub ci_or_infra_change: bool,
    pub tests_touched: bool,
    pub source_touched_without_tests: bool,
    pub added_branch_keywords: u32,
}

const DEPENDENCY_MANIFESTS: &[&str] = &[
    "package.json",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "go.mod",
    "go.sum",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "Cargo.toml",
    "Cargo.lock",
    "requirements.txt",
    "pyproject.toml",
];

const CI_INFRA_GLOBS: &[&str] = &[
    ".github/workflows/**",
    "**/Dockerfile",
    "**/*.tf",
    ".gitlab-ci.yml",
];

pub(crate) fn is_ci_or_infra_path(path: &str) -> bool {
    build_globset(CI_INFRA_GLOBS).is_match(path)
}

/// Lockfiles and generated output change in bulk without anyone writing
/// them, so their lines say nothing about how much review a diff needs.
pub(crate) fn is_machine_written(path: &str) -> bool {
    autoreview_langsupport::is_lockfile(path) || autoreview_langsupport::is_generated_path(path)
}

/// Hand-written program source, as opposed to config, docs, lockfiles or
/// generated code. Only these count toward "source changed without tests".
pub(crate) fn is_source_path(path: &str) -> bool {
    !is_machine_written(path)
        && (extension_language(path).is_some() || language_for_path(Path::new(path)).is_some())
}

pub(crate) fn is_test_path(path: &str) -> bool {
    let lower = path.to_lowercase();
    lower.contains("/test/")
        || lower.contains("/tests/")
        || lower.starts_with("test/")
        || lower.starts_with("tests/")
        || lower.ends_with("_test.go")
        || lower.ends_with("_test.py")
        || is_web_test(&lower)
        || path.ends_with("Test.java")
        || path.ends_with("Test.kt")
}

/// Whether `path` is source code of a test by its name or folder, not
/// other data that tests read, such as snapshots. Knows all names that
/// `is_test_path` does and some more.
pub fn is_test_source(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or_default();
    let named_so = name.starts_with("test_")
        || matches!(name, "test.rs" | "tests.rs" | "tests.py")
        || name.ends_with("_test.rs")
        || name.ends_with("_tests.rs")
        || web_stem(path).is_some_and(|stem| matches!(stem, "test" | "tests") || stem.ends_with("-test") || stem.ends_with("_test"))
        || path.contains("__tests__/");
    is_source_path(path) && (named_so || is_test_path(path))
}

fn extension_language(path: &str) -> Option<&'static str> {
    let path = Path::new(path);
    Some(match language_for_path(path) {
        Some(Language::Java) => "java",
        Some(Language::Kotlin) => "kotlin",
        Some(Language::Go) => "go",
        Some(Language::Rust) => "rust",
        Some(Language::TypeScript | Language::Tsx) => "typescript",
        Some(Language::JavaScript) => "javascript",
        None if path.extension().is_some_and(|extension| extension == "py") => "python",
        _ => return None,
    })
}

fn is_web_test(path: &str) -> bool {
    web_stem(path).is_some_and(|stem| stem.ends_with(".test") || stem.ends_with(".spec"))
}

/// The name of a JavaScript or TypeScript file without its extension.
fn web_stem(path: &str) -> Option<&str> {
    let path = Path::new(path);
    let is_web = matches!(
        language_for_path(path),
        Some(Language::TypeScript | Language::Tsx | Language::JavaScript)
    );
    path.file_stem().and_then(|stem| stem.to_str()).filter(|_| is_web)
}

fn build_globset(patterns: &[&str]) -> globset::GlobSet {
    let mut builder = GlobSetBuilder::new();
    for pattern in patterns {
        if let Ok(glob) = Glob::new(pattern) {
            builder.add(glob);
        }
    }
    builder
        .build()
        .unwrap_or_else(|_| GlobSetBuilder::new().build().unwrap())
}

fn build_globset_owned(patterns: &[String]) -> globset::GlobSet {
    let refs: Vec<&str> = patterns.iter().map(|s| s.as_str()).collect();
    build_globset(&refs)
}

/// The files that differ between `head_ref` and its merge base with `base_ref`.
pub fn git_diff_numstat(
    repo_root: &str,
    base_ref: &str,
    head_ref: &str,
) -> anyhow::Result<Vec<FileChange>> {
    let output = Command::new("git")
        .args([
            "diff",
            "--no-ext-diff",
            "--no-textconv",
            "--find-renames",
            "--numstat",
            "-z",
            &format!("{base_ref}...{head_ref}"),
            "--",
        ])
        .current_dir(repo_root)
        .output()?;
    if !output.status.success() {
        anyhow::bail!(
            "git diff --numstat failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let stdout = std::str::from_utf8(&output.stdout).map_err(|_| {
        anyhow::anyhow!("Git diff contains a path that cannot be represented as UTF-8")
    })?;
    let mut records = stdout.split_terminator('\0');
    let mut changes = Vec::new();
    while let Some(record) = records.next() {
        let mut parts = record.splitn(3, '\t');
        let (Some(add_str), Some(del_str), Some(path)) = (parts.next(), parts.next(), parts.next())
        else {
            anyhow::bail!("invalid Git diff --numstat record");
        };
        // A rename record is followed by separate old and new paths.
        let (old_path, path) = if path.is_empty() {
            let old = records
                .next()
                .ok_or_else(|| anyhow::anyhow!("missing source path in Git diff --numstat"))?;
            let new = records
                .next()
                .ok_or_else(|| anyhow::anyhow!("missing destination path in Git diff --numstat"))?;
            (Some(old.to_owned()), new)
        } else {
            (None, path)
        };
        let additions = if add_str == "-" {
            0
        } else {
            add_str.parse().unwrap_or(0)
        };
        let deletions = if del_str == "-" {
            0
        } else {
            del_str.parse().unwrap_or(0)
        };
        changes.push(FileChange {
            path: path.to_string(),
            old_path,
            additions,
            deletions,
        });
    }
    Ok(changes)
}

/// Added lines, grouped by the head-side path they were added to.
fn git_added_lines(
    repo_root: &str,
    base_ref: &str,
    head_ref: &str,
) -> anyhow::Result<Vec<(String, String)>> {
    let output = Command::new("git")
        .args([
            "-c",
            "core.quotePath=false",
            "diff",
            "--no-ext-diff",
            "--no-textconv",
            "--no-color",
            "--src-prefix=a/",
            "--dst-prefix=b/",
            "--unified=0",
            &format!("{base_ref}...{head_ref}"),
            "--",
        ])
        .current_dir(repo_root)
        .output()?;
    if !output.status.success() {
        anyhow::bail!(
            "git diff --unified=0 failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    Ok(added_lines_by_file(&String::from_utf8_lossy(&output.stdout)))
}

fn added_lines_by_file(diff: &str) -> Vec<(String, String)> {
    let mut files: Vec<(String, String)> = Vec::new();
    for line in diff.lines() {
        if let Some(header) = line.strip_prefix("+++ ") {
            // Git ends a name that has a space with a tab.
            let header = header.trim_end_matches('\t');
            let path = header.strip_prefix("b/").unwrap_or(header);
            files.push((path.to_string(), String::new()));
        } else if let Some(added) = line.strip_prefix('+') {
            if let Some((_, text)) = files.last_mut() {
                text.push_str(added);
                text.push('\n');
            }
        }
    }
    files
}

/// Counts branch keywords as whole words, so `diff` or `notify` don't count
/// as `if`.
fn count_branch_keywords(added_lines: &str) -> u32 {
    let keywords = ["if", "for", "while", "case", "catch"];
    let mut count = 0u32;
    for line in added_lines.lines() {
        let words = line.split(|c: char| !(c.is_alphanumeric() || c == '_'));
        count += words.filter(|word| keywords.contains(word)).count() as u32;
        count += line.matches("&&").count() as u32;
        count += line.matches("||").count() as u32;
    }
    count
}

/// Rust keeps unit tests next to the code, so a test added to a `.rs` file
/// counts as touching tests.
fn adds_inline_tests(path: &str, added: &str) -> bool {
    path.ends_with(".rs")
        && added.lines().any(|line| {
            let line = line.trim_start();
            line.starts_with("#[test]")
                || line.starts_with("#[cfg(test)]")
                || line.starts_with("#[tokio::test")
        })
}

pub fn collect_diff_facts(
    repo_root: &str,
    base_ref: &str,
    head_ref: &str,
    sensitive_path_globs: Option<&[String]>,
) -> anyhow::Result<DiffFacts> {
    let default_sensitive = autoreview_schema::default_sensitive_paths();
    let sensitive_globs_owned;
    let sensitive_globs: &[String] = match sensitive_path_globs {
        Some(g) => g,
        None => {
            sensitive_globs_owned = default_sensitive;
            &sensitive_globs_owned
        }
    };

    let files = git_diff_numstat(repo_root, base_ref, head_ref)?;
    let added_lines = git_added_lines(repo_root, base_ref, head_ref)?;

    let mut languages: HashMap<String, u32> = HashMap::new();
    for file in &files {
        if let Some(lang) = extension_language(&file.path) {
            *languages.entry(lang.to_string()).or_insert(0) += 1;
        }
    }

    let sensitive_set = build_globset_owned(sensitive_globs);
    let sensitive_paths: Vec<String> = files
        .iter()
        .map(|f| f.path.clone())
        .filter(|p| sensitive_set.is_match(p))
        .collect();

    let dep_manifest_names: std::collections::HashSet<&str> =
        DEPENDENCY_MANIFESTS.iter().copied().collect();
    let dependency_change = files.iter().any(|f| {
        Path::new(&f.path)
            .file_name()
            .and_then(|n| n.to_str())
            .map(|name| dep_manifest_names.contains(name))
            .unwrap_or(false)
    });

    let ci_infra_set = build_globset(CI_INFRA_GLOBS);
    let ci_or_infra_change = files.iter().any(|f| ci_infra_set.is_match(&f.path));

    let tests_touched = files.iter().any(|f| is_test_path(&f.path))
        || added_lines
            .iter()
            .any(|(path, added)| adds_inline_tests(path, added));
    let source_touched = files
        .iter()
        .any(|f| is_source_path(&f.path) && !is_test_path(&f.path));
    let added_branch_keywords = added_lines
        .iter()
        .filter(|(path, _)| is_source_path(path))
        .map(|(_, added)| count_branch_keywords(added))
        .sum();

    Ok(DiffFacts {
        repo_root: repo_root.to_string(),
        base_ref: base_ref.to_string(),
        head_ref: head_ref.to_string(),
        sensitive_path_hit: !sensitive_paths.is_empty(),
        sensitive_paths,
        dependency_change,
        ci_or_infra_change,
        tests_touched,
        source_touched_without_tests: source_touched && !tests_touched,
        added_branch_keywords,
        files,
        languages,
    })
}

#[cfg(test)]
mod extension_tests {
    use super::*;

    #[test]
    fn module_extensions_are_counted_for_triage_and_test_detection() {
        for extension in ["ts", "tsx", "mts", "cts"] {
            assert_eq!(
                extension_language(&format!("worker.{extension}")),
                Some("typescript")
            );
            assert!(is_test_path(&format!("worker.test.{extension}")));
        }
        for extension in ["js", "jsx", "mjs", "cjs"] {
            assert_eq!(
                extension_language(&format!("worker.{extension}")),
                Some("javascript")
            );
            assert!(is_test_path(&format!("worker.spec.{extension}")));
        }
        assert!(!is_test_path("worker.spec.rs"));
        for test in ["tests/a.py", "pkg/test_a.py", "a_test.go", "src/probe/tests.rs", "src/a_test.rs", "app/tests.py", "web/__tests__/a.tsx", "src/androidTest/java/ATest.java", "core/ATest.kt",
            "src/probe/test.rs", "src/a_tests.rs", "lib/test.js", "test.mjs", "lib/a-test.js", "lib/a_test.ts", "web/a-test.tsx"] {
            assert!(is_test_source(test), "{test}");
        }
        for other in ["tests/snapshots/all.json", "tests/uv.lock", "tests/data.txt", "src/a.py", "src/contest.rs", "src/latest.rs", "src/latest.js", "src/fastest.tsx", "src/test.css", "src/testing.js", "src/a-test.go", "load_test.kts", "src/test.java"] {
            assert!(!is_test_source(other), "{other}");
        }
    }

    #[test]
    fn only_hand_written_source_counts_as_source() {
        assert!(is_source_path("src/main.rs"));
        assert!(is_source_path("app/models.py"));
        assert!(!is_source_path(".github/workflows/ci.yml"));
        assert!(!is_source_path("README.md"));
        assert!(!is_source_path("api/service.pb.go"));
        assert!(!is_source_path("Cargo.lock"));
    }

    #[test]
    fn counts_branch_keywords_as_whole_words() {
        assert_eq!(count_branch_keywords("let diff = notify(format);"), 0);
        assert_eq!(count_branch_keywords("if a && b { for x in y {} } else if c {}"), 4);
    }

    #[test]
    fn splits_added_lines_by_file_and_spots_inline_rust_tests() {
        let diff = "diff --git a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,0 +2,2 @@\n+#[test]\n+fn works() { if ok() {} }\ndiff --git a/ci.yml b/ci.yml\n--- a/ci.yml\n+++ b/ci.yml\n@@ -1 +1 @@\n-x: 1\n+if: always()\n";
        let files = added_lines_by_file(diff);
        assert_eq!(files.len(), 2);
        assert_eq!(files[0].0, "src/lib.rs");
        assert!(adds_inline_tests(&files[0].0, &files[0].1));
        assert!(!adds_inline_tests(&files[1].0, &files[1].1));
        assert_eq!(files[1].1, "if: always()\n");
    }
}
